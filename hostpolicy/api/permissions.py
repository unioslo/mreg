from collections.abc import Mapping

from rest_framework.permissions import SAFE_METHODS

from hostpolicy.models import HostPolicyRole
from mreg.api.permissions import IsAuthenticated
from mreg.policy.treetop_generator import role_binding
from mreg.api.treetop import authorize_policy_stack, policy_any, policy_enforcement_enabled, policy_is_configured, policy_leaf
from mreg.models.auth import User
from mreg.models.host import Host
from mreg.models.network import NetGroupRegexPermission


class IsSuperOrHostPolicyAdminOrReadOnly(IsAuthenticated):
    """Authorize host-policy CRUD and role membership changes."""

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False

        if request.method in SAFE_METHODS:
            return self.authorize_endpoint(legacy_decision=True, request=request, view=view)

        legacy = not policy_enforcement_enabled() and User.from_request(request).is_mreg_superuser_or_hostpolicy_admin
        if legacy and not policy_is_configured():
            return True
        relation = getattr(view, "m2m_field", None)
        if relation == "hosts":
            return self._authorize_role_host_membership(request=request, view=view, legacy=legacy)
        if relation == "atoms":
            role_name = str(view.kwargs.get("name") or "any").lower()
            return authorize_policy_stack(
                legacy,
                request=request,
                root=policy_leaf(
                    action="hostpolicy_role_atom_membership_update",
                    resource_kind="HostPolicyRole",
                    resource_id=role_name,
                    resource_attrs={"kind": "host_policy_role", "name": role_name},
                ),
                view=view,
                permission_class=self.__class__.__name__,
            )
        return self.authorize_endpoint(
            legacy_decision=legacy,
            request=request,
            view=view,
            data=self._policy_input(request, legacy),
        )

    def _authorize_role_host_membership(self, *, request, view, legacy: bool) -> bool:
        role_name = str(view.kwargs.get("name") or "").lower()
        hostname = view.kwargs.get("host")
        if hostname is None and isinstance(request.data, Mapping):
            hostname = request.data.get("name")
        hostname = str(hostname or "").lower()
        ips = tuple(Host.objects.filter(name=hostname, ipaddresses__isnull=False).values_list("ipaddresses__ipaddress", flat=True))
        if not policy_enforcement_enabled() and not legacy:
            permissions = NetGroupRegexPermission.find_perm(request.user.group_list, hostname, ips)
            legacy = permissions.filter(labels__hostpolicyroles__name=role_name).exists()
        if not policy_is_configured():
            return legacy
        roles = list(HostPolicyRole.objects.filter(name=role_name).values_list("pk", "labels__name"))
        attrs = {"hostname": hostname}
        if roles:
            attrs["roleBinding"] = role_binding(roles[0][0], (label for _, label in roles if label is not None))
        leaves = tuple(
            policy_leaf(
                action="hostpolicy_role_host_membership_update",
                resource_kind="HostPolicyRole",
                resource_id=role_name or "any",
                resource_attrs={**attrs, **({"ip": str(ip)} if ip is not None else {})},
            )
            for ip in ips or (None,)
        )
        return authorize_policy_stack(
            legacy,
            request=request,
            root=policy_any(*leaves),
            view=view,
            permission_class=self.__class__.__name__,
        )

    def has_m2m_change_permission(self, request, view):
        return True
