from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any
from rest_framework import exceptions
from rest_framework.permissions import IsAuthenticated as DRFIsAuthenticated, SAFE_METHODS
from rest_framework.request import Request

from structlog import get_logger

from mreg.models.host import Host, HostGroup
from mreg.models.network import NetGroupRegexPermission, Network

from mreg.models.auth import User, MregAdminGroup
from mreg.api.treetop import (
    authorize_policy_stack,
    policy_all,
    policy_any,
    policy_enforcement_enabled,
    policy_leaf,
    policy_is_configured,
    record_skipped_decision,
)
from mreg.policy.contracts import ACTION_RESOURCES, snake_case
from mreg.policy.resources import (
    adapter_for_kind,
    crud_operation_from_method,
    policy_action_from_view,
    resource_id_from_view,
    resource_kind_from_view,
    stringify_attribute,
)

# NOTE: We _must_ import `rest_framework.generics` in an `if TYPE_CHECKING:`
# block because DRF does some dynamic import shenanigans on runtime using
# the `DEFAULT_PERMISSION_CLASSES` we defined in `settings.py`, causing
# an import cycle if we _actually_ import the generics module on runtime.
if TYPE_CHECKING:  # pragma: no cover
    from rest_framework.generics import GenericAPIView
    from rest_framework.serializers import Serializer
    from mreg.models.base import BaseModel

logger = get_logger()


class EndpointPolicyMixin:
    """Authorize routes whose target is known during the DRF permission hook."""

    @staticmethod
    def _policy_input(request: Request, legacy: bool) -> Mapping[str, Any] | None:
        """Do not parse an unauthorized request body before returning a legacy denial."""
        if request.method not in {"POST", "PUT", "PATCH"} or not (legacy or policy_enforcement_enabled()):
            return None
        return request.data if isinstance(request.data, Mapping) else None

    def authorize_endpoint(
        self,
        *,
        legacy_decision: bool,
        request: Request,
        view: GenericAPIView,
        validated_serializer: Serializer | None = None,
        obj: Any = None,
        data: Mapping[str, Any] | None = None,
    ) -> bool:
        """Authorize one ordinary endpoint operation as a single-leaf stack."""
        if not policy_is_configured():
            return legacy_decision
        try:
            if resolver := getattr(view, "policy_read_target", None):
                resource_kind, resource_id = resolver(request)
            else:
                resource_kind = resource_kind_from_view(view=view, validated_serializer=validated_serializer, obj=obj)
                resource_id = resource_id_from_view(
                    view=view, kind=resource_kind, validated_serializer=validated_serializer, obj=obj, data=data
                )
            operation = crud_operation_from_method(request.method)
            action = policy_action_from_view(
                view=view,
                resource_kind=resource_kind,
                operation=operation,
            )
            if resource_kind not in ACTION_RESOURCES.get(action, ()):
                raise ValueError("Invalid policy action/resource combination")
            if resource_kind == "NetworkExcludedRange":
                network = str(view.parent_network.network)
                data = {"network": network}
                resource_id = str(view.kwargs.get("pk", network))
            attrs = adapter_for_kind(resource_kind).attributes(data)
        except ValueError:
            logger.error("unregistered_policy_endpoint", view=type(view).__name__, method=request.method)
            record_skipped_decision(request)
            return False if policy_enforcement_enabled() else legacy_decision
        return authorize_policy_stack(
            legacy_decision,
            request=request,
            root=policy_leaf(
                action=action,
                resource_kind=resource_kind,
                resource_id=resource_id,
                resource_attrs=attrs,
            ),
            view=view,
            permission_class=self.__class__.__name__,
        )


class CRUDPermissionsMixin:
    """
    Mixin to provide `has_{create, update, destroy}_permission` methods
    for all permission classes. By default, these methods return `False`,
    and should be overridden in subclasses to provide this functionality (if used).
    """

    # Can be overridden in subclasses to provide custom permission logic
    # for different operations.
    def has_create_permission(self, request: Request, view: GenericAPIView, validated_serializer: Serializer) -> bool:
        return False

    def has_update_permission(self, request: Request, view: GenericAPIView, validated_serializer: Serializer) -> bool:
        return False

    def has_destroy_permission(self, request: Request, view: GenericAPIView, validated_serializer: BaseModel) -> bool:
        return False


class IsAuthenticated(DRFIsAuthenticated, CRUDPermissionsMixin, EndpointPolicyMixin):
    """
    Allows access only to authenticated users.
    """

    def deny_superuser_only_names(self, data=None, name=None, view=None, request=None):
        """Check for superuser only names. If match, return True."""
        import mreg.api.v1.views as v1_views

        if data is not None:
            name = data.get("name", "")
            if not name:
                if "host" in data:
                    name = data["host"].name

        name = (name or "").strip()  # Guarantee coercion to string

        if not request:  # pragma: no cover
            return False

        if not view:  # pragma: no cover
            return False
        user = User.from_request(request)
        if user.is_mreg_superuser:
            return False

        # Underscore is allowed for non-superuser in SRV records,
        # and for members of <DNS_UNDERSCORE_GROUP> in all records.
        if "_" in name and not isinstance(view, (v1_views.SrvDetail, v1_views.SrvList)) and not user.is_mreg_dns_underscore_admin:
            return True

        # Except for super-users, only members of the DNS wildcard group can create wildcard records.
        # And then only below subdomains, like *.sub.example.com
        if "*" in name and (not user.is_mreg_dns_wildcard_admin or name.count(".") < 3):
            return True

        return False

    @staticmethod
    def _assignment(user: User, ip: str | None):
        """One lookup supplies both the legacy check and the mandatory Cedar leaf."""
        if not ip:
            return None, False
        network = Network.objects.filter(network__net_contains_or_equals=ip).first()
        reserved = network is not None and network.is_reserved_ipaddress(ip)
        last = network is not None and ipaddress.ip_address(ip) == network.network.broadcast_address
        denied = (
            not policy_enforcement_enabled()
            and not (user.is_mreg_superuser or user.is_mreg_network_admin)
            and (reserved or (last and not user.is_mreg_admin))
        )
        return policy_leaf(
            action="ip_assignment",
            resource_kind="Ipaddress",
            resource_id=str(ip),
            resource_attrs={"ip": str(ip), "reserved": str(reserved).lower(), "lastAddress": str(last).lower()},
        ), denied


class IsAuthenticatedWithPolicy(IsAuthenticated):
    """Authenticate locally, then authorize the endpoint once in TreeTop."""

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        return self.authorize_endpoint(
            legacy_decision=True,
            request=request,
            view=view,
        )


class UserInfoPermission(IsAuthenticated):
    """Authorize access to the requesting user's or another user's details."""

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        user = User.from_request(request)
        target_username = request.query_params.get("username") or user.username
        self_access = target_username == user.username
        legacy = not policy_enforcement_enabled() and (self_access or user.is_mreg_superuser_or_admin or user.is_mreg_hostgroup_admin)
        return authorize_policy_stack(
            legacy,
            request=request,
            root=policy_leaf(
                action="user_info_read",
                resource_kind="Generic",
                resource_id=str(target_username),
                resource_attrs={
                    "kind": "generic",
                    "name": str(target_username),
                    "selfAccess": str(self_access).lower(),
                },
            ),
            view=view,
            permission_class=self.__class__.__name__,
        )


class IsAuthenticatedAndReadOnly(IsAuthenticated):
    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        if request.method not in SAFE_METHODS:
            return False
        return self.authorize_endpoint(
            legacy_decision=True,
            request=request,
            view=view,
        )


class IsSuperGroupMember(IsAuthenticated):
    """
    Permit user if in super user group.
    """

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False

        return authorize_policy_stack(
            not policy_enforcement_enabled() and User.from_request(request).is_mreg_superuser,
            request=request,
            view=view,
            root=policy_leaf(action="is_superuser", resource_kind="Generic", resource_id="any", resource_attrs={"kind": "generic"}),
        )


class _RolePermission(IsAuthenticated):
    """Check the same role for legacy access and non-model policy reads."""

    membership: MregAdminGroup
    allow_authenticated_reads = True

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        if self.allow_authenticated_reads and request.method in SAFE_METHODS:
            return self.authorize_endpoint(legacy_decision=True, request=request, view=view)
        user = User.from_request(request)
        # settings_groups_or_raise() may return the actual list from settings.
        # Never append superuser groups to that shared process-wide list.
        legacy = not policy_enforcement_enabled() and (
            user.is_mreg_superuser or user.is_member_of_any(self.membership.settings_groups_or_raise())
        )
        if not policy_is_configured():
            return legacy
        data = self._policy_input(request, legacy)
        return self.authorize_endpoint(
            legacy_decision=legacy,
            request=request,
            view=view,
            data=data,
        )


class IsSuperOrAdminOrReadOnly(_RolePermission):
    membership = MregAdminGroup.ADMINUSER


class IsSuperOrNetworkAdminMember(_RolePermission):
    membership = MregAdminGroup.NETWORK_ADMIN
    allow_authenticated_reads = False


class IsSuperOrReadOnly(_RolePermission):
    membership = MregAdminGroup.SUPERUSER


class IsNetworkAdminOrReadOnly(_RolePermission):
    membership = MregAdminGroup.NETWORK_ADMIN


class IsSuperOrGroupAdminOrReadOnly(_RolePermission):
    membership = MregAdminGroup.GROUP_ADMIN


class IsGrantedNetGroupRegexPermission(IsAuthenticated):
    """
    Permit user if the user has been granted access through a
    NetGroupRegexPermission.

    Note that if there is a network element in the URL, this class checks for access to the
    network element itself and then short-circuits. This is URL only, so the user cannot manipulate
    this input in the request body.
    """

    def has_permission(self, request, view):
        # This method is called before the view is executed, so
        # just do some preliminary checks.
        if not super().has_permission(request, view):
            return False

        user = User.from_request(request)
        if request.method in SAFE_METHODS:
            return self.authorize_endpoint(legacy_decision=True, request=request, view=view)

        if policy_enforcement_enabled() or user.is_mreg_superuser_or_admin:
            return True

        # Off and shadow must reject unauthorized requests before validation.
        qs = NetGroupRegexPermission.objects.filter(group__in=user.group_list)
        # If the view has a network in the URL, use the network itself as part
        # of the permission check. This is URL only, so the user cannot manipulate
        # this input in the request body.
        network_in_url = view.kwargs.get("network")
        if network_in_url:
            qs = qs.filter(range=network_in_url)
        granted = qs.exists()
        if not granted:
            record_skipped_decision(request)
        return granted

    def _target_policy_node(
        self,
        *,
        hostname: str,
        ips: Sequence[str],
        action: str,
        resource_kind: str,
        resource_id: str,
        policy_name: str | None = None,
    ):
        """Build an OR of leaves containing only the raw target name and IP."""
        checked_name = str(policy_name or hostname)
        values = tuple(ips) or (None,)
        leaves = []
        for ip in values:
            attrs = {"hostname": checked_name}
            if ip is not None:
                attrs["ip"] = str(ip)
            leaves.append(
                policy_leaf(
                    action=action,
                    resource_kind=resource_kind,
                    resource_id=resource_id,
                    resource_attrs=attrs,
                )
            )
        return leaves[0] if len(leaves) == 1 else policy_any(*leaves)

    def _required_resource_kind(
        self,
        *,
        view: GenericAPIView,
        validated_serializer: Serializer | None = None,
        obj: Any = None,
    ) -> str:
        """Translate an unregistered target into the legacy permission error."""
        try:
            return resource_kind_from_view(
                view=view,
                validated_serializer=validated_serializer,
                obj=obj,
            )
        except ValueError as exc:
            raise exceptions.PermissionDenied(f"Unhandled view: {view}") from exc

    @staticmethod
    def _record_name_node(name: str, resource_kind: str):
        # SRV has a DNS owner name distinct from the attached host.
        return policy_leaf(
            action="dns_name_update",
            resource_kind=resource_kind,
            resource_id=name.lower(),
            resource_attrs={"hostname": name.lower()},
        )

    @staticmethod
    def _legacy_target_permission(user: User, hostname: str, ips: Sequence[str], *, require_ip: bool = True) -> bool:
        if policy_enforcement_enabled():
            return False
        return user.is_mreg_superuser_or_admin or NetGroupRegexPermission.find_perm(user.group_list, hostname, ips, require_ip).exists()

    def _has_create_target_permission(
        self,
        *,
        user: User,
        request: Request,
        view: GenericAPIView,
        data: Mapping[str, Any],
        action: str,
        resource_kind: str,
        resource_id: str,
        restriction_denied: bool,
        assignment,
    ) -> bool:
        """Build and authorize the complete create stack in one call."""
        import mreg.api.v1.views as v1_views

        ip_value = data.get("ipaddress")
        host = data.get("host")
        standalone_name = str(data.get("name") or "")
        if isinstance(view, v1_views.CnameList):
            name = stringify_attribute(data["name"]).lower()
            node = self._target_policy_node(
                hostname=name,
                ips=(),
                action=action,
                resource_kind=resource_kind,
                resource_id=name,
            )
            target_legacy = self._legacy_target_permission(user, name, (), require_ip=False)
            nodes = [node]
        else:
            if isinstance(view, v1_views.HostList):
                hostname = str(getattr(host, "name", None) or data.get("name") or "").lower()
                if not hostname:
                    return False
                ips = [ip_value] if ip_value else []
            elif isinstance(view, (v1_views.IpaddressList, v1_views.PtrOverrideList)):
                if not (ip_value and host):
                    return False
                hostname = host.name
                ips = [ip_value]
            elif host:
                hostname, ips = self._get_hostname_and_ips(host)
            elif standalone_name:
                hostname, ips = standalone_name.lower(), []
            else:
                raise exceptions.PermissionDenied(f"Unhandled view: {view}")

            if not hostname:
                return False
            nodes = [
                self._target_policy_node(
                    hostname=str(hostname),
                    ips=tuple(str(ip) for ip in ips),
                    action=action,
                    resource_kind=resource_kind,
                    resource_id=stringify_attribute(hostname),
                )
            ]
            if isinstance(view, v1_views.SrvList):
                nodes.append(self._record_name_node(data["name"], resource_kind))
            target_legacy = self._legacy_target_permission(user, hostname, ips)
            if isinstance(view, (v1_views.IpaddressList, v1_views.PtrOverrideList)):
                old_hostname, old_ips = self._get_hostname_and_ips(host)
                nodes.insert(
                    0,
                    self._target_policy_node(
                        hostname=str(old_hostname),
                        ips=tuple(str(ip) for ip in old_ips),
                        action=action,
                        resource_kind=resource_kind,
                        resource_id=resource_id,
                    ),
                )
                target_legacy = target_legacy and self._legacy_target_permission(
                    user,
                    old_hostname,
                    old_ips,
                )

        if assignment:
            nodes.append(assignment)
        if isinstance(view, v1_views.HostList) and data.get("contacts"):
            nodes.append(
                self._target_policy_node(
                    hostname=hostname,
                    ips=ips,
                    action="host_contacts_create",
                    resource_kind="Host",
                    resource_id=hostname,
                )
            )
        # HostList can also create a community mapping in the host transaction.
        # Use the resolved community, never a network supplied by the caller.
        if isinstance(view, v1_views.HostList) and (community := getattr(view, "requested_community", None)):
            nodes.append(
                policy_leaf(
                    action="host_community_mapping_create",
                    resource_kind="HostCommunityMapping",
                    resource_id=f"{community.pk}/{hostname}",
                    resource_attrs={"kind": "host_community_mapping", "network": str(community.network.network)},
                )
            )
        legacy = not policy_enforcement_enabled() and (user.is_mreg_superuser or (not restriction_denied and target_legacy))
        root = nodes[0] if len(nodes) == 1 else policy_all(*nodes)
        return authorize_policy_stack(
            legacy,
            request=request,
            root=root,
            view=view,
            permission_class=self.__class__.__name__,
        )

    def has_create_permission(self, request, view, validated_serializer):
        """Authorize create operations using CRUD parity actions and legacy rules."""
        user = User.from_request(request)
        data: dict[str, Any] = validated_serializer.validated_data  # type: ignore
        if proposed_ip := getattr(view, "proposed_ip", None):
            data = {**data, "ipaddress": proposed_ip}
        logger.debug(
            "create_permission_check",
            user=user.username,
            view=view.__class__.__name__,
            fields=sorted(data),
        )

        resource_kind = self._required_resource_kind(
            view=view,
            validated_serializer=validated_serializer,
        )
        action = policy_action_from_view(
            view=view,
            resource_kind=resource_kind,
            operation="create",
        )
        resource_id = resource_id_from_view(
            kind=resource_kind,
            view=view,
            validated_serializer=validated_serializer,
            data=data,
        )
        assignment, ip_denied = self._assignment(user, data.get("ipaddress"))
        restriction_denied = ip_denied or (
            not policy_enforcement_enabled() and self.deny_superuser_only_names(data=data, view=view, request=request)
        )
        if not policy_is_configured() and (restriction_denied or user.is_mreg_superuser_or_admin):
            return not restriction_denied
        return self._has_create_target_permission(
            user=user,
            request=request,
            view=view,
            data=data,
            action=action,
            resource_kind=resource_kind,
            resource_id=resource_id,
            restriction_denied=restriction_denied,
            assignment=assignment,
        )

    def has_destroy_permission(self, request, view, validated_serializer):
        """Authorize delete operations using CRUD parity actions and legacy rules."""
        import mreg.api.v1.views as v1_views

        user = User.from_request(request)

        target_obj = validated_serializer
        host_obj = target_obj
        standalone_target = False
        if not isinstance(view, v1_views.HostDetail) and hasattr(target_obj, "host"):
            host_obj = target_obj.host
        elif not isinstance(view, v1_views.HostDetail):
            standalone_target = True

        if not policy_is_configured() and user.is_mreg_superuser:
            return True

        resource_kind = self._required_resource_kind(view=view, obj=target_obj)
        action = policy_action_from_view(
            view=view,
            resource_kind=resource_kind,
            operation="delete",
        )
        resource_id = resource_id_from_view(kind=resource_kind, view=view, obj=target_obj)
        if standalone_target:
            hostname = str(getattr(target_obj, "name", resource_id))
            ips = []
        else:
            hostname, ips = self._get_hostname_and_ips(host_obj)
        restriction_denied = not policy_enforcement_enabled() and self.deny_superuser_only_names(
            name=host_obj.name,
            view=view,
            request=request,
        )
        target_legacy = not standalone_target and self._legacy_target_permission(user, hostname, ips)
        legacy = not policy_enforcement_enabled() and (user.is_mreg_superuser or (not restriction_denied and target_legacy))
        return authorize_policy_stack(
            legacy,
            request=request,
            root=self._target_policy_node(
                hostname=hostname,
                ips=tuple(str(ip) for ip in ips),
                action=action,
                resource_kind=resource_kind,
                resource_id=resource_id,
            ),
            view=view,
            permission_class=self.__class__.__name__,
        )

    def _host_detail_update_stack(
        self,
        *,
        user: User,
        target_obj: Any,
        data: Mapping[str, Any],
        action: str,
        resource_kind: str,
    ):
        hostname, ips = self._get_hostname_and_ips(target_obj)
        nodes = [
            self._target_policy_node(
                hostname=hostname,
                ips=tuple(str(ip) for ip in ips),
                action=action,
                resource_kind=resource_kind,
                resource_id=stringify_attribute(hostname),
                policy_name=stringify_attribute(getattr(target_obj, "name", None) or hostname),
            )
        ]
        legacy = self._legacy_target_permission(user, hostname, ips)
        if "contacts" in data:
            old, new = set(target_obj.get_contact_emails()), set(data["contacts"])
            for changed, operation in ((new - old, "create"), (old - new, "delete")):
                if changed:
                    nodes.append(
                        self._target_policy_node(
                            hostname=hostname,
                            ips=ips,
                            action=f"host_contacts_{operation}",
                            resource_kind="Host",
                            resource_id=hostname,
                        )
                    )
        if "name" in data:
            new_name = stringify_attribute(data["name"]).lower()
            nodes.insert(
                0,
                self._target_policy_node(
                    hostname=new_name,
                    ips=tuple(str(ip) for ip in ips),
                    action=action,
                    resource_kind=resource_kind,
                    resource_id=new_name,
                    policy_name=new_name,
                ),
            )
            legacy = legacy and self._legacy_target_permission(user, new_name, ips)
        return (nodes[0] if len(nodes) == 1 else policy_all(*nodes), legacy)

    def _related_host_update_stack(
        self,
        *,
        user: User,
        target_obj: Any,
        data: Mapping[str, Any],
        action: str,
        resource_kind: str,
        resource_id: str,
    ):
        hosts = [target_obj.host]
        if "host" in data and data["host"] != target_obj.host:
            hosts.insert(0, data["host"])
        nodes = []
        legacy_values = []
        for host in hosts:
            hostname, ips = self._get_hostname_and_ips(host)
            nodes.append(
                self._target_policy_node(
                    hostname=hostname,
                    ips=tuple(str(ip) for ip in ips),
                    action=action,
                    resource_kind=resource_kind,
                    resource_id=resource_id,
                )
            )
            legacy_values.append(self._legacy_target_permission(user, hostname, ips))
        # A host's existing addresses form an OR. The newly assigned address
        # must pass independently, even if another address already matched.
        if "ipaddress" in data:
            hostname = data.get("host", target_obj.host).name
            ips = [data["ipaddress"]]
            nodes.append(
                self._target_policy_node(
                    hostname=hostname,
                    ips=ips,
                    action=action,
                    resource_kind=resource_kind,
                    resource_id=resource_id,
                )
            )
            legacy_values.append(self._legacy_target_permission(user, hostname, ips))
        if data.get("name") and resource_kind == "Cname" and target_obj.name != data["name"].lower():
            for alias in (target_obj.name, data["name"].lower()):
                nodes.append(
                    self._target_policy_node(
                        hostname=alias,
                        ips=(),
                        action="cname_rename",
                        resource_kind="Cname",
                        resource_id=alias,
                    )
                )
                legacy_values.append(self._legacy_target_permission(user, alias, (), require_ip=False))
        if data.get("name") and resource_kind == "Srv":
            nodes.append(self._record_name_node(data["name"], resource_kind))
        return (nodes[0] if len(nodes) == 1 else policy_all(*nodes), all(legacy_values))

    def has_update_permission(self, request, view, validated_serializer):
        """Authorize update operations using CRUD parity actions and legacy rules."""
        import mreg.api.v1.views as v1_views

        user = User.from_request(request)

        data: dict[str, Any] = validated_serializer.validated_data  # type: ignore
        target_obj = validated_serializer.instance

        resource_kind = self._required_resource_kind(
            view=view,
            validated_serializer=validated_serializer,
            obj=target_obj,
        )
        action = policy_action_from_view(
            view=view,
            resource_kind=resource_kind,
            operation="update",
        )
        resource_id = resource_id_from_view(
            kind=resource_kind,
            view=view,
            validated_serializer=validated_serializer,
            obj=target_obj,
            data=data,
        )

        assignment, ip_denied = self._assignment(user, data.get("ipaddress"))
        restriction_denied = ip_denied or (
            not policy_enforcement_enabled() and self.deny_superuser_only_names(data=data, view=view, request=request)
        )

        if not policy_is_configured() and (restriction_denied or user.is_mreg_superuser_or_admin):
            return not restriction_denied
        if isinstance(view, v1_views.HostDetail):
            root, target_legacy = self._host_detail_update_stack(
                user=user,
                target_obj=target_obj,
                data=data,
                action=action,
                resource_kind=resource_kind,
            )
        elif hasattr(target_obj, "host"):
            root, target_legacy = self._related_host_update_stack(
                user=user,
                target_obj=target_obj,
                data=data,
                action=action,
                resource_kind=resource_kind,
                resource_id=resource_id,
            )
        else:
            current_name = str(getattr(target_obj, "name", resource_id))
            nodes = [
                self._target_policy_node(
                    hostname=current_name,
                    ips=(),
                    action=action,
                    resource_kind=resource_kind,
                    resource_id=resource_id,
                )
            ]
            if data.get("name") and data["name"] != current_name:
                new_name = str(data["name"]).lower()
                nodes.insert(
                    0,
                    self._target_policy_node(
                        hostname=new_name,
                        ips=(),
                        action=action,
                        resource_kind=resource_kind,
                        resource_id=new_name,
                        policy_name=new_name,
                    ),
                )
            root = nodes[0] if len(nodes) == 1 else policy_all(*nodes)
            target_legacy = False

        if assignment:
            root = policy_all(root, assignment)
        legacy = not policy_enforcement_enabled() and (
            user.is_mreg_superuser or (not restriction_denied and (user.is_mreg_admin or target_legacy))
        )
        return authorize_policy_stack(
            legacy,
            request=request,
            root=root,
            view=view,
            permission_class=self.__class__.__name__,
        )

    @staticmethod
    def _get_hostname_and_ips(host: Host) -> tuple[str, list[str]]:
        """Use the prefetched IPs when available, without serializing unrelated host data."""
        return host.name, [address.ipaddress for address in host.ipaddresses.all()]


class IsGrantedNetGroupRegexOrNetworkAdmin(IsGrantedNetGroupRegexPermission):
    """Combine the former DRF OR expression into one endpoint decision."""

    def has_permission(self, request, view):
        if not DRFIsAuthenticated.has_permission(self, request, view):
            return False
        user = User.from_request(request)
        legacy = request.method in SAFE_METHODS or (
            not policy_enforcement_enabled() and (user.is_mreg_superuser_or_admin or user.is_mreg_network_admin)
        )
        try:
            network = str(ipaddress.ip_network(view.kwargs["network"]))
        except KeyError, ValueError:
            raise exceptions.NotFound("Network not found.")
        if not legacy and not policy_enforcement_enabled():
            legacy = NetGroupRegexPermission.objects.filter(group__in=user.group_list, range=network).exists()
        if not policy_is_configured():
            return legacy

        # Host membership uses a Host serializer, but it changes a mapping.
        # Only the trusted network from the URL can authorize this operation.
        resource_kind = resource_kind_from_view(view=view)
        if resource_kind == "Host":
            resource_kind = "HostCommunityMapping"
        action = policy_action_from_view(
            view=view,
            resource_kind=resource_kind,
            operation=crud_operation_from_method(request.method),
        )
        resource_id = str(view.kwargs.get("cpk", network))
        if resource_kind == "HostCommunityMapping":
            host_id = view.kwargs.get("hostpk")
            if data := self._policy_input(request, legacy):
                host_id = data.get("id") or data.get("ipaddress")
            resource_id = f"{resource_id}/{host_id or 'any'}"
        return authorize_policy_stack(
            legacy,
            request=request,
            root=policy_leaf(
                action=action,
                resource_kind=resource_kind,
                resource_id=resource_id,
                resource_attrs={"kind": snake_case(resource_kind), "network": network},
            ),
            view=view,
            permission_class=self.__class__.__name__,
        )


class HostContactsPermission(IsGrantedNetGroupRegexPermission):
    """Authorize a host-contact endpoint against its complete host target."""

    def has_permission(self, request, view):
        if not DRFIsAuthenticated.has_permission(self, request, view):
            return False
        user = User.from_request(request)
        if not policy_is_configured() and (request.method in SAFE_METHODS or user.is_mreg_superuser):
            return True
        hostname = str(view.kwargs.get("name") or "").lower()
        ips = list(Host.objects.filter(name=hostname, ipaddresses__isnull=False).values_list("ipaddresses__ipaddress", flat=True))
        action = {
            "GET": "host_contacts_read",
            "HEAD": "host_contacts_read",
            "OPTIONS": "host_contacts_read",
            "POST": "host_contacts_create",
            "DELETE": "host_contacts_delete",
        }.get(request.method, "host_contacts_read")
        restriction_denied = (
            not policy_enforcement_enabled()
            and request.method not in SAFE_METHODS
            and self.deny_superuser_only_names(
                name=hostname,
                view=view,
                request=request,
            )
        )
        legacy = not policy_enforcement_enabled() and (
            request.method in SAFE_METHODS
            or user.is_mreg_superuser
            or (not restriction_denied and self._legacy_target_permission(user, hostname, ips))
        )
        return authorize_policy_stack(
            legacy,
            request=request,
            root=self._target_policy_node(
                hostname=hostname,
                ips=tuple(str(ip) for ip in ips),
                action=action,
                resource_kind="Host",
                resource_id=hostname or "any",
            ),
            view=view,
            permission_class=self.__class__.__name__,
        )


class BACnetPermission(IsGrantedNetGroupRegexPermission):
    """Authorize the validated host and ID that the view will actually use."""

    def has_permission(self, request, view):
        if not DRFIsAuthenticated.has_permission(self, request, view):
            return False
        # A POST has no authoritative host or allocated ID until validation.
        # Detail requests are checked by DRF against the resolved object.
        if request.method not in SAFE_METHODS:
            return super().has_permission(request, view)
        if "id" in view.kwargs and request.method != "OPTIONS":
            return True
        return self.authorize_endpoint(legacy_decision=True, request=request, view=view)

    def has_create_permission(self, request, view, validated_serializer):
        data = validated_serializer.validated_data
        return self._authorize(request, view, data["host"], data["id"])

    def has_object_permission(self, request, view, obj):
        return self._authorize(request, view, obj.host, obj.id)

    def _authorize(self, request, view, host, bacnet_id):
        user = User.from_request(request)
        legacy = request.method in SAFE_METHODS or (not policy_enforcement_enabled() and user.is_mreg_superuser_or_admin)
        if legacy and not policy_is_configured():
            return True
        hostname, ips = self._get_hostname_and_ips(host)
        legacy = legacy or self._legacy_target_permission(user, hostname, ips)
        return authorize_policy_stack(
            legacy,
            request=request,
            root=self._target_policy_node(
                hostname=hostname,
                ips=ips,
                action=policy_action_from_view(view=view, resource_kind="BACnetID", operation=crud_operation_from_method(request.method)),
                resource_kind="BACnetID",
                resource_id=str(bacnet_id),
            ),
            view=view,
            permission_class=self.__class__.__name__,
        )


class HostGroupPermission(IsAuthenticated):
    def has_permission(self, request, view):
        # This method is called before the view is executed, so
        # just do some preliminary checks.
        if not super().has_permission(request, view):
            return False
        user = User.from_request(request)
        if request.method in SAFE_METHODS:
            return self.authorize_endpoint(legacy_decision=True, request=request, view=view)
        if policy_enforcement_enabled():
            return True
        if user.is_mreg_superuser or user.is_mreg_hostgroup_admin:
            return True
        granted = HostGroup.objects.filter(owners__name__in=user.group_list).exists()
        if not granted:
            record_skipped_decision(request)
        return granted

    @staticmethod
    def _request_user_is_owner(hostgroup, request):
        groups = set(User.from_request(request).group_list)
        return any(owner.name in groups for owner in hostgroup.owners.all())

    def _authorize_hostgroup(
        self,
        *,
        legacy: bool,
        request: Request,
        view: GenericAPIView,
        hostgroup: HostGroup,
        action: str,
        requester_is_owner: bool,
        owner_mutation: bool = False,
        description_update: bool = False,
    ) -> bool:
        return authorize_policy_stack(
            legacy,
            request=request,
            root=policy_leaf(
                action=action,
                resource_kind="HostGroup",
                resource_id=str(hostgroup.name),
                resource_attrs={
                    "kind": "host_group",
                    "name": str(hostgroup.name),
                    "requesterIsOwner": str(requester_is_owner).lower(),
                    "ownerMutation": str(owner_mutation).lower(),
                    "descriptionUpdate": str(description_update).lower(),
                },
            ),
            view=view,
            permission_class=self.__class__.__name__,
        )

    def has_m2m_change_permission(self, request, view):
        user = User.from_request(request)
        requester_is_owner = self._request_user_is_owner(view.object, request)
        owner_mutation = getattr(view, "m2m_field", None) == "owners"
        legacy = not policy_enforcement_enabled() and (user.is_mreg_superuser or user.is_mreg_hostgroup_admin)
        if not owner_mutation:
            legacy = legacy or requester_is_owner
        return self._authorize_hostgroup(
            legacy=legacy,
            request=request,
            view=view,
            hostgroup=view.object,
            action="hostgroup_membership_update",
            requester_is_owner=requester_is_owner,
            owner_mutation=owner_mutation,
        )

    # patch will only happen on HostGroupDetail
    def has_update_permission(self, request, view, validated_serializer):
        user = User.from_request(request)
        obj = validated_serializer.instance
        requester_is_owner = self._request_user_is_owner(obj, request)
        legacy = not policy_enforcement_enabled() and (user.is_mreg_superuser or user.is_mreg_hostgroup_admin)
        description_only = validated_serializer.validated_data.keys() == {"description"}
        legacy = legacy or (description_only and requester_is_owner)
        return self._authorize_hostgroup(
            legacy=legacy,
            request=request,
            view=view,
            hostgroup=obj,
            action="host_group_update",
            requester_is_owner=requester_is_owner,
            description_update=description_only,
        )

    def has_destroy_permission(self, request, view, validated_serializer):
        user = User.from_request(request)
        legacy = not policy_enforcement_enabled() and (user.is_mreg_superuser or user.is_mreg_hostgroup_admin)
        hostgroup = validated_serializer
        return self._authorize_hostgroup(
            legacy=legacy,
            request=request,
            view=view,
            hostgroup=hostgroup,
            action="host_group_delete",
            requester_is_owner=self._request_user_is_owner(hostgroup, request),
        )


class IsGrantedReservedAddressPermission(IsAuthenticated):
    def has_ipaddress_permission(self, request: Request, view: GenericAPIView, validated_serializer: Serializer):
        if policy_enforcement_enabled():
            return True
        user = User.from_request(request)
        if user.is_mreg_superuser_or_admin or user.is_mreg_network_admin:
            return True

        data = validated_serializer.validated_data
        if not data or not (ip := data.get("ipaddress")):
            return True

        try:
            ipaddr = ipaddress.ip_address(ip)
        except ValueError:
            # invalid IP, let serializer handle it
            return True

        try:
            network: Network = Network.objects.get(network__net_contains=ip)
        except Network.DoesNotExist:
            pass  # network not in mreg
        else:
            if ipaddr in (network.network.broadcast_address, network.network.network_address):
                raise exceptions.PermissionDenied("Setting a network or broadcast address on a host requires network admin privileges.")
        return True

    def has_create_permission(self, request: Request, view: GenericAPIView, validated_serializer: Serializer) -> bool:
        return self.has_ipaddress_permission(request, view, validated_serializer)

    def has_update_permission(self, request: Request, view: GenericAPIView, validated_serializer: Serializer) -> bool:
        return self.has_ipaddress_permission(request, view, validated_serializer)

    def has_destroy_permission(self, request: Request, view: GenericAPIView, validated_serializer: BaseModel) -> bool:
        # Deleting will never assign IPs.
        # Furthermore, the permissions check in `perform_destroy` passes
        # in a `BaseModel` instance instead of a serializer when checking
        # destroy permissions, so we cannot access any sort of validated data.
        return self.has_permission(request, view)
