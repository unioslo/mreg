import bisect
import ipaddress
from collections import Counter, defaultdict
from functools import cached_property

from django.db import transaction
from django.db.models import Prefetch
from django.shortcuts import get_object_or_404
from django_filters import rest_framework as rest_filters
from drf_spectacular.utils import OpenApiParameter, OpenApiTypes, extend_schema
from rest_framework import filters, generics, status
from rest_framework.decorators import api_view
from rest_framework.exceptions import (ErrorDetail, MethodNotAllowed, NotAcceptable, NotFound,
                                        ParseError, UnsupportedMediaType, ValidationError)
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView

from mreg.api.errors import Conflict, ErrorCode
from mreg.api.responses import created_response
from mreg.api.treetop import policy_enforcement_enabled
from mreg.api.permissions import (
    HostContactsPermission,
    IsNetworkAdminOrReadOnly,
    IsGrantedNetGroupRegexPermission,
    IsSuperOrAdminOrReadOnly,
)
from mreg.mixins import LowerCaseLookupMixin
from mreg.models.base import History, NameServer
from mreg.models.host import Host, Ipaddress, PtrOverride
from mreg.models.network import NetGroupRegexPermission, Network, NetworkExcludedRange
from mreg.models.network_policy import Community, HostCommunityMapping, NetworkPolicy
from mreg.models.resource_records import Cname, Hinfo, Loc, Mx, Naptr, Srv, Sshfp, Txt
from mreg.types import IPAllocationMethod
from mreg.policy.resources import policy_read

from .filters import (
    CnameFilterSet,
    HinfoFilterSet,
    HistoryFilterSet,
    HostFilterSet,
    IpaddressFilterSet,
    LocFilterSet,
    MxFilterSet,
    NameServerFilterSet,
    NaptrFilterSet,
    NetGroupRegexPermissionFilterSet,
    NetworkExcludedRangeFilterSet,
    NetworkFilterSet,
    PtrOverrideFilterSet,
    SrvFilterSet,
    SshfpFilterSet,
    TxtFilterSet,
)
from .history import HistoryLog
from .location import location_for
from .serializers import (
    CnameSerializer,
    DhcpHostSerializer,
    DhcpV6HostByV4Serializer,
    HinfoSerializer,
    HistorySerializer,
    HostContactMutationResponseSerializer,
    HostContactMutationSerializer,
    HostContactSerializer,
    HostSerializer,
    IpaddressSerializer,
    LocSerializer,
    MxSerializer,
    NameServerSerializer,
    NaptrSerializer,
    NetGroupRegexPermissionSerializer,
    NetworkExcludedRangeSerializer,
    NetworkSerializer,
    PtrOverrideSerializer,
    SrvSerializer,
    SshfpSerializer,
    TxtSerializer,
)



STRING_MAP_SCHEMA = {
    "type": "object",
    "additionalProperties": {"type": "string"},
}

STRING_LIST_MAP_SCHEMA = {
    "type": "object",
    "additionalProperties": {
        "type": "array",
        "items": {"type": "string"},
    },
}

IP_ADDRESS_STRING_SCHEMA = {
    "type": "string",
    "description": "IPv4 or IPv6 address.",
    "example": "192.0.2.10",
}

IP_ADDRESS_LIST_SCHEMA = {
    "type": "array",
    "items": IP_ADDRESS_STRING_SCHEMA,
}

class JSONContentTypeMixin:
    """A view mixin that requires POST, PUT, PATCH and DELETE operations to this view have a JSON content type.

    - Checks that CONTENT_TYPE starts with application/json for POST, PUT, PATCH and DELETE requests.
    - Checks that there was a body in the request.
    - Throws rest_framework.exceptions.UnsupportedMediaType if the content type is not JSON and there was a body.
    """

    required_content_type = "application/json"
    methods_to_check = ["POST", "PUT", "PATCH", "DELETE"]

    def initial(self, request, *args, **kwargs):
        if request.method in self.methods_to_check:
            has_body = self._has_request_body(request)
            if has_body:
                content_type = request.headers.get("Content-Type", "")
                if not content_type.startswith(self.required_content_type):
                    url = request.build_absolute_uri()
                    detail_message = (
                        f"Content-Type for {request.method} request to {url} must be {self.required_content_type} (was {content_type})"
                    )
                    raise UnsupportedMediaType(content_type, detail=detail_message)

        return super().initial(request, *args, **kwargs)  # type: ignore

    def _has_request_body(self, request):
        """
        Determines if the request has a body.

        Returns:
            bool: True if the request has a body, False otherwise.
        """
        # Check Content-Length header
        content_length = request.META.get("CONTENT_LENGTH")
        if content_length:
            try:
                return int(content_length) > 0
            except (ValueError, TypeError):
                return False

        # Check Transfer-Encoding header for chunked requests
        transfer_encoding = request.META.get("HTTP_TRANSFER_ENCODING", "").lower()
        if "chunked" in transfer_encoding:
            return True

        # Fallback: attempt to read a small portion of the body
        # Note: Accessing request.body will cache the body for later use
        try:
            return bool(request.body)
        except Exception:
            return False


class MregMixin:
    filter_backends = (
        filters.SearchFilter,
        rest_filters.DjangoFilterBackend,
        filters.OrderingFilter,
    )
    ordering_fields = "__all__"


class HostLogMixin(HistoryLog):
    log_resource = "host"
    model = Host
    foreign_key_name = "host"

    @staticmethod
    def manipulate_data(action, serializer, data, orig_data):
        # No need to store zone, as it is automatically set by name
        data.pop("zone", None)
        # Keep the contacts relationship out of the legacy create/update
        # field list. Full host snapshots still include the contact objects.
        if serializer.Meta.model is Host and action in {"create", "update"}:
            data.pop("contacts", None)
        # No need to store host, as changes to a host will also log, unless the
        # host itself has changed
        if action == "update" and "host" in data and data["host"].id == orig_data["host"]:
            pass
        else:
            data.pop("host", None)


class MregRetrieveUpdateDestroyAPIView(generics.RetrieveUpdateDestroyAPIView):
    """
    Makes sure patch returns empty body, 204 - No Content, and location of object.
    """

    location_lookup_safe = ""

    def perform_update(self, serializer, **kwargs):
        serializer.save(**kwargs)

    def patch(self, request, *args, **kwargs):
        self.instance = instance = self.get_object()
        serializer = self.get_serializer(instance, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        self.perform_update(serializer)

        if getattr(instance, "_prefetched_objects_cache", None):
            # If 'prefetch_related' has been applied to a queryset, we need to
            # forcibly invalidate the prefetch cache on the instance.
            instance._prefetched_objects_cache = {}

        # The detail path ends with the current lookup value (no trailing slash).
        # Replace that trailing segment with the value read off the saved instance
        # so a PATCH that renames the resource points Location at its new URL. We
        # use serializer.instance rather than validated_data because save() may
        # normalize the value (lower-casing, IDNA encoding); the Location must
        # match what the detail view will resolve. lookup_field is not always a
        # model attribute (e.g. zone delegations use it purely as a URL kwarg), so
        # fall back to the current value when it can't be read off the instance;
        # if the value is unchanged the path is likewise left untouched.
        old_value = str(self.kwargs[self.lookup_url_kwarg or self.lookup_field])
        new_value = str(getattr(serializer.instance, self.lookup_field, old_value))
        location_root = request.path.removesuffix(old_value)
        location = location_for(
            location_root, new_value, safe=self.location_lookup_safe
        )
        return Response(
            status=status.HTTP_204_NO_CONTENT, headers={"Location": location}
        )

    def put(self, request, *args, **kwargs):
        raise MethodNotAllowed(request.method)


class MregListCreateAPIView(MregMixin, generics.ListCreateAPIView):
    # TODO: Redo this type of implementation.
    # 1) We shouldn't use request.path but instead reverse on an api.vX.endpoint enum value
    # 2) We should let each view set a POST location root, and then append the lookup_field
    # This is the root cause of https://github.com/unioslo/mreg/issues/528

    # Field on the created instance used to build the Location header. Defaults to
    # lookup_field, but a view whose detail endpoint keys on a different field can
    # override it (e.g. LabelList uses lookup_field='name' for its duplicate check
    # while its detail endpoint is keyed on 'pk').
    location_lookup_field = None
    location_lookup_safe = ""

    def create(self, request, *args, **kwargs):
        """Re-implementation of CreateModelMixin.create that sets a Location header.

        Identical to the DRF default except it adds a Location header pointing at
        the created resource. perform_create() is still the hook subclasses
        override (e.g. for permission checks); the created object is read back off
        serializer.instance, which serializer.save() populates.
        """
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        self.perform_create(serializer)
        field = self.location_lookup_field or self.lookup_field
        value = getattr(serializer.instance, field, serializer.instance.pk)
        return created_response(
            request,
            serializer,
            value,
            safe=self.location_lookup_safe,
        )


class MregPermissionsUpdateDestroy:
    def perform_destroy(self, instance):
        # Custom check destroy permissions
        self.check_destroy_permissions(self.request, instance)
        super().perform_destroy(instance)

    def perform_update(self, serializer):
        self.check_update_permissions(self.request, serializer)
        super().perform_update(serializer)

    def check_destroy_permissions(self, request, validated_serializer):
        for permission in self.get_permissions():
            if not permission.has_destroy_permission(request, self, validated_serializer):
                self.permission_denied(request)

    def check_update_permissions(self, request, validated_serializer):
        for permission in self.get_permissions():
            if not permission.has_update_permission(request, self, validated_serializer):
                self.permission_denied(request)


class MregPermissionsListCreateAPIView(MregListCreateAPIView):
    def perform_create(self, serializer):
        # Custom check create permissions
        self.check_create_permissions(self.request, serializer)
        super().perform_create(serializer)

    def check_create_permissions(self, request, validated_serializer):
        for permission in self.get_permissions():
            if not permission.has_create_permission(request, self, validated_serializer):
                self.permission_denied(request)


class HostPermissionsUpdateDestroy(HostLogMixin, MregPermissionsUpdateDestroy):
    permission_classes = (IsGrantedNetGroupRegexPermission,)


class HostPermissionsListCreateAPIView(HostLogMixin, MregPermissionsListCreateAPIView):
    permission_classes = (IsGrantedNetGroupRegexPermission,)


class CnameList(HostPermissionsListCreateAPIView):
    """
    get:
    Lists all cnames / aliases.

    post:
    Creates a new cname.
    """

    queryset = Cname.objects.all()
    serializer_class = CnameSerializer
    lookup_field = "name"
    filterset_class = CnameFilterSet


class CnameDetail(HostPermissionsUpdateDestroy, LowerCaseLookupMixin, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified cname.

    patch:
    Update parts of the cname.

    delete:
    Delete the specified cname.
    """

    queryset = Cname.objects.all()
    serializer_class = CnameSerializer
    lookup_field = "name"


class HinfoList(HostPermissionsListCreateAPIView):
    """
    get:
    Lists all hinfos.

    post:
    Creates a new hinfo.
    """

    queryset = Hinfo.objects.all().order_by("host")
    serializer_class = HinfoSerializer
    filterset_class = HinfoFilterSet


class HinfoDetail(HostPermissionsUpdateDestroy, LowerCaseLookupMixin, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for a hinfo.

    patch:
    Update parts of a hinfo.

    delete:
    Delete a hinfo.
    """

    queryset = Hinfo.objects.all()
    serializer_class = HinfoSerializer


def _host_prefetcher(qs):
    return qs.prefetch_related(
        "bacnetid", "cnames", "hinfo", "loc", "mxs", "ptr_overrides", "txts",
        "srvs", "naptrs", "sshfp_set", "hostgroups", "hostpolicyroles", "contacts",
    ).prefetch_related(
        Prefetch("ipaddresses", queryset=Ipaddress.objects.order_by("ipaddress")),
        Prefetch(
            "hostcommunitymapping_set",
            # community__network is needed because CommunitySerializer
            # serializes the network CIDR for every mapping.
            queryset=HostCommunityMapping.objects.select_related("community__network").prefetch_related(
                Prefetch("community__hosts", queryset=Host.objects.only("name")),
            ),
        ),
    )


class HostList(HostPermissionsListCreateAPIView):
    """
    List complete host records.

    Use `ip_range` to find hosts with an address in any IPv4 or IPv6 CIDR.
    The CIDR does not need to match a registered network.
    Use `name__in` for a comma-separated list of hostnames.

    ```http
    GET /api/v1/hosts/?ip_range=158.36.188.0/23
    GET /api/v1/hosts/?ip_range=2001:db8::/48
    GET /api/v1/hosts/?name__in=host1.example.org,host2.example.org
    ```
    """

    queryset = Host.objects.get_queryset().order_by("id")
    serializer_class = HostSerializer
    filterset_class = HostFilterSet

    def get_queryset(self):
        return _host_prefetcher(super().get_queryset())

    def post(self, request, *args, **kwargs):
        """Create a host, optionally with an IP address."""
        community = None
        if "network_community" in request.data:
            community_id = request.data.get("network_community")
            try:
                community = Community.objects.select_related("network").filter(id=community_id).first()
            except (TypeError, ValueError, OverflowError):
                raise ValidationError({"network_community": "A valid integer is required."})
            if not community:
                raise NotFound(f"Community '{community_id}' not found")
        self.requested_community = community

        if "name" in request.data:
            if self.queryset.filter(name=request.data["name"]).exists():
                raise Conflict(f"Host name '{request.data['name']}' already in use")

        if "ipaddress" in request.data and "network" in request.data:
            raise ValidationError({
                "ipaddress": "Field is mutually exclusive with 'network'",
                "network": "Field is mutually exclusive with 'ipaddress'",
            })

        if "allocation_method" in request.data and "network" not in request.data:
            raise ValidationError({
                "allocation_method": "Field is only allowed together with 'network'",
                "network": ErrorDetail("This field is required when 'allocation_method' is set", code=ErrorCode.REQUIRED),
            })

        # request.data is immutable
        hostdata = request.data.copy()
        hostdata.pop("network_community", None)

        # Hostdata *may* be MultiValueDict, which means that pop will return a list, even if get
        # would return a single value...

        if "network" in hostdata:
            network_key = hostdata.pop("network")
            if isinstance(network_key, list):
                network_key = network_key[0]

            try:
                ipaddress.ip_network(network_key)
            except ValueError as error:
                raise ValidationError({"network": str(error)})

            network = Network.objects.filter(network=network_key).first()
            if not network:
                raise NotFound("no such network")

            try:
                allocation_key = hostdata.pop("allocation_method", IPAllocationMethod.FIRST.value)
                if isinstance(allocation_key, list):
                    allocation_key = allocation_key[0]
                request_ip_allocator = IPAllocationMethod(allocation_key.lower())
            except ValueError:
                options = [method.value for method in IPAllocationMethod]
                raise ValidationError({
                    "allocation_method": f"allocation_method must be one of {', '.join(options)}",
                })

            if request_ip_allocator == IPAllocationMethod.RANDOM:
                ip = network.get_random_unused()
            else:
                ip = network.get_first_unused()

            if not ip:
                raise Conflict(f"no available IP in network {network_key}")

            hostdata["ipaddress"] = ip

        self.proposed_ip = None
        if "ipaddress" in hostdata:
            ipkey = hostdata.get("ipaddress")
            hostdata.pop("ipaddress")
            # Parse the address for authorization before the host has a primary key.
            self.proposed_ip = IpaddressSerializer(partial=True).to_internal_value({"ipaddress": ipkey})["ipaddress"]
            if community and ipaddress.ip_address(self.proposed_ip) not in community.network.network:
                raise NotAcceptable({"network_community": "Community does not belong to the proposed IP network."})
        elif community:
            raise ValidationError({"network_community": "Unable to assign community to host as it has no IP address"})

        hostserializer = HostSerializer(data=hostdata)
        hostserializer.is_valid(raise_exception=True)
        self.check_create_permissions(request, hostserializer)
        with transaction.atomic():
            host = hostserializer.save()
            self.save_log_create(hostserializer)
            if self.proposed_ip is not None:
                # Check the full assignment, including current network exclusions,
                # inside the transaction after the policy call has returned.
                ipserializer = IpaddressSerializer(data={"host": host.pk, "ipaddress": self.proposed_ip})
                ipserializer.is_valid(raise_exception=True)
                ipserializer.save()
                self.save_log_create(ipserializer)
            if community:
                host.add_to_community(community)
        return created_response(request, self.get_serializer(host), host.name)


class HostDetail(HostPermissionsUpdateDestroy, LowerCaseLookupMixin, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified host. Includes relations like IP address/a-records, ptr-records, cnames.

    patch:
    Update parts of the host.

    delete:
    Delete the specified host.
    """

    queryset = _host_prefetcher(Host.objects.all())
    serializer_class = HostSerializer
    lookup_field = "name"

    def patch(self, request, *args, **kwargs):
        if "name" in request.data:
            if self.get_queryset().filter(name=request.data["name"]).exists():
                raise Conflict(f"Host name '{request.data['name']}' already in use")

        return super().patch(request, *args, **kwargs)


class HostContactsView(HostPermissionsUpdateDestroy, APIView):
    """
    Manage contacts for a host.

    GET: List all contacts for the host
    POST: Add one or more contacts (expects {"emails": ["email1@example.com", ...]})
    DELETE: Remove one or more contacts (expects {"emails": ["email1@example.com", ...]})
    """

    policy_resource_kind = "Host"
    policy_actions = {
        "read": "host_contacts_read",
        "create": "host_contacts_create",
        "delete": "host_contacts_delete",
    }
    permission_classes = (HostContactsPermission,)

    def get_host(self, name):
        """Get the host object by name."""
        return get_object_or_404(Host, name=name)

    @extend_schema(
        parameters=[OpenApiParameter("name", OpenApiTypes.STR, OpenApiParameter.PATH)],
        responses={status.HTTP_200_OK: HostContactSerializer(many=True)},
    )
    def get(self, request, name):
        """List all contacts for the host."""
        host = self.get_host(name)
        serializer = HostContactSerializer(host.contacts.all(), many=True)
        return Response(serializer.data)

    @extend_schema(
        parameters=[OpenApiParameter("name", OpenApiTypes.STR, OpenApiParameter.PATH)],
        request=HostContactMutationSerializer,
        responses={status.HTTP_200_OK: HostContactMutationResponseSerializer},
    )
    def post(self, request, name):
        """Add one or more contacts to the host."""
        host = self.get_host(name)
        emails = request.data.get('emails', [])
        
        if not emails:
            raise ValidationError({"emails": "Must provide 'emails' list"})

        if not isinstance(emails, list):
            raise ValidationError({"emails": "'emails' must be a list"})

        result = host.add_contacts(emails)

        if result['invalid']:
            raise ValidationError({
                "emails": f"Invalid email address(es): {', '.join(result['invalid'])}",
            })

        response_data = {
            "added": result['added'],
            "already_exists": result['already_exists'],
        }
        return Response(response_data, status=status.HTTP_200_OK)

    @extend_schema(
        parameters=[OpenApiParameter("name", OpenApiTypes.STR, OpenApiParameter.PATH)],
        request=HostContactMutationSerializer,
        responses={status.HTTP_200_OK: HostContactMutationResponseSerializer},
    )
    def delete(self, request, name):
        """Remove one or more contacts from the host, or clear all if no emails provided."""
        host = self.get_host(name)
        emails = request.data.get('emails', None)
        
        # If no emails parameter provided, clear all contacts
        if emails is None:
            removed_emails = host.get_contact_emails()
            host.contacts.clear()
            return Response(
                {"removed": removed_emails},
                status=status.HTTP_200_OK
            )

        if not isinstance(emails, list):
            raise ValidationError({"emails": "'emails' must be a list"})

        removed = []
        not_found = []
        for email in emails:
            success = host.remove_contact(email)
            if success:
                removed.append(email)
            else:
                not_found.append(email)

        response_data = {
            "removed": removed,
            "not_found": not_found,
        }
        return Response(response_data, status=status.HTTP_200_OK)


class HistoryList(MregMixin, generics.ListAPIView):
    policy_resource_kind = "Generic"
    policy_actions = {"read": "authenticated_access"}
    queryset = History.objects.all().order_by("id")
    serializer_class = HistorySerializer
    filterset_class = HistoryFilterSet


class HistoryDetail(MregMixin, generics.RetrieveAPIView):
    policy_resource_kind = "Generic"
    policy_actions = {"read": "authenticated_access"}
    queryset = History.objects.all()
    serializer_class = HistorySerializer


class IpaddressList(HostPermissionsListCreateAPIView):
    """
    get:
    Lists all ipaddresses in use.

    post:
    Creates a new ipaddress object. Requires an existing host.
    """

    queryset = Ipaddress.objects.get_queryset().order_by("id")
    serializer_class = IpaddressSerializer
    filterset_class = IpaddressFilterSet


class IpaddressDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified Ipaddress object by {id}.

    patch:
    Update parts of the ipaddress.

    delete:
    Delete the specified ipaddress.
    """

    queryset = Ipaddress.objects.all()
    serializer_class = IpaddressSerializer

    def patch(self, request, *args, **kwargs):
        # Here we must check if the host is a member of a network community, and if the new IP address
        # is a member of the same network as the community. If not, we must return an error.

        ipaddress = self.get_object()
        host = ipaddress.host
        communities = host.communities.all()

        if communities and "ipaddress" in request.data:
            new_ip = request.data["ipaddress"]
            try:
                network = Network.objects.get(network__net_contains=new_ip)
            except Network.DoesNotExist:
                raise NotFound(
                    "No network found for the new IP address, cannot update due to community membership"
                )

            network_match = False
            for community in communities:
                if community.network == network:
                    network_match = True
                    break

            if not network_match:
                raise Conflict(
                    "Cannot switch network membership for due to community membership."
                )

        return super().patch(request, *args, **kwargs)


class LocList(HostPermissionsListCreateAPIView):
    """
    get:
    Lists all LOCs.

    post:
    Creates a new LOC.
    """

    queryset = Loc.objects.all().order_by("host")
    serializer_class = LocSerializer
    filterset_class = LocFilterSet


class LocDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for a LOC.

    patch:
    Update parts of a LOC.

    delete:
    Delete a LOC.
    """

    queryset = Loc.objects.all()
    serializer_class = LocSerializer


class MxList(HostPermissionsListCreateAPIView):
    """
    get:
    Returns a list of all MX-records.

    post:
    Create a new MX-record.
    """

    queryset = Mx.objects.get_queryset().order_by("id")
    serializer_class = MxSerializer
    filterset_class = MxFilterSet


class MxDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    List details for a MX-record.

    patch:
    Update parts of a MX-record.

    delete:
    Deletes a MX-record.
    """

    queryset = Mx.objects.all()
    serializer_class = MxSerializer


class NaptrList(HostPermissionsListCreateAPIView):
    """
    get:
    List all Naptr-records.

    post:
    Create a new Naptr-record.
    """

    queryset = Naptr.objects.all()
    serializer_class = NaptrSerializer
    filterset_class = NaptrFilterSet


class NaptrDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified Naptr-record.

    patch:
    Update parts of the specified Naptr-record.

    delete:
    Delete the specified Naptr-record.
    """

    queryset = Naptr.objects.all()
    serializer_class = NaptrSerializer


class NameServerList(HostPermissionsListCreateAPIView):
    """
    get:
    List all nameserver-records.

    post:
    Create a new nameserver-record.
    """

    queryset = NameServer.objects.all()
    serializer_class = NameServerSerializer
    lookup_field = "name"
    filterset_class = NameServerFilterSet


class NameServerDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified nameserver-record.

    patch:
    Update parts of the specified nameserver-record.

    delete:
    Delete the specified nameserver-record.
    """

    queryset = NameServer.objects.all()
    serializer_class = NameServerSerializer
    lookup_field = "name"


class PtrOverrideList(HostPermissionsListCreateAPIView):
    """
    get:
    List all ptr-overrides.

    post:
    Create a new ptr-override.
    """

    queryset = PtrOverride.objects.get_queryset().order_by("id")
    serializer_class = PtrOverrideSerializer
    filterset_class = PtrOverrideFilterSet


class PtrOverrideDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified ptr-override.

    patch:
    Update parts of the specified ptr-override.

    delete:
    Delete the specified ptr-override.
    """

    queryset = PtrOverride.objects.all()
    serializer_class = PtrOverrideSerializer


class SshfpList(HostPermissionsListCreateAPIView):
    """
    get:
    List all sshfp records.

    post:
    Create a new sshfp record.
    """

    queryset = Sshfp.objects.get_queryset().order_by("id")
    serializer_class = SshfpSerializer
    filterset_class = SshfpFilterSet


class SshfpDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified sshfp.

    patch:
    Update parts of the specified sshfp.

    delete:
    Delete the specified sshfp.
    """

    queryset = Sshfp.objects.all()
    serializer_class = SshfpSerializer


class SrvList(HostPermissionsListCreateAPIView):
    """
    get:
    List all service records.

    post:
    Create a new service record.
    """

    queryset = Srv.objects.all()
    serializer_class = SrvSerializer
    filterset_class = SrvFilterSet


class SrvDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    Returns details for the specified srvice record.

    patch:
    Update parts of the specified service record.

    delete:
    Delete the specified service record.
    """

    queryset = Srv.objects.all()
    serializer_class = SrvSerializer


def _overlap_check(range, exclude=None):
    try:
        network = ipaddress.ip_network(range)
    except ValueError as error:
        raise ParseError(detail=str(error))

    overlap = Network.objects.filter(network__net_overlaps=network)
    if exclude:
        overlap = overlap.exclude(id=exclude.id)
    if overlap:
        info = ", ".join(map(str, overlap))
        raise Conflict("Network overlaps with: {}".format(info))


class NetworkList(MregListCreateAPIView):
    """
    list:
    Returns a list of networks

    post:
    Create a new network. The new network can't overlap with any existing networks.
    """

    queryset = Network.objects.all().prefetch_related("excluded_ranges")
    serializer_class = NetworkSerializer
    permission_classes = (IsNetworkAdminOrReadOnly,)
    lookup_field = "network"
    location_lookup_safe = "/:"
    filterset_class = NetworkFilterSet

    def post(self, request, *args, **kwargs):
        _overlap_check(request.data["network"])
        return super().post(request, *args, **kwargs)


class NetworkDetail(MregRetrieveUpdateDestroyAPIView):
    """
    get:
    List details for a network.

    patch:
    Partially update a network.

    delete:
    Deletes a network unless it has IP addresses that are still in use
    """

    queryset = Network.objects.all()
    serializer_class = NetworkSerializer
    permission_classes = (IsNetworkAdminOrReadOnly,)

    lookup_field = "network"
    location_lookup_safe = "/:"

    def patch(self, request, *args, **kwargs):
        network = self.get_object()
        if "network" in request.data:
            _overlap_check(request.data["network"], exclude=network)

        if "policy" in request.data:
            policy_id = request.data.pop("policy")
            if policy_id is None:
                network.policy = None
            else:
                try:
                    policy = NetworkPolicy.objects.get(id=policy_id)
                except NetworkPolicy.DoesNotExist:
                    raise NotFound("No such policy")
                policy.can_be_used_with_communities_or_raise()
                network.policy = policy

            network.save()

        return super().patch(request, *args, **kwargs)

    def delete(self, request, *args, **kwargs):
        network = self.get_object()
        if network.used_addresses:
            raise Conflict("Network contains IP addresses that are in use")

        self.perform_destroy(network)
        return Response(status=status.HTTP_204_NO_CONTENT)


class NetworkExcludedRangeMixin:
    @cached_property
    def parent_network(self):
        return get_object_or_404(Network, network=self.kwargs["network"])

    def get_queryset(self):
        if "network" not in self.kwargs:
            return NetworkExcludedRange.objects.none()
        return self.parent_network.excluded_ranges.all()


class NetworkExcludedRangeList(NetworkExcludedRangeMixin, MregListCreateAPIView):
    """
    list:
    Returns a list of excluded ipaddress ranges

    post:
    Create a new excluded range for a network.
    """

    serializer_class = NetworkExcludedRangeSerializer
    permission_classes = (IsNetworkAdminOrReadOnly,)

    def get_queryset(self):
        """
        Applies filtering to the queryset
        :return: filtered list of network excludes
        """
        if "network" not in self.kwargs:
            return NetworkExcludedRange.objects.none()
        return NetworkExcludedRangeFilterSet(data=self.request.GET, queryset=super().get_queryset()).qs


class NetworkExcludedRangeDetail(NetworkExcludedRangeMixin, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    List details for an excluded range.

    patch:
    Partially update an excluded range.

    delete:
    Deletes an excluded range.
    """

    serializer_class = NetworkExcludedRangeSerializer
    permission_classes = (IsNetworkAdminOrReadOnly,)
    lookup_field = "pk"


def _network_by_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as error:
        raise ParseError(detail=str(error))
    return get_object_or_404(Network, network__net_contains_or_equals=ip)


def _network_target(view, request):
    if "ip" in view.kwargs:
        request.policy_network = _network_by_ip(view.kwargs["ip"])
        return "Network", str(request.policy_network.network)
    return "Network", view.kwargs["network"]


@extend_schema(
    parameters=[OpenApiParameter("ip", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: NetworkSerializer},
)
@policy_read(_network_target)
@api_view()
def network_by_ip(request, *args, **kwargs):
    network = getattr(request, "policy_network", None) or _network_by_ip(kwargs["ip"])
    serializer = NetworkSerializer(network)
    return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={
        status.HTTP_200_OK: IP_ADDRESS_STRING_SCHEMA,
    },
)
@policy_read(_network_target)
@api_view()
def network_first_unused(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    ip = network.get_first_unused()
    if ip:
        return Response(ip, status=status.HTTP_200_OK)
    else:
        raise NotFound("No available IPs")


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={
        status.HTTP_200_OK: IP_ADDRESS_STRING_SCHEMA,
    },
)
@policy_read(_network_target)
@api_view()
def network_random_unused(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    ip = network.get_random_unused()
    if ip:
        return Response(ip, status=status.HTTP_200_OK)
    else:
        raise NotFound("No available IPs")


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: IP_ADDRESS_LIST_SCHEMA},
)
@policy_read(_network_target)
@api_view()
def network_ptroverride_list(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    ptrs = network._used_ptroverrides()
    ptr_list = ptrs.values_list("ipaddress", flat=True).order_by("ipaddress")
    return Response(ptr_list, status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: STRING_MAP_SCHEMA},
)
@policy_read(_network_target)
@api_view()
def network_ptroverride_host_list(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    ptrs = network._used_ptroverrides()
    ret = dict()
    info = ptrs.values_list("host__name", "ipaddress")
    for host, ip in sorted(info, key=lambda i: ipaddress.ip_address(i[1])):
        ret[ip] = host
    return Response(ret, status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: IP_ADDRESS_LIST_SCHEMA},
)
@policy_read(_network_target)
@api_view()
def network_reserved_list(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    reserved = list(map(str, sorted(network.get_reserved_ipaddresses())))
    return Response(reserved, status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: OpenApiTypes.INT},
)
@policy_read(_network_target)
@api_view()
def network_used_count(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    return Response(len(network.used_addresses), status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: IP_ADDRESS_LIST_SCHEMA},
)
@policy_read(_network_target)
@api_view()
def network_used_list(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    used_ipaddresses = list(map(str, sorted(network.used_addresses)))
    return Response(used_ipaddresses, status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: STRING_LIST_MAP_SCHEMA},
)
@policy_read(_network_target)
@api_view()
def network_used_host_list(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    ret = defaultdict(list)
    info = network._used_ipaddresses().values_list("host__name", "ipaddress")
    for host, ip in sorted(info, key=lambda i: ipaddress.ip_address(i[1])):
        bisect.insort(ret[ip], host)
    return Response(ret, status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: OpenApiTypes.INT},
)
@policy_read(_network_target)
@api_view()
def network_unused_count(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    return Response(network.unused_count, status=status.HTTP_200_OK)


@extend_schema(
    parameters=[OpenApiParameter("network", OpenApiTypes.STR, OpenApiParameter.PATH)],
    responses={status.HTTP_200_OK: IP_ADDRESS_LIST_SCHEMA},
)
@policy_read(_network_target)
@api_view()
def network_unused_list(request, *args, **kwargs):
    network = get_object_or_404(Network, network=kwargs["network"])
    unused_ipaddresses = list(map(str, sorted(network.unused_addresses)))
    return Response(unused_ipaddresses, status=status.HTTP_200_OK)


class TxtList(HostPermissionsListCreateAPIView):
    """
    get:
    Returns a list of all txt-records.

    post:
    Create a new txt-record.
    """

    queryset = Txt.objects.get_queryset().order_by("id")
    serializer_class = TxtSerializer
    filterset_class = TxtFilterSet


class TxtDetail(HostPermissionsUpdateDestroy, MregRetrieveUpdateDestroyAPIView):
    """
    get:
    List details for a txt-record.

    patch:
    Update parts of a txt-record.

    delete:
    Deletes a txt-record.
    """

    queryset = Txt.objects.all()
    serializer_class = TxtSerializer


class NetGroupRegexPermissionMixin:
    serializer_class = NetGroupRegexPermissionSerializer
    permission_classes = (IsSuperOrAdminOrReadOnly,)

    def check_permissions(self, request):
        super().check_permissions(request)
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and policy_enforcement_enabled():
            raise Conflict("NetGroupRegexPermission is bundle-managed while TreeTop enforcement is enabled.")


class NetGroupRegexPermissionList(NetGroupRegexPermissionMixin, MregListCreateAPIView):
    queryset = NetGroupRegexPermission.objects.prefetch_related("labels").order_by("id")
    filterset_class = NetGroupRegexPermissionFilterSet


class NetGroupRegexPermissionDetail(NetGroupRegexPermissionMixin, MregRetrieveUpdateDestroyAPIView):
    queryset = NetGroupRegexPermission.objects.all()


def _get_iprange(kwargs):
    """
    Helper function to get the range from the params dict.
    :param kwargs: kwargs
    :return: The iprange as a string, or raises an error
    """
    try:
        ip = kwargs["ip"]
        mask = kwargs["range"]
        iprange = "%s/%s" % (ip, mask)
        ipaddress.ip_network(iprange)
        return iprange
    except ValueError as error:
        raise ParseError(detail=str(error))


def _get_ips_by_range(iprange):
    network = ipaddress.ip_network(iprange)
    from_ip = str(network.network_address)
    to_ip = str(network.broadcast_address)
    return Ipaddress.objects.filter(ipaddress__range=(from_ip, to_ip))


def _dhcphosts_by_range(iprange):
    ips = _get_ips_by_range(iprange)
    ips = ips.exclude(macaddress="").order_by("ipaddress")
    ips = ips.values("host__name", "ipaddress", "macaddress", "host__zone__name")
    return Response(ips)


@extend_schema(responses={status.HTTP_200_OK: DhcpHostSerializer(many=True)})
@policy_read(lambda view, request: ("Network", "0.0.0.0/0"))
@api_view()
def dhcp_hosts_all_v4(request, *args, **kwargs):
    return _dhcphosts_by_range("0.0.0.0/0")


@extend_schema(responses={status.HTTP_200_OK: DhcpHostSerializer(many=True)})
@policy_read(lambda view, request: ("Network", "::/0"))
@api_view()
def dhcp_hosts_all_v6(request, *args, **kwargs):
    return _dhcphosts_by_range("::/0")


@extend_schema(
    parameters=[
        OpenApiParameter("ip", OpenApiTypes.STR, OpenApiParameter.PATH),
        OpenApiParameter("range", OpenApiTypes.INT, OpenApiParameter.PATH),
    ],
    responses={status.HTTP_200_OK: DhcpHostSerializer(many=True)},
)
@policy_read(lambda view, request: ("Network", _get_iprange(view.kwargs)))
@api_view()
def dhcp_hosts_by_range(request, *args, **kwargs):
    return _dhcphosts_by_range(_get_iprange(kwargs))


def _dhcpv6_hosts_by_ipv4(iprange):
    """
    Find all hosts which have only one ipv4 and one ipv6 address,
    and where the ipv4 address has a mac associated and the
    ipv6 address has not.
    """

    def _unique_host_ids(qs):
        counter = Counter(qs.values_list("host__id", flat=True))
        return [host_id for host_id, count in counter.items() if count == 1]

    ipv6 = _get_ips_by_range("::/0")
    qs = ipv6.filter(macaddress="").filter(host__in=_unique_host_ids(ipv6))
    ipv6_hosts = _unique_host_ids(qs)

    ipv4 = _get_ips_by_range(iprange)
    qs = ipv4.filter(host__in=ipv6_hosts)
    qs = qs.exclude(macaddress="").filter(host__in=_unique_host_ids(qs))
    ipv4_hosts = _unique_host_ids(qs)
    ipv4 = ipv4.filter(host__in=ipv4_hosts)
    ipv4_host2mac = {hostname: mac for hostname, mac in ipv4.values_list("host__name", "macaddress")}
    ipv6 = ipv6.filter(host__in=ipv4_hosts).order_by("ipaddress")
    ret = []
    for values in ipv6.values("host__name", "host__zone__name", "ipaddress"):
        values["macaddress"] = ipv4_host2mac[values["host__name"]]
        ret.append(values)
    return Response(ret)


class DhcpHostsV4ByV6Base(APIView):
    def policy_read_target(self, request):
        return "Network", _get_iprange(self.kwargs) if "ip" in self.kwargs else "0.0.0.0/0"

    renderer_classes = (JSONRenderer,)

    def get(self, request, *args, **kwargs):
        if "ip" in kwargs:
            iprange = _get_iprange(kwargs)
        else:
            iprange = "0.0.0.0/0"
        return _dhcpv6_hosts_by_ipv4(iprange)


class DhcpHostsV4ByV6(DhcpHostsV4ByV6Base):
    @extend_schema(
        operation_id="api_v1_dhcphosts_ipv6byipv4_list",
        responses={status.HTTP_200_OK: DhcpV6HostByV4Serializer(many=True)},
    )
    def get(self, request, *args, **kwargs):
        return super().get(request, *args, **kwargs)


class DhcpHostsV4ByV6Range(DhcpHostsV4ByV6Base):
    @extend_schema(
        operation_id="api_v1_dhcphosts_ipv6byipv4_by_range_list",
        parameters=[
            OpenApiParameter("ip", OpenApiTypes.STR, OpenApiParameter.PATH),
            OpenApiParameter("range", OpenApiTypes.INT, OpenApiParameter.PATH),
        ],
        responses={status.HTTP_200_OK: DhcpV6HostByV4Serializer(many=True)},
    )
    def get(self, request, *args, **kwargs):
        return super().get(request, *args, **kwargs)
