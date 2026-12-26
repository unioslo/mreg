from django.db import transaction
from django.db.models import Prefetch
from django.urls import reverse
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import exceptions, generics, response, status

from mreg.api.errors import Conflict
from mreg.api.responses import created_response_at_url

from mreg.api.permissions import IsGrantedNetGroupRegexPermission, IsSuperOrNetworkAdminMember
from mreg.api.v1.endpoints import URL
from mreg.api.v1.filters import CommunityFilterSet, HostFilterSet, NetworkPolicyAttributeFilterSet, NetworkPolicyFilterSet
from mreg.api.v1.serializers import CommunityMemberSerializer, CommunityRemovalSerializer
from mreg.api.v1.serializers import CommunitySerializer, HostSerializer, NetworkPolicyAttributeSerializer, NetworkPolicySerializer
from mreg.api.v1.history import HistoryLog, record_host_membership
from mreg.api.v1.views import JSONContentTypeMixin, _host_prefetcher
from mreg.models.host import Host, Ipaddress
from mreg.models.network import Network
from mreg.models.network_policy import Community, NetworkPolicy, NetworkPolicyAttribute


class CommunityLogMixin(HistoryLog):
    log_resource = "community"
    model = Community
    foreign_key_name = "community"


class NetworkPolicyList(JSONContentTypeMixin, generics.ListCreateAPIView):
    queryset = NetworkPolicy.objects.all().order_by("id")
    serializer_class = NetworkPolicySerializer
    permission_classes = (IsSuperOrNetworkAdminMember,)
    ordering_fields = ("id",)
    filterset_class = NetworkPolicyFilterSet

    def create(self, request, *args, **kwargs):
        # Note, we can't use the serializer's is_valid method here because that'll raise a 400 exception
        # if the data is invalid (even if something exists). We need to catch that and raise a 409 instead.
        name = request.data.get("name")
        if not name:
            raise exceptions.ValidationError("'name' is required.")

        try:
            NetworkPolicy.objects.get(name=name)
            raise Conflict(detail=f"NetworkPolicy with the name '{name}' already exists.")
        except NetworkPolicy.DoesNotExist:
            pass

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        with transaction.atomic():
            network_policy = serializer.save()
        # Dynamically generate the Location URL
        location = request.build_absolute_uri(
            reverse(URL.NetworkPolicy.DETAIL, kwargs={"pk": network_policy.id})
        )
        return created_response_at_url(serializer, location)


class NetworkPolicyDetail(JSONContentTypeMixin, generics.RetrieveUpdateDestroyAPIView):
    queryset = NetworkPolicy.objects.all().order_by("id")
    serializer_class = NetworkPolicySerializer
    permission_classes = (IsSuperOrNetworkAdminMember,)

    def perform_update(self, serializer):
        with transaction.atomic():
            serializer.save()

    def perform_destroy(self, instance):
        with transaction.atomic():
            instance.delete()


class NetworkPolicyAttributeList(JSONContentTypeMixin, generics.ListCreateAPIView):
    queryset = NetworkPolicyAttribute.objects.all().order_by("id")
    serializer_class = NetworkPolicyAttributeSerializer
    permission_classes = (IsSuperOrNetworkAdminMember,)
    filterset_class = NetworkPolicyAttributeFilterSet
    ordering_fields = ("id",)

    def create(self, request, *args, **kwargs):
        name = request.data.get("name")
        if not name:
            raise exceptions.ValidationError("'name' is required.")

        try:
            NetworkPolicyAttribute.objects.get(name=name)
            raise Conflict(detail=f"NetworkPolicyAttribute with the name '{name}' already exists.")
        except NetworkPolicyAttribute.DoesNotExist:
            pass

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        with transaction.atomic():
            network_policy_attribute = serializer.save()

        location = request.build_absolute_uri(
            reverse(URL.NetworkPolicy.ATTRIBUTE_DETAIL, kwargs={"pk": network_policy_attribute.id})
        )

        return created_response_at_url(serializer, location)


class NetworkPolicyAttributeDetail(JSONContentTypeMixin, generics.RetrieveUpdateDestroyAPIView):
    queryset = NetworkPolicyAttribute.objects.all().order_by("id")
    serializer_class = NetworkPolicyAttributeSerializer
    permission_classes = (IsSuperOrNetworkAdminMember,)


class NetworkCommunityList(JSONContentTypeMixin, CommunityLogMixin, generics.ListCreateAPIView):
    serializer_class = CommunitySerializer
    permission_classes = (IsGrantedNetGroupRegexPermission | IsSuperOrNetworkAdminMember,)
    filterset_class = CommunityFilterSet

    def get_queryset(self):
        network = self.kwargs.get("network")
        return Community.objects.filter(network__network=network).order_by("id").select_related("network").prefetch_related(
            Prefetch("hosts", queryset=Host.objects.only("name")),
        )

    def create(self, request, *args, **kwargs):
        network = self.kwargs.get("network")

        if not network:  # pragma: no cover (we are using this as part of the URL)
            raise exceptions.ValidationError("A network is required.")

        # Note, we can't use the serializer's is_valid method here because that'll raise a 400 exception
        # if the data is invalid (even if something exists). We need to catch that and raise a 409 instead.
        name = request.data.get("name")
        if not name:
            raise exceptions.ValidationError("'name' is required.")

        try:
            network = Network.objects.get(network=network)
        except Network.DoesNotExist:
            raise exceptions.NotFound("Network not found.")

        # The model's LowerCaseCharField handles case normalization in lookups.
        if Community.objects.filter(name=name, network=network).exists():
            raise Conflict(detail=f"Community with the name '{name}' already exists.")

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        with transaction.atomic():
            community = serializer.save(network=network)
            self.save_log_create(serializer)
        # Dynamically generate the Location URL
        location = request.build_absolute_uri(
            reverse(URL.NetworkPolicy.COMMUNITY_DETAIL, kwargs={"network": str(network.network), "cpk": community.id})
        )
        return created_response_at_url(serializer, location)



# Retrieve, update, or delete a specific Community under a specific Network
class NetworkCommunityDetail(JSONContentTypeMixin, CommunityLogMixin, generics.RetrieveUpdateDestroyAPIView):
    serializer_class = CommunitySerializer
    permission_classes = (IsGrantedNetGroupRegexPermission | IsSuperOrNetworkAdminMember,)

    def get_queryset(self):
        network = self.kwargs.get("network")
        return Community.objects.filter(network__network=network).order_by("id").select_related("network").prefetch_related(
            Prefetch("hosts", queryset=Host.objects.only("name")),
        )

    def get_object(self):
        queryset = self.get_queryset()
        cpk = self.kwargs.get("cpk")
        obj = generics.get_object_or_404(queryset, pk=cpk)
        return obj


class HostInCommunityMixin(JSONContentTypeMixin):
    def get_policy_and_community(self):
        network = self.kwargs.get("network")  # type: ignore
        cpk = self.kwargs.get("cpk")  # type: ignore

        try:
            network = Network.objects.get(network=network)
        except Network.DoesNotExist:
            raise exceptions.NotFound("Network not found.")

        try:
            community = Community.objects.get(pk=cpk)
        except Community.DoesNotExist:
            raise exceptions.NotFound("Community not found.")

        if community.network != network:
            raise exceptions.NotFound("Community does not belong to the requested network.")

        return network, community


# List all hosts in a specific community, or add a host to a community
@extend_schema_view(post=extend_schema(request=CommunityMemberSerializer))
class NetworkCommunityHostList(HostInCommunityMixin, generics.ListCreateAPIView):
    serializer_class = HostSerializer
    permission_classes = (IsGrantedNetGroupRegexPermission | IsSuperOrNetworkAdminMember,)

    def get_queryset(self):
        if "network" not in self.kwargs or "cpk" not in self.kwargs:
            return Host.objects.none()
        _, community = self.get_policy_and_community()
        return HostFilterSet(
            data=self.request.GET,
            queryset=_host_prefetcher(Host.objects.filter(communities__in=[community]).order_by("id").distinct()),
        ).qs

    @transaction.atomic
    def create(self, request, *args, **kwargs):
        network, community = self.get_policy_and_community()
        payload = CommunityMemberSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        host_id = payload.validated_data.get("id")
        ipaddress = payload.validated_data.get("ipaddress")
        host = None

        if not host_id:
            # Get host from IP address
            ip_hits = Ipaddress.objects.filter(ipaddress=ipaddress)
            ip = ip_hits.first()
            if ip is None:
                raise exceptions.NotFound(f"Host not found based on ip '{ipaddress}'.")

            if ip_hits.count() > 1:
                raise exceptions.NotAcceptable(f"Multiple hosts found for ip '{ipaddress}', must provide host ID as well.")

            host = ip.host

        if not host:
            # Ensure host exists. If not, an appropriate 404 is raised.
            host = generics.get_object_or_404(Host, pk=host_id)

        address = host.add_to_community(community, ipaddress)
        record_host_membership(request.user, host, "HostCommunityMapping", "add", community=community.pk, ipaddress=address)

        location = request.build_absolute_uri(
            reverse(
                URL.NetworkPolicy.COMMUNITY_HOST_DETAIL,
                kwargs={
                    "network": str(network.network),
                    "cpk": community.pk,
                    "hostpk": host.pk,
                },
            )
        )
        return created_response_at_url(
            HostSerializer(host),
            location,
        )


# Retrieve or delete a specific host in a specific community
class NetworkCommunityHostDetail(HostInCommunityMixin, generics.RetrieveDestroyAPIView):
    delete_body = CommunityRemovalSerializer
    serializer_class = HostSerializer
    permission_classes = (IsGrantedNetGroupRegexPermission | IsSuperOrNetworkAdminMember,)

    def get_queryset(self):
        if "network" not in self.kwargs or "cpk" not in self.kwargs:
            return Host.objects.none()
        _, community = self.get_policy_and_community()
        queryset = Host.objects.filter(communities__in=[community]).order_by("id").distinct()
        # DELETE removes a mapping without serializing the host.
        if self.request.method == "GET":
            queryset = _host_prefetcher(queryset)
        return HostFilterSet(
            data=self.request.GET,
            queryset=queryset,
        ).qs

    def get_object(self):
        queryset = self.get_queryset()
        host_id = self.kwargs.get("hostpk")
        obj = generics.get_object_or_404(queryset, pk=host_id)
        return obj

    @transaction.atomic
    def delete(self, request, *args, **kwargs):
        host = self.get_object()
        _, community = self.get_policy_and_community()
        payload = self.delete_body(data=request.data)
        payload.is_valid(raise_exception=True)
        address = host.remove_from_community(community, payload.validated_data.get("ipaddress"))
        record_host_membership(request.user, host, "HostCommunityMapping", "remove", community=community.pk, ipaddress=address)
        return response.Response(status=status.HTTP_204_NO_CONTENT)
