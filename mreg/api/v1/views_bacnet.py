from rest_framework.exceptions import MethodNotAllowed, ValidationError

from mreg.api.errors import Conflict
from mreg.api.responses import created_response
from mreg.api.v1.views import (
    MregPermissionsListCreateAPIView,
    MregRetrieveUpdateDestroyAPIView,
)
from mreg.api.permissions import BACnetPermission
from mreg.models.host import Host, BACnetID
from . import serializers

from .filters import BACnetIDFilterSet


class BACnetIDList(MregPermissionsListCreateAPIView):
    queryset = BACnetID.objects.select_related("host").order_by("id")
    serializer_class = serializers.BACnetIDSerializer
    permission_classes = (BACnetPermission,)
    lookup_field = "id"
    filterset_fields = "id"
    filterset_class = BACnetIDFilterSet

    def post(self, request, *args, **kwargs):
        # request.data is immutable
        data = request.data.copy()

        # if no ID value was supplied, pick the next available ID value
        if "id" not in data:
            data["id"] = BACnetID.first_unused_id()
        else:
            # if an ID value was supplied, and it is already in use, return 409 conflict
            # instead of the default 400 bad request
            try:
                in_use = BACnetID.objects.filter(id=data["id"]).exists()
            except (TypeError, ValueError, OverflowError):
                raise ValidationError({"id": "A valid integer is required."})
            if in_use:
                raise Conflict(f"BACnet ID {data['id']} already in use.")

        try:
            # allow clients to supply a hostname instead of a host id
            host = None
            hosts = Host.objects.select_related("bacnetid")
            if "hostname" in data:
                host = hosts.get(name=data["hostname"])
                data["host"] = host.id
            elif "host" in data:
                host = hosts.get(id=data["host"])
            # if a host was supplied and that host already has a BACnet ID, return 409 conflict
            # instead of the default 400 bad request
            if host and hasattr(host, "bacnetid"):
                raise Conflict(f"Host '{host.name}' already has a BACnet ID.")
        except (Host.DoesNotExist, TypeError, ValueError):
            raise ValidationError({"host": "The host does not exist."})

        # validate the data
        obj = BACnetID()
        ser = serializers.BACnetIDSerializer(obj, data=data)
        if ser.is_valid(raise_exception=True):
            # create a new object
            self.perform_create(ser)
            return created_response(
                request,
                ser,
                obj.id,
            )


class BACnetIDDetail(MregRetrieveUpdateDestroyAPIView):
    queryset = BACnetID.objects.select_related("host")
    serializer_class = serializers.BACnetIDSerializer
    permission_classes = (BACnetPermission,)
    lookup_field = "id"

    # Don't allow patch or put requests
    def patch(self, request, *args, **kwargs):
        raise MethodNotAllowed(request.method)

    def put(self, request, *args, **kwargs):
        raise MethodNotAllowed(request.method)
