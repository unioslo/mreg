from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from django.conf import settings
from django.contrib.auth.models import Group
from django.db import connections
from django.test import TransactionTestCase
from rest_framework.test import APIClient

from mreg.models.auth import User
from mreg.models.host import Ipaddress
from mreg.models.network import Network


class ConcurrentAllocationTests(TransactionTestCase):
    def test_clients_get_distinct_automatic_addresses(self):
        network = Network.objects.create(network="192.0.2.0/29", reserved=0)
        group, _ = Group.objects.get_or_create(name=settings.SUPERUSER_GROUP)
        barrier = Barrier(2)

        def allocate(index):
            try:
                user = User.objects.create(username=f"allocator{index}")
                user.groups.add(group)
                client = APIClient()
                client.force_authenticate(user)
                barrier.wait(timeout=10)
                body = {"network": str(network.network), "name": f"allocated{index}.example.org"}
                return client.post("/api/v1/hosts/", body, format="json").status_code
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(allocate, [1, 2])), [201, 201])
        self.assertCountEqual(Ipaddress.objects.values_list("ipaddress", flat=True), ["192.0.2.1", "192.0.2.2"])

    def test_duplicate_between_validation_and_save(self):
        from rest_framework.exceptions import ValidationError
        from mreg.api.v1.serializers import IpaddressSerializer
        from mreg.models.host import Host

        host = Host.objects.create(name="race.example.org")
        data = {"host": host.pk, "ipaddress": "192.0.2.12"}
        serializer = IpaddressSerializer(data=data)
        serializer.is_valid(raise_exception=True)
        Ipaddress.objects.create(host=host, ipaddress=data["ipaddress"])
        with self.assertRaises(ValidationError) as error:
            serializer.save()
        self.assertIn("ipaddress", error.exception.detail)
        self.assertEqual(host.ipaddresses.count(), 1)
