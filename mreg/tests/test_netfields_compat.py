from django.test import TestCase

from mreg.models.network import Network


class NetfieldsLookupTests(TestCase):
    def test_native_text_lookups(self):
        v4 = Network.objects.create(network="192.0.2.0/24", description="IPv4")
        v6 = Network.objects.create(network="2001:db8::/48", description="IPv6")
        self.assertEqual(Network.objects.get(network__startswith="192.0."), v4)
        self.assertEqual(Network.objects.get(network__regex=r"^2001:db8:"), v6)
