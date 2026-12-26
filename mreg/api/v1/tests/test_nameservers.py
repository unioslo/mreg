from .tests import MregAPITestCase


class NameserversTestCase(MregAPITestCase):
    """Test API for Nameservers"""

    def test_create_and_get_nameservers(self):
        # Create a nameserver
        data = {'name': 'ns.example.org'}
        resp = self.assert_post('/nameservers/', data)
        self.assertEqual(resp.headers["Location"], f"/api/v1/nameservers/{data['name']}")

        # Retrieve it
        ret = self.assert_get('/nameservers/').data
        self.assertEqual(ret['count'], 1)
        ns = ret['results'][0]
        self.assertEqual(ns['name'], data['name'])
        self.assertEqual(ns['ttl'], None)

    def test_delete_nameserver(self):
        data = {'name': 'ns.example.org'}
        ret = self.assert_post('/nameservers/', data).data
        self.assert_delete(f"/nameservers/{ret['name']}")

    def test_nameserver_collection_methods(self):
        for family, zone in (("forward", "example.org"), ("reverse", "2.0.192.in-addr.arpa")):
            url = f"/api/v1/zones/{family}/{zone}/nameservers"
            self.assertEqual(set(self.client.options(url)["Allow"].split(", ")), {"GET", "PATCH", "OPTIONS", "HEAD"})
            self.assertEqual(self.client.delete(url).status_code, 405)
            self.assertEqual(self.client.put(url, {}, format="json").status_code, 405)
