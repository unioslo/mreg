from django.core.management import call_command
from rest_framework.test import APITestCase


class QuickStartTest(APITestCase):
    fixtures = ["fixtures.json"]

    def test_documented_example(self):
        path = "/api/v1/hosts/"
        self.assertEqual(self.client.get(path).status_code, 401)
        with self.settings(SUPERUSER_GROUP="operators"):
            call_command("create_mreg_superuser", username="demo", password="sample")
            data = {"username": "demo", "password": "sample"}
            token = self.client.post("/api/token-auth/", data, format="json").json()["token"]
            self.client.credentials(HTTP_AUTHORIZATION=f"Token {token}")
            page = self.client.get(path).json()
            self.assertEqual(page["count"], 1)
            self.assertEqual(page["results"][0]["name"], "ns.example.test")
            self.assertEqual(page["results"][0]["contacts"][0]["email"], "hostmaster@example.test")
