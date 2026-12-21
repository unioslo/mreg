"""Exercise the policy converter against MREG's serialized API responses."""

import json
from io import BytesIO
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APITestCase

from hostpolicy.models import HostPolicyAtom, HostPolicyRole
from mreg.models.auth import User
from mreg.models.base import ExpiringToken, History, Label
from mreg.models.host import Host
from mreg.models.network import NetGroupRegexPermission
from mreg.policy.config import PolicyMode
from mreg.policy.treetop_generator import fetch_policy_snapshot


class PolicySourceTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create(username="reader")
        self.client.force_authenticate(user=self.user)
        label = Label.objects.create(name="web")
        host = Host.objects.create(name="web.example.org")
        atom = HostPolicyAtom.objects.create(name="http")
        for index in range(4):
            role = HostPolicyRole.objects.create(name=f"role-{index}")
            role.labels.add(label)
            role.hosts.add(host)
            role.atoms.add(atom)
            permission = NetGroupRegexPermission.objects.create(group="web", range="10.0.0.0/24", regex=f"web{index}")
            permission.labels.add(label)
        self.permission = permission

    def test_page_query_counts_are_independent_of_row_count(self):
        def page(path, size):
            with CaptureQueriesContext(connection) as queries:
                response = self.client.get(path, {"page_size": size})
                self.assertEqual(response.status_code, 200)
                rows = response.json()["results"]
                self.assertEqual(len(rows), size)
                self.assertTrue(all(row["labels"] for row in rows))
            return len(queries)

        for path in ("/api/v1/hostpolicy/roles/", "/api/v1/permissions/netgroupregex/"):
            with self.subTest(path=path):
                small = page(path, 1)
                self.assertLessEqual(page(path, 4), small)

    @patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE)
    @patch("mreg.api.treetop._authorize_stack", return_value=(True, False))
    def test_host_patch_checks_once_and_saves_once(self, authorize):
        host = Host.objects.get()
        with CaptureQueriesContext(connection) as queries:
            result = self.client.patch(f"/api/v1/hosts/{host.name}", {"comment": "changed"}, format="json")
        self.assertEqual(result.status_code, 204)
        authorize.assert_called_once()
        updates = [query for query in queries if query["sql"].startswith(f'UPDATE "{Host._meta.db_table}"')]
        self.assertEqual(len(updates), 1)
        entry = History.objects.get(resource="host", action="update")
        recorded = json.loads(entry.data)
        self.assertEqual(recorded["current_data"]["comment"], host.comment)
        self.assertEqual(recorded["update"]["comment"], "changed")

    def test_generator_reads_paginated_mreg_responses(self):
        def read_page(request, timeout):
            response = self.client.get(request.full_url)
            self.assertEqual(response.status_code, 200)
            data = BytesIO(response.content)
            data.geturl = lambda: request.full_url
            return data

        with (
            patch("mreg.policy.treetop_generator.urlopen", side_effect=read_page),
            patch("mreg.policy.treetop_generator.API_PAGE_SIZE", 2),
        ):
            data = json.loads(fetch_policy_snapshot("http://testserver", "test-token"))
        self.assertEqual([role["name"] for role in data["roles"]], [f"role-{n}" for n in range(4)])
        self.assertEqual([rule["regex"] for rule in data["permissions"]], [f"web{n}" for n in range(4)])
        self.assertTrue(all(row["labels"] == ["web"] for row in data["permissions"] + data["roles"]))

    @patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE)
    @patch("mreg.api.treetop._authorize_stack", return_value=(True, False))
    def test_enforcement_rejects_every_permission_write(self, authorize):
        path = "/api/v1/permissions/netgroupregex/"
        for method in ("post", "put", "patch", "delete"):
            with self.subTest(method=method):
                url = path if method == "post" else f"{path}{self.permission.pk}"
                response = getattr(self.client, method)(url, {"group": "updated"}, format="json")
                self.assertEqual(response.status_code, 409)
        self.assertEqual(self.client.get(path).status_code, 200)
        self.assertEqual(authorize.call_count, 5)
        self.permission.refresh_from_db()
        self.assertEqual(self.permission.group, "web")

    @patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE)
    @patch("mreg.api.treetop._authorize_stack", side_effect=RuntimeError("offline"))
    def test_local_logout_and_health_do_not_depend_on_policy_service(self, authorize):
        self.client.force_authenticate(user=None)
        self.assertIn(self.client.get("/api/meta/health/heartbeat").status_code, (401, 403))
        token = ExpiringToken.objects.create(user=self.user)
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        self.assertEqual(self.client.get("/api/meta/health/heartbeat").status_code, 200)
        self.assertEqual(self.client.post("/api/token-logout/").status_code, 200)
        self.assertFalse(ExpiringToken.objects.filter(user=self.user).exists())
        authorize.assert_not_called()
