"""End-to-end checks against the strict REST server running the fixture bundle."""

from io import StringIO
import json
import os
import tarfile
from unittest import skipUnless
from unittest.mock import patch

from django.contrib.auth.models import Group
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import override_settings
import httpx
from rest_framework.test import APITestCase
from treetop_client.client import TreeTopClient

from hostpolicy.models import HostPolicyRole
from mreg.api import treetop
from mreg.models.auth import User
from mreg.models.base import Label
from mreg.models.host import Host, Ipaddress
from mreg.models.network import NetGroupRegexPermission, Network
from mreg.models.resource_records import Cname
from mreg.models.zone import ForwardZone
from mreg.policy.config import PolicyMode
from mreg.policy.treetop_generator import DEFAULT_OUTPUT_DIR, DEFAULT_SNAPSHOT, parse_snapshot


URL = os.environ.get("MREG_TEST_TREETOP_URL")
ARCHIVE = DEFAULT_OUTPUT_DIR / "mreg-bundle.tar.gz"


@skipUnless(URL, "requires a disposable TreeTop server with the fixture bundle")
class LiveTreeTopTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create(username="live")
        self.user.groups.add(Group.objects.create(name="testgroup"))
        self.client.force_authenticate(user=self.user)
        client = self.sdk = TreeTopClient(base_url=URL)
        self.addCleanup(client.close)
        with tarfile.open(ARCHIVE) as archive:
            manifest = json.load(archive.extractfile("manifest.json"))
        artifacts = {entry["path"]: entry["sha256"] for entry in manifest["artifacts"]}
        self.revision = ".".join((manifest["bundle_id"], artifacts["policies.cedar"], artifacts["labels.json"]))
        self.enterContext(patch.object(treetop, "_get_treetop_client", return_value=client))
        self.enterContext(patch.object(treetop, "POLICY_MODE", PolicyMode.ENFORCE))
        self.enterContext(patch.object(treetop, "POLICY_BASE_URL", URL))
        self.enterContext(patch.object(treetop, "POLICY_REVISION", self.revision))
        self.enterContext(patch.object(treetop, "_circuit", treetop._SynchronousCircuitBreaker(5, 30)))

    def test_server_contract_and_shadow(self):
        output = StringIO()
        with override_settings(POLICY_BASE_URL=URL, POLICY_REVISION=self.revision):
            call_command("check_policy_server", archive=ARCHIVE, stdout=output)
        self.assertIn(self.revision, output.getvalue())
        with patch.object(treetop, "POLICY_MODE", PolicyMode.SHADOW):
            self.assertEqual(self.client.get("/api/v1/hosts/").status_code, 200)
            self.assertEqual(self.client.post("/api/v1/hosts/", {"name": "skip.example.org"}).status_code, 403)
        with patch.object(treetop, "POLICY_REVISION", "other"):
            self.assertEqual(self.client.get("/api/v1/hosts/").status_code, 403)

    def test_preflight_checks_identity_and_capacity(self):
        with override_settings(POLICY_BASE_URL=URL, POLICY_REVISION=self.revision):
            with self.assertRaisesRegex(CommandError, "different archive"):
                call_command("check_policy_server", archive=DEFAULT_SNAPSHOT)
            with override_settings(POLICY_MAX_BATCH_SIZE=1025), self.assertRaisesRegex(CommandError, "exceeds"):
                call_command("check_policy_server")
            with override_settings(POLICY_REVISION="other"), self.assertRaisesRegex(CommandError, "Unexpected"):
                call_command("check_policy_server")

    def test_enforced_user_info_and_frozen_grants(self):
        NetGroupRegexPermission.objects.create(group="testgroup", range="10.0.0.0/24", regex=".*")
        response = self.client.get("/api/meta/user")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["permission_source"], "treetop")
        self.assertEqual(response.data["permissions"], [])
        self.user.group_list = ["default-admin-group"]
        response = self.client.post("/api/v1/permissions/netgroupregex/", {"group": "changed"})
        self.assertEqual(response.status_code, 409)

    def test_server_batch_boundary(self):
        limit = self.sdk.status().request_limits.max_batch_size
        self.assertEqual(limit, 1024)
        principal = treetop.TreeTopUser.new("live", ["MREG"], groups=[])
        leaf = treetop.policy_leaf(action="host_read", resource_kind="Host", resource_id="any", resource_attrs={"kind": "host"})
        items = [treetop._build_policy_request(principal, leaf.check, request_id=str(i)) for i in range(limit + 1)]
        self.assertTrue(self.sdk.authorize(items[:limit]).all_allowed())
        with self.assertRaises(httpx.HTTPStatusError) as rejected:
            self.sdk.authorize(items)
        self.assertEqual(rejected.exception.response.status_code, 400)

    def test_cname_requires_grants_for_both_names(self):
        zone = ForwardZone.objects.create(name="example.org", primary_ns="ns.example.org", email="hostmaster@example.org")
        host = Host.objects.create(name="web-1.example.org")
        Ipaddress.objects.create(host=host, ipaddress="192.168.1.12")
        self.user.group_list = ["webadmins"]
        for old, new, expected in (
            ("web-2.example.org", "other.example.org", 403),
            ("other.example.org", "web-3.example.org", 403),
            ("web-4.example.org", "web-5.example.org", 204),
        ):
            alias = Cname.objects.create(host=host, name=old, zone=zone)
            with self.subTest(old=old):
                response = self.client.patch("/api/v1/cnames/" + old, {"name": new})
                self.assertEqual(response.status_code, expected, response.data)
                alias.refresh_from_db()
                self.assertEqual(alias.name, new if expected == 204 else old)

    def test_assignment_facts_and_existing_ip(self):
        net = Network.objects.create(network="10.0.0.0/24", reserved=10)
        Network.objects.create(network="2001:db8::/64")
        data = {"name": "new.example.org", "ipaddress": "10.0.0.6"}
        self.assertEqual(self.client.post("/api/v1/hosts/", data).status_code, 403)
        net.reserved = 3
        net.save()
        response = self.client.post("/api/v1/hosts/", data)
        self.assertEqual(response.status_code, 201, response.data)
        host = Host.objects.get(name=data["name"])
        net.reserved = 10
        net.save()
        self.assertEqual(self.client.patch("/api/v1/hosts/new.example.org", {"comment": "ok"}).status_code, 204)
        for ip in ("10.0.0.7", "2001:db8::ffff:ffff:ffff:ffff"):
            with self.subTest(ip=ip):
                result = self.client.post("/api/v1/ipaddresses/", {"host": host.pk, "ipaddress": ip})
                self.assertEqual(result.status_code, 403)
        self.assertEqual(host.ipaddresses.count(), 1)

    @override_settings(SUPERUSER_GROUP=["local-one", "local-two"], ADMINUSER_GROUP=None)
    def test_only_trusted_roles_grant_admin(self):
        data = {"name": "test", "description": "live"}
        for group in ("default-super-group", "role/superuser"):
            self.user.group_list = [group]
            self.assertEqual(self.client.post("/api/v1/labels/", data).status_code, 403)
        self.user.group_list = ["local-two"]
        self.assertEqual(self.client.post("/api/v1/labels/", data).status_code, 201)

    def test_live_role_labels_and_instance(self):
        role = HostPolicyRole.objects.create(id=1, name="role1")
        label = Label.objects.create(name="Safelabel")
        role.labels.add(label)
        host = Host.objects.create(name="node.example.org")
        Ipaddress.objects.create(host=host, ipaddress="10.0.0.12")
        path = "/api/v1/hostpolicy/roles/role1/hosts/"
        response = self.client.post(path, {"name": host.name})
        self.assertEqual(response.status_code, 201, response.data)
        role.labels.clear()
        self.assertEqual(self.client.delete(path + host.name).status_code, 403)
        self.assertTrue(role.hosts.filter(pk=host.pk).exists())
        role.delete()
        replacement = HostPolicyRole.objects.create(id=42, name="role1")
        replacement.labels.add(label)
        self.assertEqual(self.client.post(path, {"name": host.name}).status_code, 403)

    def test_postgres_and_real_labeler_agree(self):
        grants, _ = parse_snapshot(DEFAULT_SNAPSHOT.read_text())
        for group, name, expected in (
            ("testgroup", "test.example.org", True),
            ("testgroup", "test.example.com", False),
            ("webadmins", "web-123.example.org", True),
            ("webadmins", "web-site.example.org", False),
        ):
            self.user.group_list = [group]
            pattern = next(grant.regex for grant in grants if grant.group == group)
            with self.subTest(name=name), connection.cursor() as cursor:
                cursor.execute("SELECT %s ~ %s", [name, pattern])
                self.assertEqual(cursor.fetchone()[0], expected)
                result = self.client.post("/api/v1/hosts/", {"name": name, "ipaddress": "192.168.1.12"})
                self.assertEqual(result.status_code, 201 if expected else 403, result.data)
