"""Request-level tests of the permission facts sent to TreeTop."""

import ipaddress
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth.models import Group
from django.test import SimpleTestCase, override_settings
from rest_framework.test import APIRequestFactory, APITestCase

from hostpolicy.api.permissions import IsSuperOrHostPolicyAdminOrReadOnly
from hostpolicy.models import HostPolicyRole
from mreg.api.permissions import IsAuthenticatedWithPolicy, IsGrantedNetGroupRegexPermission, IsSuperOrAdminOrReadOnly
from mreg.api.treetop import PolicyAll, PolicyAny
from mreg.models.auth import User
from mreg.models.base import History, Label
from mreg.models.host import BACnetID, Host, HostGroup, Ipaddress
from mreg.models.network import NetGroupRegexPermission, Network
from mreg.models.network_policy import Community, HostCommunityMapping
from mreg.models.resource_records import Cname
from mreg.models.zone import ForwardZone
from mreg.policy.config import PolicyMode
from mreg.policy.treetop_generator import role_binding


class AddressRestrictionTests(SimpleTestCase):
    def test_direct_check_matches_enumeration(self):
        for cidr in ("10.0.0.0/29", "10.0.0.0/31", "10.0.0.0/32", "2001:db8::/125", "2001:db8::/127", "2001:db8::/128"):
            for reserved in (0, 1, 3):
                with self.subTest(cidr=cidr, reserved=reserved):
                    network = Network(network=ipaddress.ip_network(cidr), reserved=reserved)
                    self.assertEqual(
                        {ip for ip in network.network if network.is_reserved_ipaddress(str(ip))},
                        network.get_reserved_ipaddresses(),
                    )

    def test_large_ipv6_reservation_uses_no_enumeration(self):
        network = Network(network="2001:db8::/64", reserved=100_000_000)
        with patch.object(network, "get_reserved_ipaddresses", side_effect=AssertionError):
            self.assertTrue(network.is_reserved_ipaddress("2001:db8::a"))
            self.assertFalse(network.is_reserved_ipaddress("2001:db8:1::a"))


class EndpointPermissionTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create(username="alice")
        self.client.force_authenticate(user=self.user)
        self.host = Host.objects.create(name="target.example.org")
        self.ip = Ipaddress.objects.create(host=self.host, ipaddress="192.0.2.10")

    def deny_in_policy(self):
        self.enterContext(patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE))
        return self.enterContext(patch("mreg.api.treetop._authorize_stack", return_value=(False, False)))

    def test_host_create_with_address_checks_host_action_and_rolls_back(self):
        authorize = self.deny_in_policy()
        response = self.client.post("/api/v1/hosts/", {"name": "NEW.example.org", "ipaddress": "192.0.2.11"})
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        creation, assignment = authorize.call_args.kwargs["root"].children
        self.assertEqual(assignment.check.action, "ip_assignment")
        check = creation.check
        self.assertEqual(check.action, "host_create")
        self.assertEqual(check.resource.kind, "Host")
        self.assertEqual(check.resource.attrs, {"hostname": "new.example.org", "ip": "192.0.2.11"})
        self.assertFalse(Host.objects.filter(name="new.example.org").exists())

    def test_inline_community_mapping_requires_both_actions_in_one_batch(self):
        network = Network.objects.create(network="192.0.2.0/24")
        community = Community.objects.create(name="admins", network=network)
        authorize = self.deny_in_policy()
        response = self.client.post(
            "/api/v1/hosts/",
            {"name": "new.example.org", "ipaddress": "192.0.2.11", "network_community": community.pk},
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        root = authorize.call_args.kwargs["root"]
        self.assertIsInstance(root, PolicyAll)
        create, assignment, mapping = root.children
        self.assertEqual(assignment.check.action, "ip_assignment")
        self.assertEqual(mapping.check.resource.id, f"{community.pk}/new.example.org")
        self.assertEqual(create.check.action, "host_create")
        self.assertEqual(mapping.check.action, "host_community_mapping_create")
        self.assertEqual(mapping.check.resource.attrs["network"], "192.0.2.0/24")
        self.assertFalse(Host.objects.filter(name="new.example.org").exists())
        self.assertFalse(HostCommunityMapping.objects.exists())

    def test_ip_change_requires_new_address_independently_of_existing_addresses(self):
        Ipaddress.objects.create(host=self.host, ipaddress="192.0.2.20")
        authorize = self.deny_in_policy()
        response = self.client.patch(f"/api/v1/ipaddresses/{self.ip.pk}", {"ipaddress": "198.51.100.1"})
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        root = authorize.call_args.kwargs["root"]
        self.assertIsInstance(root, PolicyAll)
        root, assignment = root.children
        self.assertEqual(assignment.check.action, "ip_assignment")
        self.assertIsInstance(root.children[0], PolicyAny)
        self.assertEqual(root.children[1].check.resource.attrs, {"hostname": self.host.name, "ip": "198.51.100.1"})
        self.ip.refresh_from_db()
        self.assertEqual(self.ip.ipaddress, "192.0.2.10")

    def test_existing_netgroup_match_does_not_authorize_an_unrelated_new_address(self):
        self.user.groups.add(Group.objects.create(name="users"))
        NetGroupRegexPermission.objects.create(group="users", range="192.0.2.0/24", regex="target")
        response = self.client.patch(f"/api/v1/ipaddresses/{self.ip.pk}", {"ipaddress": "198.51.100.1"})
        self.assertEqual(response.status_code, 403)
        self.ip.refresh_from_db()
        self.assertEqual(self.ip.ipaddress, "192.0.2.10")

    def test_policy_allow_overrides_legacy_denial_only_in_enforce(self):
        self.enterContext(patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"))
        authorize = self.enterContext(patch("mreg.api.treetop._authorize_stack", return_value=(True, False)))
        payload = {"name": "new-label", "description": "A label"}
        for mode, expected in ((PolicyMode.SHADOW, 403), (PolicyMode.ENFORCE, 201)):
            with self.subTest(mode=mode), patch("mreg.api.treetop.POLICY_MODE", mode):
                response = self.client.post("/api/v1/labels/", payload, format="json")
                self.assertEqual(response.status_code, expected)
                self.assertEqual(authorize.call_args.kwargs["root"].check.action, "label_create")
        self.assertEqual(authorize.call_count, 2)

    def test_cname_rename_checks_target_and_proposed_owner(self):
        zone = ForwardZone.objects.create(name="example.org", primary_ns="ns.example.org", email="hostmaster@example.org")
        alias = Cname.objects.create(host=self.host, name="alias.example.org", zone=zone)
        authorize = self.deny_in_policy()
        response = self.client.patch(f"/api/v1/cnames/{alias.name}", {"name": "new.example.org"})
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        target, current, proposed = authorize.call_args.kwargs["root"].children
        self.assertEqual(current.check.resource.id, alias.name)
        self.assertEqual(current.check.action, "cname_rename")
        self.assertEqual(target.check.resource.attrs, {"hostname": self.host.name, "ip": self.ip.ipaddress})
        self.assertEqual(proposed.check.action, "cname_rename")
        self.assertEqual(proposed.check.resource.attrs, {"hostname": "new.example.org"})

    def test_malformed_identifiers_return_validation_errors_before_authorization(self):
        authorize = self.deny_in_policy()
        for path, data in [
            ("bacnet/ids/", {"host": self.host.pk, "id": "invalid"}),
            ("hosts/", {"name": "new.example.org", "network_community": "invalid"}),
            ("hosts/", {"name": "new.example.org", "ipaddress": "invalid"}),
        ]:
            with self.subTest(path=path):
                response = self.client.post(f"/api/v1/{path}", data, format="json")
                self.assertEqual(response.status_code, 400)
        authorize.assert_not_called()

    def test_bacnet_uses_validated_host_and_allocated_id(self):
        other = Host.objects.create(name="other.example.org")
        authorize = self.deny_in_policy()
        response = self.client.post("/api/v1/bacnet/ids/", {"host": other.pk, "hostname": self.host.name})
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        check = authorize.call_args.kwargs["root"].check
        self.assertEqual(check.resource.attrs, {"hostname": self.host.name, "ip": self.ip.ipaddress})
        self.assertEqual(check.resource.id, "0")
        self.assertFalse(BACnetID.objects.exists())

    def test_bacnet_delete_cannot_change_target_via_body(self):
        bacnet = BACnetID.objects.create(id=0, host=self.host)
        authorize = self.deny_in_policy()
        response = self.client.delete(f"/api/v1/bacnet/ids/{bacnet.pk}", {"id": 123}, format="json")
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        check = authorize.call_args.kwargs["root"].check
        self.assertEqual(check.resource.id, "0")
        self.assertEqual(check.action, "bacnet_id_delete")
        self.assertTrue(BACnetID.objects.filter(pk=0).exists())

    def test_community_membership_uses_mapping_and_url_network_only(self):
        authorize = self.deny_in_policy()
        response = self.client.post(
            "/api/v1/networks/2001:0db8::/64/communities/7/hosts/",
            {"id": self.host.pk, "network": "192.0.2.0/24", "requesterIsOwner": True, "ip": "192.0.2.10"},
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        check = authorize.call_args.kwargs["root"].check
        self.assertEqual(check.action, "host_community_mapping_create")
        self.assertEqual(check.resource.kind, "HostCommunityMapping")
        self.assertEqual(check.resource.attrs, {"kind": "host_community_mapping", "network": "2001:db8::/64"})

    def test_owner_cannot_rename_by_also_changing_description(self):
        owner = Group.objects.create(name="owner")
        owner.user_set.add(self.user)
        group = HostGroup.objects.create(name="group")
        group.owners.add(owner)
        response = self.client.patch("/api/v1/hostgroups/group", {"description": "new", "name": "renamed"})
        self.assertEqual(response.status_code, 403)
        group.refresh_from_db()
        self.assertEqual(group.name, "group")

    def test_denied_owner_add_does_not_create_auth_group(self):
        HostGroup.objects.create(name="group")
        authorize = self.deny_in_policy()
        response = self.client.post("/api/v1/hostgroups/group/owners/", {"name": "new-owner"})
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        self.assertEqual(authorize.call_args.kwargs["root"].check.resource.attrs["ownerMutation"], "true")
        self.assertFalse(Group.objects.filter(name="new-owner").exists())

    def test_shadow_preserves_early_permission_denials(self):
        self.enterContext(patch("mreg.api.treetop.POLICY_MODE", PolicyMode.SHADOW))
        self.enterContext(patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"))
        authorize = self.enterContext(patch("mreg.api.treetop._authorize_stack", return_value=(True, False)))
        metric = self.enterContext(patch("mreg.api.treetop._comparison"))
        for path in ("/hosts/", "/hostgroups/missing/owners/", "/bacnet/ids/"):
            with self.subTest(path=path):
                response = self.client.post(f"/api/v1{path}", {}, format="json")
                self.assertEqual(response.status_code, 403)
        authorize.assert_not_called()
        self.assertEqual([call.args for call in metric.call_args_list], [("POST", "skipped")] * 3)
        response = self.client.post("/api/v1/labels/", "{", content_type="application/json")
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        metric.assert_called_with("POST", "legacy_deny_policy_allow")

    def test_unregistered_write_cannot_fall_back_to_authenticated_access(self):
        request = APIRequestFactory().post("/")
        request.user = self.user
        authorize = self.deny_in_policy()
        self.assertFalse(IsAuthenticatedWithPolicy().has_permission(request, SimpleNamespace(kwargs={})))
        authorize.assert_not_called()

    @override_settings(ADMINUSER_GROUP=["admins"], SUPERUSER_GROUP=["superusers"])
    def test_role_lookup_leaves_configured_group_lists_unchanged(self):
        request = APIRequestFactory().post("/")
        request.user = self.user
        self.user.groups.add(Group.objects.create(name="superusers"))
        self.assertTrue(IsSuperOrAdminOrReadOnly().has_permission(request, SimpleNamespace(kwargs={})))
        self.assertEqual(settings.ADMINUSER_GROUP, ["admins"])

    def test_role_permission_shares_single_ip_lookup_and_joins_labels(self):
        role = HostPolicyRole.objects.create(name="web")
        label = Label.objects.create(name="label")
        role.labels.add(label)
        permission = NetGroupRegexPermission.objects.create(group="users", range="192.0.2.0/24", regex="target")
        permission.labels.add(label)
        self.user.groups.add(Group.objects.create(name="users"))
        request = APIRequestFactory().post("/")
        request.user = self.user
        view = SimpleNamespace(kwargs={"name": "Web", "host": self.host.name.upper()}, m2m_field="hosts")
        self.assertEqual(self.user.group_list, ["users"])
        with patch("hostpolicy.api.permissions.authorize_policy_stack", return_value=True) as authorize:
            self.enterContext(patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE))
            with self.assertNumQueries(2):
                self.assertTrue(IsSuperOrHostPolicyAdminOrReadOnly().has_permission(request, view))
        self.assertFalse(authorize.call_args.args[0])
        resource = authorize.call_args.kwargs["root"].children[0].check.resource
        self.assertEqual(resource.id, "web")
        self.assertEqual(
            resource.attrs, {"hostname": self.host.name, "ip": self.ip.ipaddress, "roleBinding": role_binding(role.pk, ["label"])}
        )

    def test_host_events_wait_for_authorization_and_commit(self):
        authorize = self.deny_in_policy()
        payload = {"name": "new.example.org", "ipaddress": "192.0.2.11"}
        with patch("mreg.signals.MQSender.send_event") as send, patch("mreg.api.v1.views.HostSerializer.save") as save:
            for failure in (None, TimeoutError()):
                authorize.side_effect = failure
                with self.captureOnCommitCallbacks(execute=True):
                    response = self.client.post("/api/v1/hosts/", payload)
                    self.assertEqual(response.status_code, 403)
            save.assert_not_called()
            send.assert_not_called()
            self.assertFalse(History.objects.filter(name=payload["name"]).exists())

        authorize.side_effect = None
        authorize.return_value = (True, False)
        with patch("mreg.signals.MQSender.send_event") as send:
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post("/api/v1/hosts/", {**payload, "contacts": ["bad"]}, format="json")
                self.assertEqual(response.status_code, 400)
            send.assert_not_called()
            self.assertFalse(Host.objects.filter(name=payload["name"]).exists())
            self.assertFalse(History.objects.filter(name=payload["name"]).exists())
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post("/api/v1/hosts/", payload)
                self.assertEqual(response.status_code, 201)
                send.assert_not_called()
            self.assertEqual([call.args[0]["action"] for call in send.call_args_list], ["host_created", "add_ip_to_host"])

    @patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE)
    def test_inline_ip_checks_exclusions_at_assignment(self):
        network = Network.objects.create(network="192.0.2.0/24")
        payload = {"name": "new.example.org", "ipaddress": "192.0.2.20", "contacts": ["new@example.org"]}

        def allow_after_exclusion(**kwargs):
            # An exclusion can be added while the policy request is in flight.
            network.excluded_ranges.create(start_ip="192.0.2.20", end_ip="192.0.2.30")
            return True, False

        with (
            patch("mreg.api.treetop._authorize_stack", side_effect=allow_after_exclusion) as authorize,
            patch("mreg.signals.MQSender.send_event") as send,
            self.captureOnCommitCallbacks(execute=True),
        ):
            response = self.client.post("/api/v1/hosts/", payload, format="json")
        authorize.assert_called_once()
        self.assertEqual(response.status_code, 400)
        self.assertIn("excluded range", response.json()["errors"][0]["detail"])
        self.assertFalse(Host.objects.filter(name=payload["name"]).exists())
        self.assertFalse(History.objects.filter(name=payload["name"]).exists())
        send.assert_not_called()

    def test_excluded_range_cannot_move_or_spoof_parent(self):
        first = Network.objects.create(network="192.0.2.0/24")
        other = Network.objects.create(network="198.51.100.0/24")
        path = f"/api/v1/networks/{first}/excluded_ranges/"
        authorize = self.deny_in_policy()
        authorize.return_value = (True, False)
        conflict = {"network": other.pk, "start_ip": "198.51.100.10", "end_ip": "198.51.100.11"}
        self.assertEqual(self.client.post(path, conflict).status_code, 400)
        self.assertEqual(self.client.post(path, {"start_ip": "192.0.2.10", "end_ip": "192.0.2.11"}).status_code, 201)
        item = first.excluded_ranges.get()
        self.assertEqual(self.client.patch(path + str(item.pk), conflict).status_code, 400)
        item.refresh_from_db()
        self.assertEqual(item.network_id, first.pk)
        for call in authorize.call_args_list:
            self.assertEqual(call.kwargs["root"].check.resource.attrs["network"], str(first.network))
        self.assertFalse(other.excluded_ranges.exists())

    def test_inline_contact_create_is_part_of_host_authorization(self):
        authorize = self.deny_in_policy()
        payload = {"name": "new.example.org", "ipaddress": "192.0.2.13", "contacts": ["person@example.org"]}
        response = self.client.post("/api/v1/hosts/", payload, format="json")
        self.assertEqual(response.status_code, 403)
        authorize.assert_called_once()
        self.assertEqual(
            [node.check.action for node in authorize.call_args.kwargs["root"].children],
            ["host_create", "ip_assignment", "host_contacts_create"],
        )
        self.assertFalse(Host.objects.filter(name=payload["name"]).exists())

    @patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE)
    @patch("mreg.api.treetop._authorize_stack", return_value=(True, False))
    def test_inline_contacts_preserve_host_history_format(self, authorize):
        name = "new.example.org"
        payload = {"name": name, "contacts": ["old@example.org"]}
        self.assertEqual(self.client.post("/api/v1/hosts/", payload, format="json").status_code, 201)
        entries = History.objects.filter(name=name, model="Host")
        self.assertEqual(json.loads(entries.get(action="create").data), {"name": name})

        path = f"/api/v1/hosts/{name}"
        self.assertEqual(self.client.patch(path, {"contacts": ["new@example.org"]}, format="json").status_code, 204)
        change = json.loads(entries.get(action="update").data)
        self.assertEqual(change["current_data"]["contacts"][0]["email"], "old@example.org")
        self.assertEqual(change["update"], {})
        self.assertEqual(Host.objects.get(name=name).get_contact_emails(), ["new@example.org"])

        legacy = {"contact": "legacy@example.org"}
        self.assertEqual(self.client.patch(path, legacy, format="json").status_code, 204)
        self.assertEqual(json.loads(entries.latest("id").data)["update"], legacy)
        self.assertEqual(authorize.call_count, 3)

    def test_inline_contacts_check_actual_additions_and_removals(self):
        self.host.add_contacts(["old@example.org"])
        authorize = self.deny_in_policy()
        path = f"/api/v1/hosts/{self.host.name}"
        for payload, actions in (
            ({"contacts": []}, ["host_contacts_delete"]),
            ({"contact": "new@example.org"}, ["host_contacts_create", "host_contacts_delete"]),
            ({"contacts": ["old@example.org", "new@example.org"]}, ["host_contacts_create"]),
        ):
            with self.subTest(payload=payload):
                self.assertEqual(self.client.patch(path, payload, format="json").status_code, 403)
                checks = authorize.call_args.kwargs["root"].children
                self.assertEqual([node.check.action for node in checks], ["host_update", *actions])
        authorize.return_value = (True, False)
        self.assertEqual(self.client.patch(path, {"comment": "multipart"}).status_code, 204)
        self.assertEqual(self.host.get_contact_emails(), ["old@example.org"])

    def test_registered_reads_resolve_parent_and_unknown_reads_fail_closed(self):
        authorize = self.deny_in_policy()
        Network.objects.create(network="192.0.2.0/24")
        for path, action, target in (
            ("networks/ip/192.0.2.10", "network_read", "192.0.2.0/24"),
            ("networks/192.0.2.0/24", "network_read", "192.0.2.0/24"),
            ("hostpolicy/roles/web/hosts/", "host_policy_role_read", "web"),
            ("hostgroups/core/hosts/", "host_group_read", "core"),
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get("/api/v1/" + path).status_code, 403)
                check = authorize.call_args.kwargs["root"].check
                self.assertEqual((check.action, check.resource.id), (action, target))
        request = APIRequestFactory().get("/")
        request.user = self.user
        self.assertFalse(IsAuthenticatedWithPolicy().has_permission(request, SimpleNamespace(kwargs={})))
        self.assertEqual(authorize.call_count, 4)

    @override_settings(SUPERUSER_GROUP=None, ADMINUSER_GROUP=None)
    def test_enforcement_skips_legacy_roles_and_grant_lookup(self):
        authorize = self.deny_in_policy()
        with patch.object(NetGroupRegexPermission, "find_perm", side_effect=AssertionError):
            self.assertEqual(self.client.patch("/api/v1/hosts/target.example.org", {"comment": "new"}).status_code, 403)
            self.assertEqual(self.client.post("/api/v1/labels/", {"name": "test"}).status_code, 403)
        self.assertEqual(authorize.call_count, 2)

    def test_network_deletion_preserves_frozen_cidr_grants(self):
        net = Network.objects.create(network="10.0.0.0/24")
        grant = NetGroupRegexPermission.objects.create(group="users", range=net.network, regex=".*")
        self.deny_in_policy()
        net.delete()
        self.assertTrue(NetGroupRegexPermission.objects.filter(pk=grant.pk).exists())

    def test_target_lookup_only_needs_host_addresses(self):
        permission = IsGrantedNetGroupRegexPermission()
        expected = (self.host.name, [self.ip.ipaddress])
        with self.assertNumQueries(1):
            self.assertEqual(permission._get_hostname_and_ips(self.host), expected)
        prefetched = Host.objects.prefetch_related("ipaddresses").get(pk=self.host.pk)
        with self.assertNumQueries(0):
            self.assertEqual(permission._get_hostname_and_ips(prefetched), expected)
