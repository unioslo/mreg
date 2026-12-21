"""Tests for synchronous endpoint policy stacks."""

from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.test import SimpleTestCase
import httpx
from treetop_client.client import TreeTopClient
from rest_framework.test import APIRequestFactory

from hostpolicy.api.permissions import IsSuperOrHostPolicyAdminOrReadOnly
from mreg.api.permissions import IsGrantedNetGroupRegexPermission
from mreg.api.treetop import (
    PolicyAll,
    PolicyAny,
    PolicyCheck,
    PolicyLeaf,
    PolicyResource,
    _SynchronousCircuitBreaker,
    _build_resource_attrs,
    authorize_policy_stack,
    close_policy_client,
    disable_policy_parity,
    policy_all,
    policy_any,
    policy_leaf,
    policy_shadow_enabled,
)
from mreg.policy.config import PolicyMode


class SynchronousPolicyStackTests(SimpleTestCase):
    def setUp(self) -> None:
        self.factory = APIRequestFactory()
        self.user = SimpleNamespace(username="alice", group_list=("users",))

    def _request(self):
        return self.factory.get(
            "/api/v1/hosts/",
            HTTP_X_CORRELATION_ID="test-correlation",
        )

    @staticmethod
    def _leaf(name: str = "host.example.org") -> PolicyLeaf:
        return policy_leaf(
            action="host_read",
            resource_kind="Host",
            resource_id=name,
            resource_attrs={"kind": "host", "name": name},
        )

    @staticmethod
    def _result(allowed: bool, index: int):
        result = Mock()
        result.index = index
        result.id = f"mreg-{index}"
        result.error = None
        result.is_success.return_value = True
        result.is_allowed.return_value = allowed
        return result

    def _client(self, *decisions: bool):
        client = Mock()
        client.authorize.return_value = SimpleNamespace(
            version=Mock(), results=[self._result(decision, index) for index, decision in enumerate(decisions)]
        )
        return client

    def test_policy_contracts_reject_empty_values(self) -> None:
        with self.assertRaisesRegex(ValueError, "kind"):
            PolicyResource("", "id", {"kind": "host"})
        with self.assertRaisesRegex(ValueError, "ID"):
            PolicyResource("Host", "", {"kind": "host"})
        with self.assertRaisesRegex(ValueError, "attributes"):
            PolicyResource("Host", "id", {})
        with self.assertRaisesRegex(ValueError, "action"):
            PolicyCheck("", PolicyResource("Host", "id", {"kind": "host"}))
        with self.assertRaisesRegex(ValueError, "at least one"):
            PolicyAll(())
        with self.assertRaisesRegex(ValueError, "at least one"):
            PolicyAny(())

    def test_resource_attributes_follow_contract_types(self) -> None:
        attrs = _build_resource_attrs({"selfAccess": "true", "ip": "192.0.2.1", "hostname": "true"})
        self.assertEqual(attrs["selfAccess"].type.value, "Bool")
        self.assertEqual(attrs["ip"].type.value, "Ip")
        self.assertEqual(attrs["hostname"].type.value, "String")
        with self.assertRaisesRegex(ValueError, "boolean"):
            _build_resource_attrs({"selfAccess": "yes"})

    def test_netgroup_targets_send_only_raw_hostname_and_ip(self) -> None:
        root = IsGrantedNetGroupRegexPermission()._target_policy_node(
            hostname="old.example.org",
            policy_name="new.example.org",
            ips=("192.0.2.10", "2001:db8::10"),
            action="host_update",
            resource_kind="Host",
            resource_id="old.example.org",
        )

        self.assertIsInstance(root, PolicyAny)
        self.assertEqual(
            [dict(child.check.resource.attrs) for child in root.children],
            [
                {"hostname": "new.example.org", "ip": "192.0.2.10"},
                {"hostname": "new.example.org", "ip": "2001:db8::10"},
            ],
        )

    @patch("hostpolicy.api.permissions.policy_is_configured", return_value=True)
    @patch("hostpolicy.api.permissions.authorize_policy_stack", return_value=True)
    @patch("hostpolicy.api.permissions.HostPolicyRole.objects")
    @patch("hostpolicy.api.permissions.Host.objects")
    def test_hostpolicy_membership_sends_exact_role_and_raw_host(self, host_objects, roles, authorize, configured) -> None:
        roles.filter.return_value.values_list.return_value = []
        host_objects.filter.return_value.values_list.return_value = ["192.0.2.10"]
        request = self.factory.post("/api/v1/hostpolicy/roles/web/hosts/")
        view = SimpleNamespace(kwargs={"name": "web", "host": "web-1.example.org"})

        self.assertTrue(
            IsSuperOrHostPolicyAdminOrReadOnly()._authorize_role_host_membership(
                request=request,
                view=view,
                legacy=True,
            )
        )

        root = authorize.call_args.kwargs["root"]
        self.assertIsInstance(root, PolicyAny)
        self.assertEqual(len(root.children), 1)
        leaf = root.children[0]
        self.assertEqual(leaf.check.resource.kind, "HostPolicyRole")
        self.assertEqual(leaf.check.resource.id, "web")
        self.assertEqual(
            dict(leaf.check.resource.attrs),
            {"hostname": "web-1.example.org", "ip": "192.0.2.10"},
        )

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_nested_stack_uses_one_batched_authorize_call(self, get_client, from_request) -> None:
        from_request.return_value = self.user
        client = self._client(True, False, True)
        get_client.return_value = client
        root = policy_all(
            policy_any(self._leaf("one.example.org"), self._leaf("two.example.org")),
            self._leaf("three.example.org"),
        )

        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
        ):
            self.assertTrue(authorize_policy_stack(False, request=self._request(), root=root))

        client.authorize.assert_called_once()
        requests = client.authorize.call_args.args[0]
        self.assertEqual(len(requests), 3)
        self.assertIs(requests[0].principal, requests[2].principal)
        self.assertEqual([request.id for request in requests], ["mreg-0", "mreg-1", "mreg-2"])

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_identical_stack_is_cached_inside_request(self, get_client, from_request) -> None:
        from_request.return_value = self.user
        client = self._client(True)
        get_client.return_value = client
        root = self._leaf()
        request = self._request()
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
        ):
            self.assertTrue(authorize_policy_stack(False, request=request, root=root))
            self.assertTrue(authorize_policy_stack(False, request=request, root=root))
        client.authorize.assert_called_once()

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_second_different_stack_denies_without_second_call(self, get_client, from_request) -> None:
        from_request.return_value = self.user
        client = self._client(True)
        get_client.return_value = client
        request = self._request()
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
        ):
            self.assertTrue(authorize_policy_stack(False, request=request, root=self._leaf("one")))
            self.assertFalse(authorize_policy_stack(True, request=request, root=self._leaf("two")))
        client.authorize.assert_called_once()

    @patch("mreg.api.treetop._get_treetop_client")
    def test_off_and_unconfigured_shadow_do_not_call_treetop(self, get_client) -> None:
        for mode in (PolicyMode.OFF, PolicyMode.SHADOW):
            with (
                patch("mreg.api.treetop.POLICY_MODE", mode),
                patch("mreg.api.treetop.POLICY_BASE_URL", ""),
            ):
                self.assertTrue(authorize_policy_stack(True, request=self._request(), root=self._leaf()))
        get_client.assert_not_called()

    def test_shadow_enabled_reflects_configuration_and_disable_scope(self) -> None:
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.SHADOW),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
        ):
            self.assertTrue(policy_shadow_enabled())
            with disable_policy_parity():
                self.assertFalse(policy_shadow_enabled())

        with patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE):
            self.assertFalse(policy_shadow_enabled())

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_shadow_calls_synchronously_but_returns_legacy(self, get_client, from_request) -> None:
        from_request.return_value = self.user
        get_client.return_value = self._client(True)
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.SHADOW),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
        ):
            self.assertFalse(authorize_policy_stack(False, request=self._request(), root=self._leaf()))
        get_client.return_value.authorize.assert_called_once()

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_enforce_returns_allow_and_deny(self, get_client, from_request) -> None:
        from_request.return_value = self.user
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
        ):
            get_client.return_value = self._client(True)
            self.assertTrue(authorize_policy_stack(False, request=self._request(), root=self._leaf()))
            get_client.return_value = self._client(False)
            self.assertFalse(authorize_policy_stack(True, request=self._request(), root=self._leaf()))

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_sdk_rejects_malformed_batches_and_item_failures_deny_even_inside_or(self, get_client, from_request):
        from_request.return_value = self.user
        version = {"hash": "a" * 64, "loaded_at": "2026-01-01T00:00:00Z", "label_set": "b" * 64, "generation": 1}
        allow = {"decision": "Allow", "policy_id": "approved", "version": version}
        first = {"index": 0, "id": "mreg-0", "status": "success", "result": allow}
        second = {**first, "index": 1, "id": "mreg-1"}
        failed = {"index": 1, "id": "mreg-1", "status": "failed", "error": "invalid input"}
        for results, failures in (
            ([second, first], 1),
            ([first, {**second, "id": "wrong"}], 1),
            ([first], 1),
            ([first, {**second, "result": {**allow, "version": {**version, "generation": 2}}}], 1),
            ([first, failed], 0),
        ):
            count = sum(item["status"] == "success" for item in results)
            payload = {"results": results, "successful": count, "failed": len(results) - count, "version": version}
            client = TreeTopClient(base_url="http://policy")
            get_client.return_value = client
            circuit = _SynchronousCircuitBreaker(1, 30)
            with (
                self.subTest(results=results),
                httpx.Client(
                    base_url="http://policy", transport=httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
                ) as http,
                patch.object(client, "_get_sync_client", return_value=http),
                patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
                patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
                patch("mreg.api.treetop._circuit", circuit),
            ):
                root = policy_any(self._leaf("one"), self._leaf("two"))
                self.assertFalse(authorize_policy_stack(True, request=self._request(), root=root))
                self.assertEqual(circuit._failures, failures)

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_large_batch_and_request_errors_do_not_trip_the_circuit(self, get_client, from_request):
        from_request.return_value = self.user
        client = self._client(*([True] * 1024))
        get_client.return_value = client
        circuit = _SynchronousCircuitBreaker(1, 30)
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
            patch("mreg.api.treetop._circuit", circuit),
        ):
            for size in (1024, 1025):
                root = policy_all(*(self._leaf(str(idx)) for idx in range(size)))
                self.assertEqual(authorize_policy_stack(True, request=self._request(), root=root), size == 1024)
            client.authorize.assert_called_once()
            for code in (400, 413, 422):
                circuit.failure(circuit.allow_call())
                circuit._open_until = 1
                client.authorize.side_effect = httpx.HTTPStatusError(
                    "request rejected", request=httpx.Request("POST", "http://policy"), response=httpx.Response(code)
                )
                self.assertFalse(authorize_policy_stack(True, request=self._request(), root=self._leaf()))
                self.assertIsNotNone(circuit.allow_call())
                self.assertFalse(circuit._probe_in_flight)
                self.assertEqual(circuit._failures, 0)

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_enforce_errors_deny_and_shadow_errors_use_legacy(self, get_client, from_request) -> None:
        from_request.return_value = self.user
        get_client.return_value.authorize.side_effect = RuntimeError("offline")
        with (
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
            patch("mreg.api.treetop._circuit", _SynchronousCircuitBreaker(5, 30)),
        ):
            with patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE):
                self.assertFalse(authorize_policy_stack(True, request=self._request(), root=self._leaf()))
            with (
                patch("mreg.api.treetop.POLICY_MODE", PolicyMode.SHADOW),
            ):
                self.assertTrue(authorize_policy_stack(True, request=self._request(), root=self._leaf()))

    @patch("mreg.api.treetop._get_treetop_client")
    def test_disable_helper_only_disables_shadow(self, get_client) -> None:
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.SHADOW),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
            disable_policy_parity(),
        ):
            self.assertTrue(authorize_policy_stack(True, request=self._request(), root=self._leaf()))
        get_client.assert_not_called()

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_disable_helper_cannot_bypass_enforcement(self, get_client, from_request) -> None:
        from_request.return_value = self.user
        get_client.return_value = self._client(False)
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
            disable_policy_parity(),
        ):
            self.assertFalse(authorize_policy_stack(True, request=self._request(), root=self._leaf()))
        get_client.return_value.authorize.assert_called_once()

    def test_circuit_opens_and_allows_one_half_open_probe(self) -> None:
        circuit = _SynchronousCircuitBreaker(2, 30)
        early = circuit.allow_call()
        circuit.failure(early)
        circuit.failure(circuit.allow_call())
        self.assertIsNone(circuit.allow_call())
        circuit.success(early)
        self.assertIsNone(circuit.allow_call())

        with patch("mreg.api.treetop.monotonic", return_value=circuit._open_until + 1):
            probe = circuit.allow_call()
            self.assertIsNotNone(probe)
            circuit.failure(early)
            self.assertIsNone(circuit.allow_call())
            circuit.success(probe)
            self.assertIsNotNone(circuit.allow_call())

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_invalid_local_data_does_not_block_half_open_probe(self, get_client, from_request):
        from_request.return_value = self.user
        get_client.return_value = self._client(True)
        circuit = _SynchronousCircuitBreaker(1, 1)
        circuit.failure(circuit.allow_call())
        invalid = policy_leaf(action="host_read", resource_kind="Host", resource_id="h", resource_attrs={"ip": "bad"})
        with (
            patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
            patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
            patch("mreg.api.treetop._circuit", circuit),
            patch("mreg.api.treetop.monotonic", return_value=circuit._open_until + 1),
        ):
            self.assertFalse(authorize_policy_stack(True, request=self._request(), root=invalid))
            self.assertTrue(authorize_policy_stack(False, request=self._request(), root=self._leaf()))
        get_client.return_value.authorize.assert_called_once()

    @patch("mreg.api.treetop.MregUser.from_request")
    @patch("mreg.api.treetop._get_treetop_client")
    def test_invalid_leaf_denies_entire_or_stack(self, get_client, from_request):
        from_request.return_value = self.user
        root = policy_any(self._leaf("one"), self._leaf("two"))
        for broken in ({"result": None}, {"error": "invalid"}):
            client = self._client(True, True)
            get_client.return_value = client
            result = client.authorize.return_value.results[1]
            if "result" in broken:
                result.get_decision.return_value = None
            else:
                result.configure_mock(**broken)
            with (
                self.subTest(broken=broken),
                patch("mreg.api.treetop.POLICY_MODE", PolicyMode.ENFORCE),
                patch("mreg.api.treetop.POLICY_BASE_URL", "http://policy"),
                patch("mreg.api.treetop._circuit", _SynchronousCircuitBreaker(1, 30)),
            ):
                self.assertFalse(authorize_policy_stack(True, request=self._request(), root=root))

    @patch("mreg.api.treetop._client_lock")
    def test_close_policy_client_is_safe_without_client(self, client_lock) -> None:
        client_lock.__enter__ = Mock()
        client_lock.__exit__ = Mock(return_value=False)
        with patch("mreg.api.treetop._client", None):
            close_policy_client()
