from unittest import mock

from django.test import SimpleTestCase

from mreg.policy.resources import (
    adapter_for_kind,
    crud_operation_from_method,
    policy_action_from_view,
    resource_id_from_view,
    resource_kind_from_view,
)
from mreg.policy.contracts import POLICY_ACTIONS, RESOURCE_CONTRACTS, render_cedar_schema


class Host:
    pass


class _ModelSerializer:
    class Meta:
        model = Host


class _ModelView:
    kwargs = {"pk": 42}

    @staticmethod
    def get_serializer_class():
        return _ModelSerializer


class PolicyContractTests(SimpleTestCase):
    def test_resource_kind_uses_serializer_model(self):
        self.assertEqual(
            resource_kind_from_view(view=_ModelView()),
            "Host",
        )

    def test_rendered_schema_contains_every_declared_contract(self):
        schema = render_cedar_schema()

        self.assertTrue(schema.startswith("namespace MREG {"))
        for contract in RESOURCE_CONTRACTS:
            self.assertIn(f"entity {contract.kind}", schema)
        for action in POLICY_ACTIONS:
            self.assertIn(f'"{action}"', schema)

    def test_resource_kind_supports_explicit_non_model_contract(self):
        view = mock.Mock(policy_resource_kind="Generic")
        view.get_serializer_class.side_effect = AttributeError

        self.assertEqual(
            resource_kind_from_view(view=view),
            "Generic",
        )

    def test_resource_kind_does_not_guess_from_view_name(self):
        class ReportList:
            @staticmethod
            def get_serializer_class():
                return object

        with self.assertRaisesRegex(ValueError, "Meta.model"):
            resource_kind_from_view(view=ReportList())

    def test_resource_id_has_stable_precedence(self):
        obj = Host()
        obj.pk = 7

        self.assertEqual(
            resource_id_from_view(
                kind="Host",
                view=_ModelView(),
                obj=obj,
                data={"id": 8},
            ),
            "7",
        )
        self.assertEqual(
            resource_id_from_view(
                kind="Host",
                view=_ModelView(),
                data={"id": 8},
            ),
            "42",
        )
        self.assertEqual(
            resource_id_from_view(kind="Host", view=_ModelView()),
            "42",
        )

    def test_unsupported_http_method_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "TRACE"):
            crud_operation_from_method("TRACE")

    def test_non_crud_action_is_an_explicit_view_contract(self):
        view = mock.Mock(policy_actions={"read": "host_contacts_read"})

        self.assertEqual(
            policy_action_from_view(
                view=view,
                resource_kind="Host",
                operation="read",
            ),
            "host_contacts_read",
        )

    def test_resource_attrs_cannot_override_canonical_kind(self):
        attrs = adapter_for_kind("BACnetID").attributes(
            {"kind": "spoofed", "value": 1, "name": "router", "requesterIsOwner": "true", "nameLabels": ["x"]},
        )

        self.assertEqual(attrs, {"kind": "bacnet_id", "name": "router"})

    def test_schema_restricts_actions_to_their_resource(self):
        schema = render_cedar_schema()
        host = schema.split('"host_read"', 1)[1].split(";", 1)[0]
        self.assertIn("resource: Host }", host)
        self.assertNotIn("Ipaddress", host)
