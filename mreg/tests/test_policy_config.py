from django.test import SimpleTestCase

from mreg.policy.config import (
    PolicyMode,
    resolve_policy_mode,
    validate_policy_configuration,
)


class PolicyConfigurationTests(SimpleTestCase):
    def test_explicit_policy_mode_takes_precedence(self) -> None:
        self.assertEqual(
            resolve_policy_mode(" enforce "),
            PolicyMode.ENFORCE,
        )

    def test_unset_mode_defaults_to_shadow(self):
        self.assertEqual(resolve_policy_mode(None), PolicyMode.SHADOW)

    def test_invalid_policy_mode_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "off, shadow, enforce"):
            resolve_policy_mode("invalid")

    def test_enforcement_requires_a_base_url(self) -> None:
        with self.assertRaisesRegex(ValueError, "MREG_POLICY_BASE_URL"):
            validate_policy_configuration(PolicyMode.ENFORCE, "")
        with self.assertRaisesRegex(ValueError, "MREG_POLICY_REVISION"):
            validate_policy_configuration(PolicyMode.ENFORCE, "http://policy")
        validate_policy_configuration(PolicyMode.ENFORCE, "http://policy", revision="a" * 64 + "." + "b" * 64 + "." + "c" * 64)
        validate_policy_configuration(PolicyMode.SHADOW, "")

    def test_invalid_policy_server_or_timeout_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "MREG_POLICY_BASE_URL"):
            validate_policy_configuration(PolicyMode.ENFORCE, "policy:9999")
        for params in ({"timeout": float("nan")}, {"timeout": 0}, {"reset": float("inf")}, {"failures": 0}):
            with self.subTest(params=params), self.assertRaises(ValueError):
                validate_policy_configuration(PolicyMode.SHADOW, "http://policy", **params)
