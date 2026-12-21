"""Configuration contracts for TreeTop shadow and enforcement modes."""

from __future__ import annotations

from enum import StrEnum
from math import isfinite
from urllib.parse import urlsplit


class PolicyMode(StrEnum):
    """How MREG uses TreeTop decisions."""

    OFF = "off"
    SHADOW = "shadow"
    ENFORCE = "enforce"


def resolve_policy_mode(raw: str | None, *, legacy_parity_enabled: bool) -> PolicyMode:
    """Resolve the explicit mode, falling back to the deprecated boolean."""
    candidate = (raw or "").strip().lower()
    if not candidate:
        candidate = PolicyMode.SHADOW if legacy_parity_enabled else PolicyMode.OFF
    try:
        return PolicyMode(candidate)
    except ValueError as exc:
        raise ValueError("MREG_POLICY_MODE must be one of: off, shadow, enforce") from exc


def validate_policy_configuration(mode: PolicyMode, base_url: str, *, timeout: float = 5.0, failures: int = 5, reset: float = 30.0) -> None:
    """Reject configurations that cannot provide authoritative decisions."""
    if mode == PolicyMode.ENFORCE and not base_url.strip():
        raise ValueError("MREG_POLICY_BASE_URL is required when MREG_POLICY_MODE=enforce")
    if mode == PolicyMode.OFF or not base_url.strip():
        return
    url = urlsplit(base_url)
    if url.scheme not in {"http", "https"} or not url.hostname or url.query or url.fragment:
        raise ValueError("MREG_POLICY_BASE_URL must be an HTTP(S) base URL")
    if not isfinite(timeout) or timeout <= 0:
        raise ValueError("MREG_POLICY_TIMEOUT_SECONDS must be finite and positive")
    if failures < 1 or not isfinite(reset) or reset <= 0:
        raise ValueError("TreeTop circuit thresholds must be finite and positive")
