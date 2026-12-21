"""Configuration contracts for TreeTop shadow and enforcement modes."""

from __future__ import annotations

from enum import StrEnum
from math import isfinite
import re
from urllib.parse import urlsplit


class PolicyMode(StrEnum):
    """How MREG uses TreeTop decisions."""

    OFF = "off"
    SHADOW = "shadow"
    ENFORCE = "enforce"


def resolve_policy_mode(raw: str | None) -> PolicyMode:
    """Shadow is inactive until a server URL is configured."""
    candidate = (raw or "").strip().lower() or PolicyMode.SHADOW
    try:
        return PolicyMode(candidate)
    except ValueError as exc:
        raise ValueError("MREG_POLICY_MODE must be one of: off, shadow, enforce") from exc


def validate_policy_configuration(
    mode: PolicyMode,
    base_url: str,
    *,
    timeout: float = 5.0,
    failures: int = 5,
    reset: float = 30.0,
    max_batch_size: int = 1024,
    revision: str = "",
) -> None:
    """Reject configurations that cannot provide authoritative decisions."""
    if mode == PolicyMode.ENFORCE and not base_url.strip():
        raise ValueError("MREG_POLICY_BASE_URL is required when MREG_POLICY_MODE=enforce")
    if mode == PolicyMode.OFF or not base_url.strip():
        return
    url = urlsplit(base_url)
    if url.scheme not in {"http", "https"} or not url.hostname or url.query or url.fragment or url.username is not None:
        raise ValueError("MREG_POLICY_BASE_URL must be an HTTP(S) base URL")
    if max_batch_size < 1:
        raise ValueError("MREG_POLICY_MAX_BATCH_SIZE must be positive")
    if mode == PolicyMode.ENFORCE or revision:
        validate_revision(revision)
    if not isfinite(timeout) or timeout <= 0:
        raise ValueError("MREG_POLICY_TIMEOUT_SECONDS must be finite and positive")
    if failures < 1 or not isfinite(reset) or reset <= 0:
        raise ValueError("TreeTop circuit thresholds must be finite and positive")


def validate_revision(revision: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}(?:\.[0-9a-f]{64}){2}", revision):
        raise ValueError("MREG_POLICY_REVISION must contain bundle-id.policy-hash.label-set-hash")
