"""Synchronous TreeTop authorization for endpoint permission stacks."""

from __future__ import annotations

import atexit
import ipaddress
import logging
import os
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from time import monotonic
from typing import TypeAlias

from django.conf import settings
from django.views import View
import httpx
from prometheus_client import Counter, Gauge, Histogram
from rest_framework.request import Request
import structlog
from treetop_client.client import TreeTopClient
from treetop_client.models import (
    Action,
    AuthorizeResultBrief,
    PolicyVersion,
    Request as TreeTopRequest,
    Resource as TreeTopResource,
    ResourceAttribute,
    ResourceAttributeType,
    User as TreeTopUser,
)

from mreg.models.auth import MregAdminGroup, User as MregUser
from mreg.policy.config import PolicyMode
from mreg.policy.contracts import ENDPOINT_ATTRIBUTE_TYPES


logger = structlog.get_logger("mreg.policy.parity")

POLICY_MODE = PolicyMode(getattr(settings, "POLICY_MODE", "shadow"))
POLICY_BASE_URL = (getattr(settings, "POLICY_BASE_URL", "") or "").strip()
POLICY_NAMESPACE = ["MREG"]
POLICY_REVISION = settings.POLICY_REVISION
POLICY_MAX_BATCH_SIZE = settings.POLICY_MAX_BATCH_SIZE
POLICY_PARITY_LOG_DETAILS = getattr(settings, "POLICY_PARITY_LOG_DETAILS", False)
POLICY_TIMEOUT_SECONDS = getattr(settings, "POLICY_TIMEOUT_SECONDS", 5.0)
POLICY_CIRCUIT_FAILURES = getattr(settings, "POLICY_CIRCUIT_FAILURES", 5)
POLICY_CIRCUIT_RESET_SECONDS = getattr(settings, "POLICY_CIRCUIT_RESET_SECONDS", 30.0)


POLICY_DECISIONS_TOTAL = Counter(
    "mreg_policy_decisions_total",
    "Composite decisions returned by TreeTop.",
    ["decision"],
)
POLICY_LEGACY_DECISIONS_TOTAL = Counter(
    "mreg_policy_legacy_decisions_total",
    "Composite legacy decisions evaluated for policy comparison.",
    ["decision"],
)
POLICY_PARITY_RESULTS_TOTAL = Counter(
    "mreg_policy_parity_results_total",
    "Composite comparison outcomes between legacy and TreeTop.",
    ["revision", "operation", "result"],
)
# Initialize rare outcomes before the first scrape so increase() sees a first mismatch.
if POLICY_MODE == PolicyMode.SHADOW and POLICY_BASE_URL:
    for operation in ("read", "write"):
        for result in ("match", "legacy_deny_policy_allow", "legacy_allow_policy_deny", "error", "skipped"):
            POLICY_PARITY_RESULTS_TOTAL.labels(POLICY_REVISION or "unverified", operation, result)
POLICY_OVERSIZE_TOTAL = Counter("mreg_policy_oversize_total", "Stacks exceeding the configured batch limit.")
POLICY_AUTHORIZE_CALLS_TOTAL = Counter(
    "mreg_policy_authorize_calls_total",
    "Synchronous calls to the TreeTop authorize endpoint.",
    ["status"],
)
POLICY_FAILURES_TOTAL = Counter(
    "mreg_policy_failures_total",
    "Policy integration failures by stage.",
    ["stage"],
)
POLICY_ENFORCEMENT_RESULTS_TOTAL = Counter(
    "mreg_policy_enforcement_results_total",
    "Synchronous authoritative policy outcomes.",
    ["result"],
)
POLICY_MODE_INFO = Gauge(
    "mreg_policy_mode_info",
    "Configured MREG policy decision mode.",
    ["mode"],
)
POLICY_MODE_INFO.labels(mode=POLICY_MODE.value).set(1)
POLICY_AUTHORIZE_DURATION_SECONDS = Histogram(
    "mreg_policy_authorize_duration_seconds",
    "Duration of synchronous policy authorize calls.",
    ["status"],
    buckets=[0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
)
POLICY_STACK_SIZE = Histogram(
    "mreg_policy_stack_size",
    "Number of Cedar checks in one endpoint policy stack.",
    buckets=[1, 2, 3, 5, 8, 13, 21, 64, 128, 256, 512, 1024],
)
POLICY_STACK_CONFLICTS_TOTAL = Counter(
    "mreg_policy_stack_conflicts_total",
    "Attempts to evaluate two different endpoint policy stacks in one request.",
)
POLICY_CIRCUIT_OPEN = Gauge(
    "mreg_policy_circuit_open",
    "Whether this worker's synchronous TreeTop circuit is open.",
)


@dataclass(frozen=True, slots=True)
class PolicyResource:
    """One typed Cedar resource."""

    kind: str
    id: str
    attrs: Mapping[str, str]

    def __post_init__(self) -> None:
        if not self.kind.strip():
            raise ValueError("Policy resource kind cannot be empty")
        if not self.id:
            raise ValueError("Policy resource ID cannot be empty")
        if not self.attrs:
            raise ValueError("Policy resource attributes cannot be empty")


@dataclass(frozen=True, slots=True)
class PolicyCheck:
    """One action/resource leaf evaluated by Cedar."""

    action: str
    resource: PolicyResource

    def __post_init__(self) -> None:
        if not self.action.strip():
            raise ValueError("Policy action cannot be empty")


@dataclass(frozen=True, slots=True)
class PolicyLeaf:
    """Leaf in an endpoint permission tree."""

    check: PolicyCheck


@dataclass(frozen=True, slots=True)
class PolicyAll:
    """Require every child policy node to allow."""

    children: tuple[PolicyNode, ...]

    def __post_init__(self) -> None:
        if not self.children:
            raise ValueError("PolicyAll requires at least one child")


@dataclass(frozen=True, slots=True)
class PolicyAny:
    """Require at least one child policy node to allow."""

    children: tuple[PolicyNode, ...]

    def __post_init__(self) -> None:
        if not self.children:
            raise ValueError("PolicyAny requires at least one child")


PolicyNode: TypeAlias = PolicyLeaf | PolicyAll | PolicyAny


def policy_leaf(
    *,
    action: str,
    resource_kind: str,
    resource_id: str,
    resource_attrs: Mapping[str, str],
) -> PolicyLeaf:
    """Build one validated leaf without exposing wire-model details."""
    return PolicyLeaf(
        PolicyCheck(
            action=action,
            resource=PolicyResource(
                kind=resource_kind,
                id=str(resource_id),
                attrs=resource_attrs,
            ),
        )
    )


def policy_all(*nodes: PolicyNode) -> PolicyAll:
    return PolicyAll(tuple(nodes))


def policy_any(*nodes: PolicyNode) -> PolicyAny:
    return PolicyAny(tuple(nodes))


@dataclass(slots=True)
class _RequestPolicyState:
    fingerprint: tuple[object, ...] | None = None
    policy_decision: bool | None = None
    error: str | None = None


_REQUEST_POLICY_STATE_ATTRIBUTE = "_mreg_policy_state"
_shadow_disabled_depth: ContextVar[int] = ContextVar(
    "mreg_policy_shadow_disabled_depth",
    default=0,
)


class _SynchronousCircuitBreaker:
    """Thread-safe closed/open/half-open circuit for request-path calls."""

    def __init__(self, failure_threshold: int, reset_seconds: float) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.reset_seconds = max(0.1, float(reset_seconds))
        self._lock = threading.Lock()
        self._failures = 0
        self._open_until = 0.0
        self._probe_in_flight = False
        self._generation = 1

    def allow_call(self) -> int | None:
        """Return a generation so late responses cannot close a newer circuit."""
        with self._lock:
            if self._open_until:
                if monotonic() < self._open_until or self._probe_in_flight:
                    return None
                self._probe_in_flight = True
            return self._generation

    def success(self, generation: int) -> None:
        with self._lock:
            if generation != self._generation:
                return
            self._failures = 0
            if self._open_until:
                self._open_until = 0.0
                self._probe_in_flight = False
                POLICY_CIRCUIT_OPEN.set(0)

    def failure(self, generation: int) -> None:
        with self._lock:
            if generation != self._generation:
                return
            self._failures += 1
            if self._failures < self.failure_threshold:
                return
            self._generation += 1
            self._probe_in_flight = False
            self._open_until = monotonic() + self.reset_seconds
            POLICY_CIRCUIT_OPEN.set(1)
            failures = self._failures
        _safe_log(
            logging.ERROR,
            "policy_circuit_open",
            reset_seconds=self.reset_seconds,
            consecutive_failures=failures,
        )


_circuit = _SynchronousCircuitBreaker(POLICY_CIRCUIT_FAILURES, POLICY_CIRCUIT_RESET_SECONDS)
_client: TreeTopClient | None = None
_client_pid: int | None = None
_client_lock = threading.Lock()


def _get_treetop_client() -> TreeTopClient:
    global _client, _client_pid
    pid = os.getpid()
    with _client_lock:
        if _client is None or _client_pid != pid:
            if _client is not None:
                with suppress(Exception):
                    _client.close()
            _client = TreeTopClient(
                base_url=POLICY_BASE_URL,
                timeout=float(POLICY_TIMEOUT_SECONDS),
            )
            _client_pid = pid
        return _client


def close_policy_client() -> None:
    """Close transports owned by this process."""
    global _client, _client_pid
    with _client_lock:
        client = _client
        _client = None
        _client_pid = None
    if client is None:
        return
    with suppress(Exception):
        client.close()


atexit.register(close_policy_client)


def _safe_log(level: int, event: str, **context: object) -> None:
    with suppress(Exception):
        logger.log(level, event, **context)


def _record_failure(stage: str, error: str, **context: object) -> None:
    with suppress(Exception):
        POLICY_FAILURES_TOTAL.labels(stage=stage).inc()
    _safe_log(logging.ERROR, "policy_integration_error", stage=stage, error=error, **context)


@contextmanager
def disable_policy_parity():
    """Disable synchronous shadow comparisons in a narrow test scope."""
    token = _shadow_disabled_depth.set(_shadow_disabled_depth.get() + 1)
    try:
        yield
    finally:
        _shadow_disabled_depth.reset(token)


def _current_policy_mode() -> PolicyMode:
    return POLICY_MODE if isinstance(POLICY_MODE, PolicyMode) else PolicyMode(POLICY_MODE)


def policy_enforcement_enabled() -> bool:
    """Return whether TreeTop decisions are authoritative."""
    return _current_policy_mode() == PolicyMode.ENFORCE


def policy_shadow_enabled() -> bool:
    """Return whether synchronous shadow evaluation is active in this scope."""
    return bool(_current_policy_mode() == PolicyMode.SHADOW and POLICY_BASE_URL and _shadow_disabled_depth.get() == 0)


def policy_is_configured() -> bool:
    mode = _current_policy_mode()
    if mode == PolicyMode.OFF:
        return False
    if mode == PolicyMode.SHADOW:
        return policy_shadow_enabled()
    return True


def _corr_id(request: Request) -> str | None:
    return request.headers.get("X-Correlation-ID") or request.META.get("HTTP_X_CORRELATION_ID")


def _qualified_resource_kind(kind: str) -> str:
    return "::".join([*POLICY_NAMESPACE, kind])


def _build_resource_attrs(resource_attrs: Mapping[str, str]) -> dict[str, ResourceAttribute]:
    attrs: dict[str, ResourceAttribute] = {}
    for key, value in resource_attrs.items():
        normalized = str(value)
        cedar_type = ENDPOINT_ATTRIBUTE_TYPES.get(key)
        if cedar_type == "Bool":
            if normalized.lower() not in {"true", "false"}:
                raise ValueError(f"Policy attribute {key!r} must be a boolean")
            attrs[key] = ResourceAttribute.new(normalized.lower(), ResourceAttributeType.BOOLEAN)
        elif cedar_type == "ipaddr":
            attrs[key] = ResourceAttribute.new(str(ipaddress.ip_address(normalized)), ResourceAttributeType.IP)
        else:
            attrs[key] = ResourceAttribute.new(normalized, ResourceAttributeType.STRING)
    return attrs


def _build_policy_request(
    principal: TreeTopUser,
    check: PolicyCheck,
    *,
    request_id: str,
) -> TreeTopRequest:
    return TreeTopRequest(
        id=request_id,
        principal=principal,
        action=Action.new(check.action, POLICY_NAMESPACE),
        resource=TreeTopResource.new(
            kind=_qualified_resource_kind(check.resource.kind),
            id=check.resource.id,
            attrs=_build_resource_attrs(check.resource.attrs),
        ),
    )


def _iter_leaves(node: PolicyNode) -> Iterator[PolicyLeaf]:
    if isinstance(node, PolicyLeaf):
        yield node
        return
    for child in node.children:
        yield from _iter_leaves(child)


def _evaluate_tree(node: PolicyNode, decisions: Iterator[bool]) -> bool:
    if isinstance(node, PolicyLeaf):
        return next(decisions)
    values = tuple(_evaluate_tree(child, decisions) for child in node.children)
    if isinstance(node, PolicyAll):
        return all(values)
    return any(values)


def _node_fingerprint(node: PolicyNode) -> tuple[object, ...]:
    if isinstance(node, PolicyLeaf):
        resource = node.check.resource
        return (
            "leaf",
            node.check.action,
            resource.kind,
            resource.id,
            tuple(sorted((str(key), str(value)) for key, value in resource.attrs.items())),
        )
    return (
        "all" if isinstance(node, PolicyAll) else "any",
        tuple(_node_fingerprint(child) for child in node.children),
    )


def _request_policy_state(request: Request) -> _RequestPolicyState:
    """Return state owned by the underlying Django request."""
    owner = getattr(request, "_request", request)
    state = getattr(owner, _REQUEST_POLICY_STATE_ATTRIBUTE, None)
    if state is None:
        state = _RequestPolicyState()
        setattr(owner, _REQUEST_POLICY_STATE_ATTRIBUTE, state)
    return state


class _RejectedCheck(RuntimeError):
    """A failed item invalidates the whole tree, even inside an OR."""


def _result_decision(result: AuthorizeResultBrief) -> bool:
    if not result.is_success() or result.get_decision() is None or result.error is not None:
        raise _RejectedCheck(result.error or f"Authorization check failed with status={result.status}")
    return result.is_allowed()


def administrative_roles(groups: list[str]) -> set[MregAdminGroup]:
    """Map configured directory memberships to trusted, disjoint Cedar role IDs."""
    memberships = set(groups)
    roles = set()
    for role in MregAdminGroup:
        configured = getattr(settings, role.value, None)
        if isinstance(configured, str):
            configured = [configured]
        if configured and not memberships.isdisjoint(configured):
            roles.add(role)
    return roles


def _principal_groups(groups: list[str]) -> list[str]:
    return [f"group/{group}" for group in groups] + sorted(f"role/{role.name.lower()}" for role in administrative_roles(groups))


def policy_revision(version: PolicyVersion) -> str:
    return f"{version.hash}.{version.label_set}"


def _authorize_stack(
    *,
    request: Request,
    root: PolicyNode,
    context: dict[str, object],
) -> tuple[bool, bool]:
    """Return the authorization decision and whether it was cached."""
    user = MregUser.from_request(request)
    fingerprint = (user.username, tuple(user.group_list), _node_fingerprint(root))
    state = _request_policy_state(request)
    if state.fingerprint is not None:
        if state.fingerprint != fingerprint:
            with suppress(Exception):
                POLICY_STACK_CONFLICTS_TOTAL.inc()
            raise RuntimeError("A second different endpoint policy stack was evaluated in one request")
        if state.error is not None:
            raise RuntimeError(state.error)
        if state.policy_decision is None:
            raise RuntimeError("Cached endpoint policy stack has no decision")
        return state.policy_decision, True

    state.fingerprint = fingerprint
    if not POLICY_BASE_URL:
        state.error = "MREG_POLICY_BASE_URL is not configured"
        raise RuntimeError(state.error)
    # Build locally before reserving the only half-open probe. A malformed
    # attribute should neither strand that probe nor count as a service outage.
    size = sum(1 for _ in _iter_leaves(root))
    POLICY_STACK_SIZE.observe(size)
    if size > POLICY_MAX_BATCH_SIZE:
        POLICY_OVERSIZE_TOTAL.inc()
        state.error = f"Policy stack exceeds {POLICY_MAX_BATCH_SIZE} checks"
        raise _RejectedCheck(state.error)
    principal = TreeTopUser.new(str(user.username), POLICY_NAMESPACE, groups=_principal_groups(user.group_list))
    policy_requests = [
        _build_policy_request(principal, leaf.check, request_id=f"mreg-{index}") for index, leaf in enumerate(_iter_leaves(root))
    ]
    generation = _circuit.allow_call()
    if generation is None:
        state.error = "TreeTop circuit breaker is open"
        raise RuntimeError(state.error)

    started = monotonic()
    try:
        response = _get_treetop_client().authorize(
            policy_requests,
            correlation_id=_corr_id(request),
        )
        # The SDK validates count, order, request IDs and a consistent batch version.
        version = response.version
        context["policy_version"] = {
            "hash": version.hash,
            "label_set": version.label_set,
            "generation": version.generation,
            "loaded_at": version.loaded_at.isoformat(),
        }
        if POLICY_REVISION and policy_revision(version) != POLICY_REVISION.partition(".")[2]:
            raise RuntimeError("TreeTop returned a different policy or label revision")
        decisions = tuple(_result_decision(result) for result in response.results)
    except Exception as exc:
        if isinstance(exc, _RejectedCheck) or (isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in {400, 413, 422}):
            # A valid rejection also completes a half-open availability probe.
            _circuit.success(generation)
        else:
            _circuit.failure(generation)
        POLICY_AUTHORIZE_CALLS_TOTAL.labels(status="exception").inc()
        POLICY_AUTHORIZE_DURATION_SECONDS.labels(status="exception").observe(monotonic() - started)
        error = f"{type(exc).__name__}: {exc}"
        state.error = error
        raise RuntimeError(error) from exc

    _circuit.success(generation)
    POLICY_AUTHORIZE_CALLS_TOTAL.labels(status="success").inc()
    POLICY_AUTHORIZE_DURATION_SECONDS.labels(status="success").observe(monotonic() - started)
    policy_decision = _evaluate_tree(root, iter(decisions))
    state.policy_decision = policy_decision
    if POLICY_PARITY_LOG_DETAILS:
        context["checks"] = [
            {
                "action": leaf.check.action,
                "resource_kind": leaf.check.resource.kind,
                "resource_id": leaf.check.resource.id,
                "resource_attrs": dict(leaf.check.resource.attrs),
                "decision": decisions[index],
            }
            for index, leaf in enumerate(_iter_leaves(root))
        ]
    return policy_decision, False


def authorize_policy_stack(
    legacy_decision: bool,
    *,
    request: Request,
    root: PolicyNode,
    view: View | None = None,
    permission_class: str | None = None,
) -> bool:
    """Synchronously evaluate one endpoint stack and apply the configured mode."""
    mode = _current_policy_mode()
    legacy_decision = bool(legacy_decision)
    if not policy_is_configured():
        return legacy_decision

    context: dict[str, object] = {
        "path": request.path if POLICY_PARITY_LOG_DETAILS else getattr(getattr(request, "resolver_match", None), "route", None),
        "method": request.method,
        "permission": permission_class or (view and view.__class__.__name__),
        "view": view and view.__class__.__name__,
        "correlation_id": _corr_id(request),
        "mode": mode.value,
    }
    try:
        policy_decision, cached = _authorize_stack(request=request, root=root, context=context)
    except Exception as exc:
        error = str(exc) if POLICY_PARITY_LOG_DETAILS else type(exc.__cause__ or exc).__name__
        _record_failure("authorize", error, **context)
        if mode == PolicyMode.SHADOW:
            _record_parity(legacy_decision, None, error, context)
        if mode == PolicyMode.ENFORCE:
            with suppress(Exception):
                POLICY_ENFORCEMENT_RESULTS_TOTAL.labels(result="error_deny").inc()
            _safe_log(logging.CRITICAL, "policy_enforcement_failure", enforced_decision=False, error=error, **context)
            return False
        return legacy_decision

    if cached:
        return policy_decision if mode == PolicyMode.ENFORCE else legacy_decision
    if mode == PolicyMode.SHADOW:
        _record_parity(legacy_decision, policy_decision, None, context)
    if mode == PolicyMode.ENFORCE:
        with suppress(Exception):
            POLICY_ENFORCEMENT_RESULTS_TOTAL.labels(result="allow" if policy_decision else "deny").inc()
        return policy_decision
    return legacy_decision


def _comparison(method: str, result: str) -> None:
    operation = "read" if method in {"GET", "HEAD", "OPTIONS"} else "write"
    POLICY_PARITY_RESULTS_TOTAL.labels(POLICY_REVISION or "unverified", operation, result).inc()


def record_skipped_decision(request: Request) -> None:
    """Count early exits without including them in completed comparisons."""
    if policy_shadow_enabled():
        _comparison(request.method, "skipped")


def _record_parity(
    legacy_decision: bool,
    policy_decision: bool | None,
    error: str | None,
    context: dict[str, object],
) -> None:
    with suppress(Exception):
        POLICY_LEGACY_DECISIONS_TOTAL.labels(decision="allow" if legacy_decision else "deny").inc()
        policy_label = "error" if policy_decision is None else "allow" if policy_decision else "deny"
        POLICY_DECISIONS_TOTAL.labels(decision=policy_label).inc()
        if error is not None or policy_decision is None:
            result = "error"
        elif legacy_decision == policy_decision:
            result = "match"
        else:
            result = "legacy_deny_policy_allow" if policy_decision else "legacy_allow_policy_deny"
        _comparison(str(context["method"]), result)
        _safe_log(
            logging.INFO if result == "match" else logging.WARNING,
            "policy_stack_result",
            parity=result == "match",
            legacy_decision=legacy_decision,
            policy_decision=policy_decision,
            error=error,
            context=context,
        )
