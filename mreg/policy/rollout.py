"""Prometheus-backed TreeTop rollout readiness evaluation."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import re

from urllib.parse import urlencode
from urllib.request import urlopen

from mreg.policy.config import validate_revision


@dataclass(frozen=True, slots=True)
class RolloutThresholds:
    min_comparisons: int = 10_000
    max_mismatch_rate: float = 0.001
    max_error_rate: float = 0.001


@dataclass(frozen=True, slots=True)
class RolloutSnapshot:
    comparisons: float
    mismatches: float
    errors: float
    writes: float = 0
    new_write_allows: float = 0
    skipped: float = 0

    @property
    def mismatch_rate(self) -> float:
        return self.mismatches / self.comparisons if self.comparisons else 0.0

    @property
    def error_rate(self) -> float:
        total = self.comparisons + self.errors
        return self.errors / total if total else 0.0


@dataclass(frozen=True, slots=True)
class RolloutEvaluation:
    ready: bool
    reasons: tuple[str, ...]


def evaluate_rollout(snapshot: RolloutSnapshot, thresholds: RolloutThresholds) -> RolloutEvaluation:
    """Evaluate every rollout gate and return all failures at once."""
    if not all(
        math.isfinite(value) and value >= 0
        for value in (
            snapshot.comparisons,
            snapshot.mismatches,
            snapshot.errors,
            snapshot.writes,
            snapshot.new_write_allows,
            snapshot.skipped,
        )
    ):
        return RolloutEvaluation(False, ("invalid Prometheus counts",))
    if snapshot.mismatches > snapshot.comparisons:
        return RolloutEvaluation(False, ("mismatch count exceeds total comparisons",))
    if thresholds.min_comparisons < 1 or not all(0 <= rate <= 1 for rate in (thresholds.max_mismatch_rate, thresholds.max_error_rate)):
        return RolloutEvaluation(False, ("invalid rollout thresholds",))
    reasons: list[str] = []
    if snapshot.writes < 1 or snapshot.writes > snapshot.comparisons:
        reasons.append("missing or invalid write comparisons")
    if snapshot.new_write_allows > 0:
        reasons.append("TreeTop allowed a write denied by legacy permissions")
    if snapshot.comparisons < thresholds.min_comparisons:
        reasons.append(f"comparisons {snapshot.comparisons:g} < {thresholds.min_comparisons}")
    if snapshot.mismatch_rate > thresholds.max_mismatch_rate:
        reasons.append(f"mismatch rate {snapshot.mismatch_rate:.6f} > {thresholds.max_mismatch_rate:.6f}")
    if snapshot.error_rate > thresholds.max_error_rate:
        reasons.append(f"error rate {snapshot.error_rate:.6f} > {thresholds.max_error_rate:.6f}")
    return RolloutEvaluation(ready=not reasons, reasons=tuple(reasons))


def _prometheus_value(base_url: str, query: str, timeout: float) -> float:
    endpoint = f"{base_url.rstrip('/')}/api/v1/query?{urlencode({'query': query})}"
    with urlopen(endpoint, timeout=timeout) as response:  # noqa: S310 - operator-provided Prometheus URL
        payload = json.load(response)
    if payload.get("status") != "success":
        raise RuntimeError(f"Prometheus query failed: {payload}")
    results = payload["data"]["result"]
    if not isinstance(results, list) or len(results) > 1:
        raise RuntimeError("Expected a single aggregate Prometheus result")
    if not results:
        return 0.0
    return float(results[0]["value"][1])


def fetch_rollout_snapshot(
    prometheus_url: str,
    *,
    job: str,
    revision: str,
    window: str = "24h",
    timeout: float = 10.0,
) -> RolloutSnapshot:
    """Read the composite parity signals required by the rollout gate."""
    validate_revision(revision)
    if not job.strip() or not re.fullmatch(r"[1-9][0-9]*[smhdw]", window):
        raise ValueError("Specify a Prometheus job and a positive window such as 24h")
    scope = f'job={json.dumps(job)},revision="{revision}"'

    def query(results: str, *, writes: bool = False) -> str:
        operation = ',operation="write"' if writes else ""
        selector = f'{scope},result=~"{results}"{operation}'
        return f"sum(increase(mreg_policy_parity_results_total{{{selector}}}[{window}]))"

    mismatches = "legacy_deny_policy_allow|legacy_allow_policy_deny"
    queries = {
        "comparisons": query(f"match|{mismatches}"),
        "mismatches": query(mismatches),
        "errors": query("error"),
        "writes": query(f"match|{mismatches}", writes=True),
        "new_write_allows": query("legacy_deny_policy_allow", writes=True),
        "skipped": query("skipped"),
    }
    values = {name: _prometheus_value(prometheus_url, query, timeout) for name, query in queries.items()}
    return RolloutSnapshot(**values)
