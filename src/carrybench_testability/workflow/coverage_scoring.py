"""Strict scoring for the coverage-only testability protocol."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any

from .coverage_adapters import get_adapter_capability, validate_coverage_artifact
from .coverage_protocol import (
    AGGREGATION,
    MEASUREMENT_RECEIPT_SCHEMA,
    PRIMARY_DIMENSION,
    PRIMARY_METRIC,
    PROTOCOL_VERSION,
    SCORING_SCHEMA,
    canonical_json_sha256,
    validate_measurement_policy,
)


COLLECTED = "collected"
AGENT_INVALID = "agent_invalid"
TOOL_UNAVAILABLE = "tool_unavailable"
COLLECTOR_FAILED = "collector_failed"
MEASUREMENT_INVALID = "measurement_invalid"

INFRASTRUCTURE_STATUSES = frozenset(
    {TOOL_UNAVAILABLE, COLLECTOR_FAILED, MEASUREMENT_INVALID}
)
RECEIPT_STATUSES = frozenset({COLLECTED, AGENT_INVALID, *INFRASTRUCTURE_STATUSES})
_SHA256_LENGTH = 64


class CoverageScoringError(ValueError):
    """Raised when a supposedly trusted measurement violates its contract."""


def _sha256(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != _SHA256_LENGTH
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise CoverageScoringError(f"{field} must be a lowercase SHA-256")
    return value


def _identity(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise CoverageScoringError("identity must be an object")
    required = (
        "stage1_tree_sha256",
        "stage1_executable_sha256",
        "submission_tree_sha256",
        "workload_sha256",
    )
    if set(value) != set(required):
        raise CoverageScoringError(
            "identity must contain only Stage1, submission, and workload hashes"
        )
    return {field: _sha256(value[field], f"identity.{field}") for field in required}


def build_measurement_receipt(
    *,
    status: str,
    measurement_policy: Mapping[str, Any],
    identity: Mapping[str, Any],
    language: str,
    adapter: str,
    coverage: Mapping[str, Any] | None = None,
    reason: str | None = None,
    harness_receipt_sha256: str | None = None,
    instrumented_artifact_sha256: str | None = None,
    execution_ledger_sha256: str | None = None,
) -> dict[str, Any]:
    """Create one evaluator-owned, hash-bound measurement receipt."""

    policy = validate_measurement_policy(measurement_policy)
    if status not in RECEIPT_STATUSES:
        raise CoverageScoringError(f"unsupported measurement status: {status!r}")
    if not isinstance(language, str) or not language:
        raise CoverageScoringError("language is required")
    if not isinstance(adapter, str) or not adapter:
        raise CoverageScoringError("adapter is required")
    capability = get_adapter_capability(language)
    if adapter != capability.adapter:
        raise CoverageScoringError("adapter does not match the measurement language")
    if status == COLLECTED:
        if not isinstance(coverage, Mapping):
            raise CoverageScoringError("collected receipt requires coverage")
        errors = validate_coverage_artifact(coverage)
        if errors:
            raise CoverageScoringError("; ".join(errors))
        if coverage.get("language") != language or coverage.get("adapter") != adapter:
            raise CoverageScoringError(
                "coverage language/adapter differs from the measurement receipt"
            )
        workload = coverage.get("workload_sha256")
        expected_workload = identity.get("workload_sha256")
        if workload != expected_workload:
            raise CoverageScoringError(
                "coverage artifact workload hash differs from the receipt identity"
            )
    elif coverage is not None:
        raise CoverageScoringError("non-collected receipt must not contain coverage")
    if status != COLLECTED and (not isinstance(reason, str) or not reason.strip()):
        raise CoverageScoringError("non-collected receipt requires a reason")

    receipt: dict[str, Any] = {
        "schema_version": MEASUREMENT_RECEIPT_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "status": status,
        "measurement_policy_sha256": canonical_json_sha256(policy),
        "identity": _identity(identity),
        "language": language,
        "adapter": adapter,
        "conformance": {
            "status": "passed" if status in {COLLECTED, AGENT_INVALID} else "not_run",
            "calibration_suite_sha256": policy["calibration_suite_sha256"],
            "adapter_registry_sha256": policy["adapter_registry_sha256"],
            "primary_metric": PRIMARY_METRIC,
            "primary_dimension": PRIMARY_DIMENSION,
            "count_unit": capability.primary_count_unit,
        },
        "coverage": dict(coverage) if coverage is not None else None,
        "reason": reason.strip() if isinstance(reason, str) else None,
    }
    if harness_receipt_sha256 is not None:
        receipt["harness_receipt_sha256"] = _sha256(
            harness_receipt_sha256, "harness_receipt_sha256"
        )
    if instrumented_artifact_sha256 is not None:
        receipt["instrumented_artifact_sha256"] = _sha256(
            instrumented_artifact_sha256, "instrumented_artifact_sha256"
        )
    if execution_ledger_sha256 is not None:
        receipt["execution_ledger_sha256"] = _sha256(
            execution_ledger_sha256, "execution_ledger_sha256"
        )
    return receipt


def validate_measurement_receipt(
    receipt: Mapping[str, Any],
    *,
    measurement_policy: Mapping[str, Any],
    expected_identity: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate a receipt against the frozen run without accepting aliases."""

    policy = validate_measurement_policy(measurement_policy)
    if not isinstance(receipt, Mapping):
        raise CoverageScoringError("measurement receipt must be an object")
    if receipt.get("schema_version") != MEASUREMENT_RECEIPT_SCHEMA:
        raise CoverageScoringError("unsupported measurement receipt schema")
    if receipt.get("protocol_version") != PROTOCOL_VERSION:
        raise CoverageScoringError("measurement receipt protocol mismatch")
    if receipt.get("measurement_policy_sha256") != canonical_json_sha256(policy):
        raise CoverageScoringError("measurement policy hash mismatch")
    status = receipt.get("status")
    if status not in RECEIPT_STATUSES:
        raise CoverageScoringError("measurement receipt status is invalid")
    actual_identity = _identity(receipt.get("identity"))
    frozen_identity = _identity(expected_identity)
    if actual_identity != frozen_identity:
        raise CoverageScoringError("measurement identity differs from the frozen run")

    language = receipt.get("language")
    adapter = receipt.get("adapter")
    if not isinstance(language, str) or not language:
        raise CoverageScoringError("measurement receipt language is invalid")
    if not isinstance(adapter, str) or not adapter:
        raise CoverageScoringError("measurement receipt adapter is invalid")
    capability = get_adapter_capability(language)
    if adapter != capability.adapter:
        raise CoverageScoringError("measurement receipt adapter/language mismatch")
    conformance = receipt.get("conformance")
    if not isinstance(conformance, Mapping):
        raise CoverageScoringError("measurement receipt lacks conformance")
    if conformance.get("calibration_suite_sha256") != policy[
        "calibration_suite_sha256"
    ]:
        raise CoverageScoringError("calibration suite hash mismatch")
    if conformance.get("adapter_registry_sha256") != policy[
        "adapter_registry_sha256"
    ]:
        raise CoverageScoringError("adapter registry hash mismatch")
    if conformance.get("primary_metric") != PRIMARY_METRIC:
        raise CoverageScoringError("conformance primary metric mismatch")
    if conformance.get("primary_dimension") != PRIMARY_DIMENSION:
        raise CoverageScoringError("conformance primary dimension mismatch")
    if conformance.get("count_unit") != capability.primary_count_unit:
        raise CoverageScoringError("conformance count unit mismatch")
    for field in (
        "harness_receipt_sha256",
        "instrumented_artifact_sha256",
        "execution_ledger_sha256",
    ):
        if field in receipt:
            _sha256(receipt[field], field)

    coverage = receipt.get("coverage")
    if status == COLLECTED:
        if conformance.get("status") != policy["required_conformance"]:
            raise CoverageScoringError("coverage adapter conformance did not pass")
        if not isinstance(coverage, Mapping):
            raise CoverageScoringError("collected receipt lacks coverage")
        errors = validate_coverage_artifact(coverage)
        if errors:
            raise CoverageScoringError("; ".join(errors))
        if coverage.get("language") != language or coverage.get("adapter") != adapter:
            raise CoverageScoringError("coverage language/adapter mismatch")
        if coverage.get("workload_sha256") != actual_identity["workload_sha256"]:
            raise CoverageScoringError("coverage workload hash mismatch")
        dimension = coverage.get(PRIMARY_DIMENSION)
        if not isinstance(dimension, Mapping):
            raise CoverageScoringError(
                f"coverage lacks required {PRIMARY_DIMENSION} dimension"
            )
    else:
        if coverage is not None:
            raise CoverageScoringError("non-collected receipt contains coverage")
        if status == AGENT_INVALID:
            if conformance.get("status") != policy["required_conformance"]:
                raise CoverageScoringError("agent-invalid receipt lacks conformance")
        elif conformance.get("status") != "not_run":
            raise CoverageScoringError("infrastructure receipt has invalid conformance")
        reason = receipt.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise CoverageScoringError("non-collected receipt lacks a reason")
    return dict(receipt)


def score_measurement_receipt(
    receipt: Mapping[str, Any],
    *,
    measurement_policy: Mapping[str, Any],
    expected_identity: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the sole per-attempt primary score."""

    validated = validate_measurement_receipt(
        receipt,
        measurement_policy=measurement_policy,
        expected_identity=expected_identity,
    )
    status = str(validated["status"])
    capability = get_adapter_capability(str(validated["language"]))
    if status == COLLECTED:
        dimension = validated["coverage"][PRIMARY_DIMENSION]
        value = float(dimension["ratio"])
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            raise CoverageScoringError("coverage ratio is outside [0, 1]")
        covered = int(dimension["covered"])
        total = int(dimension["total"])
        score_status = COLLECTED
        counted = True
        source_scope: Mapping[str, Any] | None = validated["coverage"]["source_scope"]
    elif status == AGENT_INVALID:
        value = 0.0
        covered = None
        total = None
        score_status = AGENT_INVALID
        counted = True
        source_scope = None
    else:
        value = None
        covered = None
        total = None
        score_status = status
        counted = False
        source_scope = None
    return {
        "schema_version": SCORING_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "metric": PRIMARY_METRIC,
        "dimension": PRIMARY_DIMENSION,
        "status": score_status,
        "counted": counted,
        "value": value,
        "covered": covered,
        "total": total,
        "language": validated["language"],
        "adapter": validated["adapter"],
        "count_unit": capability.primary_count_unit,
        "source_scope": dict(source_scope) if source_scope is not None else None,
        "reason": validated.get("reason"),
        "measurement_receipt_sha256": canonical_json_sha256(validated),
    }


def validate_score(score: Mapping[str, Any]) -> dict[str, Any]:
    """Validate one canonical score before it can enter an aggregate."""

    if not isinstance(score, Mapping):
        raise CoverageScoringError("score must be an object")
    if score.get("schema_version") != SCORING_SCHEMA:
        raise CoverageScoringError("score schema mismatch")
    if score.get("protocol_version") != PROTOCOL_VERSION:
        raise CoverageScoringError("score protocol mismatch")
    if score.get("metric") != PRIMARY_METRIC or score.get("dimension") != PRIMARY_DIMENSION:
        raise CoverageScoringError("score metric contract mismatch")
    status = score.get("status")
    if status not in RECEIPT_STATUSES:
        raise CoverageScoringError("score status is invalid")
    counted = score.get("counted")
    if not isinstance(counted, bool):
        raise CoverageScoringError("score counted must be a boolean")
    value = score.get("value")
    if status == COLLECTED:
        if not counted:
            raise CoverageScoringError("collected score must be counted")
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(float(value))
            or not 0.0 <= float(value) <= 1.0
        ):
            raise CoverageScoringError("collected score value is invalid")
        covered = score.get("covered")
        total = score.get("total")
        if (
            isinstance(covered, bool)
            or not isinstance(covered, int)
            or isinstance(total, bool)
            or not isinstance(total, int)
            or total <= 0
            or covered < 0
            or covered > total
            or abs(float(value) - covered / total) > 1e-9
        ):
            raise CoverageScoringError("collected score counts are invalid")
    elif status == AGENT_INVALID:
        if not counted or value != 0.0 or score.get("covered") is not None or score.get("total") is not None:
            raise CoverageScoringError("agent-invalid score must be counted zero")
    else:
        if counted or value is not None or score.get("covered") is not None or score.get("total") is not None:
            raise CoverageScoringError("infrastructure score must be uncounted null")
    if not isinstance(score.get("language"), str) or not score["language"]:
        raise CoverageScoringError("score language is invalid")
    if not isinstance(score.get("adapter"), str) or not score["adapter"]:
        raise CoverageScoringError("score adapter is invalid")
    capability = get_adapter_capability(str(score["language"]))
    if score["adapter"] != capability.adapter:
        raise CoverageScoringError("score adapter/language mismatch")
    if score.get("count_unit") != capability.primary_count_unit:
        raise CoverageScoringError("score count unit mismatch")
    source_scope = score.get("source_scope")
    if status == COLLECTED:
        if not isinstance(source_scope, Mapping):
            raise CoverageScoringError("collected score lacks source scope")
    elif source_scope is not None:
        raise CoverageScoringError("non-collected score must not contain source scope")
    return dict(score)


def aggregate_scores(scores: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Macro-average attempt ratios; never pool adapter-native denominators."""

    values: list[float] = []
    counts: dict[str, int] = {}
    language_groups: dict[str, dict[str, Any]] = {}
    for score in scores:
        score = validate_score(score)
        status = str(score.get("status"))
        counts[status] = counts.get(status, 0) + 1
        language = str(score["language"])
        group = language_groups.setdefault(
            language,
            {
                "values": [],
                "status_counts": {},
                "count_units": set(),
                "n_total": 0,
            },
        )
        group["n_total"] += 1
        group["status_counts"][status] = group["status_counts"].get(status, 0) + 1
        group["count_units"].add(str(score["count_unit"]))
        value = score.get("value")
        if score.get("counted") is True:
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(float(value))
                or not 0.0 <= float(value) <= 1.0
            ):
                raise CoverageScoringError("counted score has an invalid value")
            values.append(float(value))
            group["values"].append(float(value))
        elif value is not None:
            raise CoverageScoringError("uncounted score must have value null")
    total = sum(counts.values())
    missing = total - len(values)
    return {
        "schema_version": SCORING_SCHEMA,
        "metric": PRIMARY_METRIC,
        "aggregation": AGGREGATION,
        "value": sum(values) / len(values) if values else None,
        "n_scored": len(values),
        "n_total": total,
        "n_missing": missing,
        "complete": missing == 0,
        "status_counts": dict(sorted(counts.items())),
        "by_language": {
            language: {
                "value": (
                    sum(group["values"]) / len(group["values"])
                    if group["values"]
                    else None
                ),
                "n_scored": len(group["values"]),
                "n_total": group["n_total"],
                "n_missing": group["n_total"] - len(group["values"]),
                "complete": group["n_total"] == len(group["values"]),
                "status_counts": dict(sorted(group["status_counts"].items())),
                "count_units": sorted(group["count_units"]),
            }
            for language, group in sorted(language_groups.items())
        },
    }


__all__ = [
    "AGENT_INVALID",
    "COLLECTED",
    "COLLECTOR_FAILED",
    "CoverageScoringError",
    "INFRASTRUCTURE_STATUSES",
    "MEASUREMENT_INVALID",
    "TOOL_UNAVAILABLE",
    "aggregate_scores",
    "build_measurement_receipt",
    "score_measurement_receipt",
    "validate_score",
    "validate_measurement_receipt",
]
