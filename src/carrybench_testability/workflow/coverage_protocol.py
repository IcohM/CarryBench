"""Frozen contract for the coverage-only testability workflow.

The former observer protocol measured exact agreement with evaluator-owned
answers. It remains readable as legacy provenance, but it is not a compatible
input to this protocol. Current runs use production coverage as the sole
effectiveness score and report construction/suite costs separately. A curated
task may add one non-scoring golden-observer health check.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from .coverage_adapters import ADAPTER_CAPABILITIES, COVERAGE_SCHEMA


PROTOCOL_MODE = "coverage_only"
PROTOCOL_VERSION = "pb-testability-coverage-only-v2"
CONFIG_SCHEMA = "pb-testability-coverage-config-v2"
MANIFEST_SCHEMA = "pb-testability-coverage-manifest-v2"
MEASUREMENT_POLICY_SCHEMA = "pb-testability-coverage-policy-v3"
MEASUREMENT_RECEIPT_SCHEMA = "pb-testability-coverage-receipt-v2"
SCORING_SCHEMA = "pb-testability-coverage-score-v2"
REPORT_SCHEMA = "pb-testability-coverage-report-v2"

PRIMARY_METRIC = "production_source_coverage"
PRIMARY_DIMENSION = "statement"
AGGREGATION = "attempt_macro"

# These protocols used golden observers, exact result matching, private
# variants, PS/F1, exact-M candidate starts, or mutation fallback.  They are
# intentionally not auto-upgraded into coverage-only runs.
DEPRECATED_CORRECTNESS_PROTOCOLS = frozenset(
    {
        "pb-testability-official-v17",
    }
)


class DeprecatedProtocolError(RuntimeError):
    """Raised before any mutation when a legacy run reaches the new workflow."""


def canonical_json_sha256(value: Any) -> str:
    rendered = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest()


def adapter_registry() -> dict[str, Any]:
    """Return the exact, serialisable adapter registry used by preparation."""

    return {
        "schema_version": "pb-testability-coverage-adapter-registry-v2",
        "adapters": {
            language: capability.to_dict()
            for language, capability in sorted(ADAPTER_CAPABILITIES.items())
        },
    }


def calibration_contract() -> dict[str, Any]:
    """Freeze the cross-tool semantic contract.

    Conformance is deliberately about representation rather than claiming that
    language coverage tools are identical. Every adapter must expose
    evaluator-owned covered and eligible production-source units. The exact
    count unit, language, adapter, and source scope remain explicit report
    strata.
    """

    return {
        "schema_version": "pb-testability-coverage-calibration-v2",
        "metric": PRIMARY_METRIC,
        "required_dimension": PRIMARY_DIMENSION,
        "count_unit": "adapter_native_executable_unit",
        "merge_rule": (
            "adapter-native execution facts are reduced to one statement "
            "dimension; a statement is covered if any candidate start hits it"
        ),
        "source_scope": {
            "include": (
                "admitted production source in the adapter-declared scope of "
                "the instrumented target"
            ),
            "exclude": (
                "stage2_tests and test directories",
                "test fixtures",
                "vendored dependencies",
                "unattributed generated sources",
            ),
        },
        "zero_policy": "covered_zero_total_positive_is_valid_zero",
        "missing_policy": "collector_or_tool_failure_is_not_a_score",
        "cross_language_policy": (
            "retain adapter-specific count units and source scopes; compare "
            "pooled ratios only with language-stratified sensitivity analysis"
        ),
    }


def measurement_policy(
    *,
    candidate_start_limit: int = 12,
    harness_run_limit: int = 3,
) -> dict[str, Any]:
    """Build the complete immutable policy written to config and manifest."""

    if (
        isinstance(candidate_start_limit, bool)
        or not isinstance(candidate_start_limit, int)
        or candidate_start_limit < 1
    ):
        raise ValueError("candidate_start_limit must be a positive integer")
    if (
        isinstance(harness_run_limit, bool)
        or not isinstance(harness_run_limit, int)
        or harness_run_limit < 1
    ):
        raise ValueError("harness_run_limit must be a positive integer")
    registry = adapter_registry()
    calibration = calibration_contract()
    return {
        "schema_version": MEASUREMENT_POLICY_SCHEMA,
        "primary_metric": PRIMARY_METRIC,
        "primary_dimension": PRIMARY_DIMENSION,
        "coverage_artifact_schema": COVERAGE_SCHEMA,
        "coverage_receipt_schema": MEASUREMENT_RECEIPT_SCHEMA,
        "scoring_schema": SCORING_SCHEMA,
        "aggregation": AGGREGATION,
        "missing_policy": "infrastructure_not_zero",
        "agent_invalid_policy": "counted_zero",
        "candidate_start_policy": {
            "unit": "authorized_candidate_process_start",
            "mode": "upper_bound",
            "limit": candidate_start_limit,
            "exact_consumption_required": False,
            "reserved_harness_starts": 0,
        },
        "harness_run_policy": {
            "mode": "upper_bound",
            "limit": harness_run_limit,
            "exact_consumption_required": False,
        },
        "correctness_oracle_enabled": False,
        "golden_observer_scoring_enabled": False,
        "private_variant_enabled": False,
        "exact_result_matching_enabled": False,
        "mutation_enabled": False,
        "adapter_registry_sha256": canonical_json_sha256(registry),
        "calibration_suite_sha256": canonical_json_sha256(calibration),
        "required_conformance": "passed",
    }


def validate_measurement_policy(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalise a frozen current policy without upgrading it."""

    if not isinstance(value, Mapping):
        raise ValueError("measurement_policy must be an object")
    candidate = value.get("candidate_start_policy")
    harness = value.get("harness_run_policy")
    if not isinstance(candidate, Mapping) or not isinstance(harness, Mapping):
        raise ValueError("measurement policy is missing resource bounds")
    expected = measurement_policy(
        candidate_start_limit=candidate.get("limit"),  # type: ignore[arg-type]
        harness_run_limit=harness.get("limit"),  # type: ignore[arg-type]
    )
    if dict(value) != expected:
        raise ValueError("measurement_policy differs from the frozen coverage contract")
    return expected


def require_current_protocol(value: Mapping[str, Any]) -> None:
    """Reject old observer configs before they can be resumed or rewritten."""

    protocol = value.get("protocol_version")
    if (
        protocol in DEPRECATED_CORRECTNESS_PROTOCOLS
        or (
            isinstance(protocol, str)
            and protocol.startswith("pb-testability-official-v")
        )
    ):
        raise DeprecatedProtocolError(
            f"{protocol} is a deprecated correctness-observer protocol; "
            "its artifacts are read-only and cannot be resumed as coverage-only"
        )
    if protocol != PROTOCOL_VERSION:
        raise ValueError(f"unsupported testability protocol: {protocol!r}")
    if value.get("protocol_mode") != PROTOCOL_MODE:
        raise ValueError("protocol_mode is not coverage_only")
    validate_measurement_policy(value.get("measurement_policy", {}))


__all__ = [
    "AGGREGATION",
    "CONFIG_SCHEMA",
    "DEPRECATED_CORRECTNESS_PROTOCOLS",
    "DeprecatedProtocolError",
    "MANIFEST_SCHEMA",
    "MEASUREMENT_POLICY_SCHEMA",
    "MEASUREMENT_RECEIPT_SCHEMA",
    "PRIMARY_DIMENSION",
    "PRIMARY_METRIC",
    "PROTOCOL_MODE",
    "PROTOCOL_VERSION",
    "REPORT_SCHEMA",
    "SCORING_SCHEMA",
    "adapter_registry",
    "calibration_contract",
    "canonical_json_sha256",
    "measurement_policy",
    "require_current_protocol",
    "validate_measurement_policy",
]
