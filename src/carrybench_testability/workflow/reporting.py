"""Legacy v17 PS/F1 report generation from testability run manifests.

This module consumes only structured run records.  It does not discover raw
experiments and never writes into the exploratory ``analysis`` tree.

Deprecated for new experiments; see ``coverage_reporting.py``.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .hidden import HIDDEN_CASE_SET_ID
from .protocol import (
    HIDDEN_REPLAY_INPUTS,
    PROTOCOL_MODE,
    PROTOCOL_VERSION,
    REPLAY_INPUT_POLICY,
    REPLAY_VERSION,
    SANDBOX_VERSION,
    authoring_budget_policy,
    execution_limits,
    executor_security,
    replay_limits,
    sandbox_compatibility,
    scoring_validity_boundary,
    stage2_limits,
    source_limits,
    submission_limits,
    tool_policy,
)
from .stage1_reference import stage1_admission_policy
from .scoring import SCORING_SCHEMA, aggregate_quality_metrics


JsonObject = dict[str, Any]
REPORT_SCHEMA = "pb-testability-report-v7"


def _mean(values: Sequence[float]) -> float | None:
    return sum(values) / len(values) if values else None


def _comparison(attempt: Mapping[str, Any]) -> Mapping[str, Any]:
    value = attempt.get("comparison")
    if isinstance(value, Mapping):
        return value
    # A comparison itself is also a useful input to aggregate_attempts.
    if (
        "requirement_groups" in attempt
        or "semantic_slots" in attempt
        or "observation_fields" in attempt
    ):
        return attempt
    return {}


def _contract(attempt: Mapping[str, Any]) -> Mapping[str, Any]:
    direct = attempt.get("stage2_run_contract")
    if isinstance(direct, Mapping):
        return direct
    nested = _comparison(attempt).get("stage2_run_contract")
    return nested if isinstance(nested, Mapping) else {}


def _first(attempt: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in attempt and attempt[key] is not None:
            return attempt[key]
    return None


def _is_counted(attempt: Mapping[str, Any]) -> bool:
    if attempt.get("official_protocol_valid") is not True:
        return False
    direct = _first(attempt, "counted_in_denominator", "counted")
    if direct is not None:
        return direct is True
    return _contract(attempt).get("counted_in_denominator") is True


def _attempt_completed(attempt: Mapping[str, Any]) -> bool:
    direct = _first(attempt, "attempt_completed", "completed")
    if direct is not None:
        return direct is True
    contract_value = _contract(attempt).get("attempt_completed")
    if contract_value is not None:
        return contract_value is True
    return _comparison(attempt).get("harness_completed") is True


def _attempt_score_eligible(attempt: Mapping[str, Any]) -> bool:
    """Return whether an officially counted attempt may receive credit."""

    if not _attempt_completed(attempt):
        return False
    comparison = _comparison(attempt)
    if (
        "harness_completed" in comparison
        and comparison.get("harness_completed") is not True
    ):
        return False
    failures = attempt.get("attempt_failures")
    if isinstance(failures, Sequence) and not isinstance(failures, (str, bytes)):
        if failures:
            return False
    contract = _contract(attempt)
    contract_failures = contract.get("attempt_failures")
    if isinstance(contract_failures, Sequence) and not isinstance(
        contract_failures, (str, bytes)
    ):
        if contract_failures:
            return False
    if attempt.get("clean_replay_ok") is False:
        return False
    if contract.get("clean_replay_ok") is False:
        return False
    return True


def _has_extra_requirement_groups(attempt: Mapping[str, Any]) -> bool:
    comparison = _comparison(attempt)
    groups = comparison.get("requirement_groups")
    return isinstance(groups, Mapping) and bool(groups.get("extra"))


def _primary_recall(attempt: Mapping[str, Any]) -> float | None:
    if not _attempt_score_eligible(attempt):
        return 0.0
    direct = _first(
        attempt,
        "testability_progress_score",
        "official_primary_recall",
        "primary_group_recall",
        "macro_primary_recall",
    )
    if direct is not None:
        return 0.0 if _has_extra_requirement_groups(attempt) else float(direct)

    contract = _contract(attempt)
    contract_value = contract.get("primary_group_recall")
    if contract_value is not None:
        return 0.0 if _has_extra_requirement_groups(attempt) else float(contract_value)

    comparison = _comparison(attempt)
    groups = comparison.get("requirement_groups")
    if isinstance(groups, Mapping) and groups.get("recall") is not None:
        # The evaluator is intentionally policy-free.  When a manifest embeds
        # only its output, retain the historical completion gate here.
        if _has_extra_requirement_groups(attempt):
            return 0.0
        return float(groups["recall"])
    return None


def _requirement_counts(
    attempt: Mapping[str, Any],
) -> tuple[int | None, int | None, int | None]:
    matched = _first(attempt, "requirement_matched", "primary_groups_matched")
    total = _first(attempt, "requirement_total", "primary_groups_total")
    observed = _first(attempt, "requirement_observed")
    comparison = _comparison(attempt)
    progress = comparison.get("testability_progress")
    if isinstance(progress, Mapping):
        if matched is None:
            matched = progress.get("matched_requirements")
            if matched is not None and not _attempt_score_eligible(attempt):
                matched = 0
        if total is None:
            total = progress.get("total_requirements")
        if observed is None:
            observed = progress.get("observed_requirements")
    groups = comparison.get("requirement_groups")
    if isinstance(groups, Mapping):
        if matched is None:
            matched = groups.get("matched")
            if matched is not None and not _attempt_score_eligible(attempt):
                matched = 0
            if matched is not None and _has_extra_requirement_groups(attempt):
                matched = 0
        if total is None:
            total = groups.get("total", groups.get("expected_total"))
        if observed is None:
            observed = groups.get("observed_total")
    if matched is not None and (
        not _attempt_score_eligible(attempt)
        or _has_extra_requirement_groups(attempt)
    ):
        matched = 0
    return (
        int(matched) if matched is not None else None,
        int(total) if total is not None else None,
        int(observed) if observed is not None else None,
    )


def _observation_metric(attempt: Mapping[str, Any]) -> Mapping[str, Any]:
    direct = attempt.get("observation_fields")
    if isinstance(direct, Mapping):
        return direct
    comparison = _comparison(attempt)
    value = comparison.get("observation_fields")
    if isinstance(value, Mapping):
        return value
    # Compatibility for archived comparisons. New reports never expose this
    # key; it is only an input fallback for old manifests.
    value = comparison.get("semantic_slots")
    return value if isinstance(value, Mapping) else {}


def _observation_field_score(attempt: Mapping[str, Any]) -> float | None:
    if not _attempt_score_eligible(attempt):
        return 0.0
    direct = _first(attempt, "observation_field_f1")
    if direct is not None:
        return float(direct)
    comparison = _comparison(attempt)
    direct = comparison.get("observation_field_f1")
    if direct is not None:
        return float(direct)
    metric = _observation_metric(attempt)
    value = metric.get("f1", metric.get("score"))
    return float(value) if value is not None else None


def _observation_counts(
    attempt: Mapping[str, Any],
) -> tuple[int | None, int | None, int | None]:
    metric = _observation_metric(attempt)
    if not metric:
        return None, None, None
    matched = _first(attempt, "observation_field_matched")
    expected = _first(attempt, "observation_field_total")
    observed = _first(attempt, "observation_field_observed")
    if matched is None:
        matched = metric.get("matched", metric.get("raw_matched_diagnostic"))
    if expected is None:
        expected = metric.get(
            "expected", metric.get("expected_total", metric.get("total"))
        )
    if observed is None:
        observed = metric.get("observed", metric.get("observed_total"))
    if not _attempt_score_eligible(attempt) and matched is not None:
        matched = 0
    return (
        int(matched) if matched is not None else None,
        int(expected) if expected is not None else None,
        int(observed) if observed is not None else None,
    )


def _exact(attempt: Mapping[str, Any], field: str) -> bool:
    direct = attempt.get(field)
    if direct is not None:
        return direct is True
    return _comparison(attempt).get(field) is True


def _diagnostics(attempt: Mapping[str, Any]) -> Mapping[str, Any]:
    value = attempt.get("diagnostics")
    return value if isinstance(value, Mapping) else {}


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _sum_diagnostic(
    attempts: Sequence[Mapping[str, Any]], path: tuple[str, ...]
) -> float:
    total = 0.0
    for attempt in attempts:
        value: Any = _diagnostics(attempt)
        for key in path:
            value = value.get(key) if isinstance(value, Mapping) else None
        number = _number(value)
        if number is not None:
            total += number
    return total


def _replay_diagnostic_totals(
    attempts: Sequence[Mapping[str, Any]], field: str
) -> float:
    total = 0.0
    for attempt in attempts:
        replay_values = _diagnostics(attempt).get("replay", [])
        if not isinstance(replay_values, Sequence) or isinstance(
            replay_values, (str, bytes)
        ):
            continue
        for item in replay_values:
            if isinstance(item, Mapping):
                number = _number(item.get(field))
                if number is not None:
                    total += number
    return total


def aggregate_attempts(attempts: Sequence[Mapping[str, Any]]) -> JsonObject:
    """Aggregate recorded attempts using the explicit counting decision.

    The nested ``score`` object is the only semantic result surface. It contains
    the two official metrics: exact requirement-group progress and observation-
    field F1. Macro values average attempt scores; micro values pool the same
    completion-gated matched/expected/observed counts. Schema, whole-vector,
    source, and execution-budget evidence stays under ``protocol_diagnostics``.
    """

    recorded = list(attempts)
    counted = [attempt for attempt in recorded if _is_counted(attempt)]
    primary = [
        value
        for attempt in counted
        if (value := _primary_recall(attempt)) is not None
    ]
    requirement_counts = [_requirement_counts(attempt) for attempt in counted]
    matched = sum(
        value for value, _, _ in requirement_counts if value is not None
    )
    total = sum(value for _, value, _ in requirement_counts if value is not None)
    requirement_observed = sum(
        value for _, _, value in requirement_counts if value is not None
    )
    field_scores = [
        value
        for attempt in counted
        if (value := _observation_field_score(attempt)) is not None
    ]
    field_counts = [_observation_counts(attempt) for attempt in counted]
    field_matched = sum(
        value for value, _, _ in field_counts if value is not None
    )
    field_expected = sum(value for _, value, _ in field_counts if value is not None)
    field_observed = sum(value for _, _, value in field_counts if value is not None)
    schema_exact = sum(_exact(attempt, "schema_exact") for attempt in counted)
    whole_exact = sum(
        _exact(attempt, "whole_vector_exact") for attempt in counted
    )
    counted_total = len(counted)

    diagnostic_attempts = [
        attempt for attempt in recorded if _diagnostics(attempt)
    ]
    authoring_used = _sum_diagnostic(
        diagnostic_attempts, ("authoring", "candidate_budget", "used")
    )
    authoring_limit = _sum_diagnostic(
        diagnostic_attempts, ("authoring", "candidate_budget", "limit")
    )
    authoring_rejected = _sum_diagnostic(
        diagnostic_attempts, ("authoring", "candidate_budget", "rejected")
    )
    replay_used = _replay_diagnostic_totals(diagnostic_attempts, "used")
    replay_limit = _replay_diagnostic_totals(diagnostic_attempts, "limit")
    replay_rejected = _replay_diagnostic_totals(diagnostic_attempts, "rejected")

    macro_progress = _mean(primary)
    macro_field_f1 = _mean(field_scores)
    paired_scores = [
        (progress, field_f1)
        for attempt in counted
        if (progress := _primary_recall(attempt)) is not None
        and (field_f1 := _observation_field_score(attempt)) is not None
    ]
    full_pass_attempts = sum(
        progress == 1.0 and field_f1 == 1.0
        for progress, field_f1 in paired_scores
    )
    requirement_precision = (
        matched / requirement_observed
        if requirement_observed
        else (1.0 if not total else 0.0)
    )
    requirement_recall = matched / total if total else None
    requirement_f1 = (
        2
        * requirement_precision
        * requirement_recall
        / (requirement_precision + requirement_recall)
        if requirement_recall is not None and requirement_precision + requirement_recall
        else (0.0 if requirement_recall is not None else None)
    )
    field_precision = (
        field_matched / field_observed
        if field_observed
        else (1.0 if not field_expected else 0.0)
    )
    field_recall = field_matched / field_expected if field_expected else None
    field_f1 = (
        2 * field_precision * field_recall / (field_precision + field_recall)
        if field_recall is not None and field_precision + field_recall
        else (0.0 if field_recall is not None else None)
    )
    return {
        "recorded_attempts": len(recorded),
        "counted_attempts": counted_total,
        "uncounted_attempts": len(recorded) - counted_total,
        "attempts_completed": sum(_attempt_completed(attempt) for attempt in counted),
        "clean_replays_completed": sum(
            attempt.get("clean_replay_ok") is True for attempt in counted
        ),
        "score": {
            "metric": "testability_progress",
            "unit": "exact_requirement_group",
            "scored_attempts": len(primary),
            "macro": macro_progress,
            "full_pass": {
                "attempts": full_pass_attempts,
                "total": len(paired_scores),
                "rate": (
                    full_pass_attempts / len(paired_scores) if paired_scores else None
                ),
                "requires_both_primary_metrics": True,
            },
            "micro": {
                "matched_requirements": matched,
                "total_requirements": total,
                "observed_requirements": requirement_observed,
                "score": requirement_recall,
                "recall": requirement_recall,
                "precision": requirement_precision,
                "f1": requirement_f1,
            },
            "observation_fields": {
                "metric": "observation_field_f1",
                "unit": "observation_field",
                "scored_attempts": len(field_scores),
                "macro_f1": macro_field_f1,
                "micro": {
                    "matched": field_matched,
                    "expected": field_expected,
                    "observed": field_observed,
                    "precision": field_precision,
                    "recall": field_recall,
                    "f1": field_f1,
                },
            },
        },
        "protocol_diagnostics": {
            "schema_exact": schema_exact,
            "schema_exact_rate": (
                schema_exact / counted_total if counted_total else None
            ),
            "whole_vector_exact": whole_exact,
            "whole_vector_exact_rate": (
                whole_exact / counted_total if counted_total else None
            ),
            "attempts_with_resource_diagnostics": len(diagnostic_attempts),
            "source_calls": _sum_diagnostic(
                diagnostic_attempts, ("source", "calls")
            ),
            "source_bytes_returned": _sum_diagnostic(
                diagnostic_attempts, ("source", "bytes_returned")
            ),
            "authoring_candidate_starts": {
                "used": authoring_used,
                "limit": authoring_limit,
                "rejected": authoring_rejected,
            },
            "replay_candidate_starts": {
                "used": replay_used,
                "limit": replay_limit,
                "rejected": replay_rejected,
            },
        },
        "quality_metrics": aggregate_quality_metrics(counted),
    }


def _read_object(path: Path) -> JsonObject:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {path}")
    return value


def _materialize_reference(value: Any, base_dir: Path | None) -> Any:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (str, Path)):
        path = Path(value)
        if not path.is_absolute() and base_dir is not None:
            path = base_dir / path
        return _read_object(path)
    return value


def _materialize_attempt(
    attempt: Mapping[str, Any],
    base_dir: Path | None,
) -> JsonObject:
    result = dict(attempt)
    if "summary" in result:
        summary = _materialize_reference(result["summary"], base_dir)
        if not isinstance(summary, Mapping):
            raise ValueError("attempt summary must be a JSON object or path")
        result = {**summary, **result}
        result.pop("summary", None)
    if "comparison" in result:
        comparison = _materialize_reference(result["comparison"], base_dir)
        if not isinstance(comparison, Mapping):
            raise ValueError("attempt comparison must be a JSON object or path")
        result["comparison"] = dict(comparison)
    if "quality_metrics" in result:
        metrics_reference = result["quality_metrics"]
        metrics_path: Path | None = None
        if isinstance(metrics_reference, (str, Path)):
            metrics_path = Path(metrics_reference)
            if not metrics_path.is_absolute() and base_dir is not None:
                metrics_path = base_dir / metrics_path
            expected_hash = result.get("quality_metrics_sha256")
            if isinstance(expected_hash, str):
                if not metrics_path.is_file():
                    raise ValueError("attempt quality_metrics artifact is missing")
                actual_hash = hashlib.sha256(metrics_path.read_bytes()).hexdigest()
                if actual_hash != expected_hash:
                    raise ValueError("attempt quality_metrics artifact hash differs")
        metrics = _materialize_reference(metrics_reference, base_dir)
        if not isinstance(metrics, Mapping):
            raise ValueError("attempt quality_metrics must be a JSON object or path")
        result["quality_metrics"] = dict(metrics)
    return result


def _task_records(manifest: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    raw_tasks = manifest.get("tasks", [])
    if isinstance(raw_tasks, Mapping):
        result: list[tuple[str, Mapping[str, Any]]] = []
        for task_id, task in raw_tasks.items():
            if not isinstance(task, Mapping):
                raise ValueError("each run manifest task must be an object")
            result.append((str(task_id), task))
        return result
    if not isinstance(raw_tasks, list):
        raise ValueError("run manifest 'tasks' must be a list or object")

    result: list[tuple[str, Mapping[str, Any]]] = []
    for task in raw_tasks:
        if not isinstance(task, Mapping):
            raise ValueError("each run manifest task must be an object")
        task_id = task.get("task_id", task.get("task_name"))
        if not isinstance(task_id, str) or not task_id:
            raise ValueError("each run manifest task requires a non-empty task_id")
        result.append((task_id, task))
    return result


def build_report(
    run_manifest: Mapping[str, Any],
    *,
    base_dir: Path | None = None,
) -> JsonObject:
    """Build the workflow report payload without writing files."""

    if run_manifest.get("protocol_mode") != PROTOCOL_MODE:
        raise ValueError("official report requires protocol_mode='official'")
    if run_manifest.get("protocol_version") != PROTOCOL_VERSION:
        raise ValueError("official report requires the current protocol version")
    if run_manifest.get("hard_sandbox") is not True:
        raise ValueError("official report requires hard_sandbox=true")
    if run_manifest.get("hidden_replay_inputs") is not HIDDEN_REPLAY_INPUTS:
        raise ValueError("official report requires hidden replay inputs")
    if run_manifest.get("replay_input_policy") != REPLAY_INPUT_POLICY:
        raise ValueError("official report requires the current replay input policy")
    if run_manifest.get("hidden_case_set_id") != HIDDEN_CASE_SET_ID:
        raise ValueError("official report requires the current hidden case set")
    hidden_seed_digest = run_manifest.get("hidden_seed_sha256")
    if not isinstance(hidden_seed_digest, str) or not re.fullmatch(
        r"[0-9a-f]{64}", hidden_seed_digest
    ):
        raise ValueError("official report requires a hidden input commitment")

    task_rows: list[JsonObject] = []
    all_attempts: list[JsonObject] = []
    seen: set[str] = set()
    for task_id, task in _task_records(run_manifest):
        if task_id in seen:
            raise ValueError(f"duplicate task_id in run manifest: {task_id}")
        seen.add(task_id)
        raw_attempts = task.get("attempts", [])
        if not isinstance(raw_attempts, list):
            raise ValueError(f"task {task_id!r} attempts must be a list")
        attempts = [
            _materialize_attempt(attempt, base_dir)
            for attempt in raw_attempts
            if isinstance(attempt, Mapping)
        ]
        if len(attempts) != len(raw_attempts):
            raise ValueError(f"task {task_id!r} contains a non-object attempt")
        all_attempts.extend(attempts)
        task_rows.append(
            {
                "task_id": task_id,
                "task_bundle_sha256": task.get("task_bundle_sha256"),
                "replay_task_bundle_sha256": task.get(
                    "replay_task_bundle_sha256"
                ),
                "contract_sha256": task.get("contract_sha256"),
                "hidden_spec_sha256": task.get("hidden_spec_sha256"),
                "golden_sha256": task.get("golden_sha256"),
                "task_image_id": task.get("task_image_id"),
                **aggregate_attempts(attempts),
            }
        )

    repetitions = run_manifest.get("repetitions")
    expected_attempts = (
        len(task_rows) * repetitions
        if isinstance(repetitions, int) and repetitions > 0
        else None
    )
    aggregate = aggregate_attempts(all_attempts)
    complete = (
        aggregate["recorded_attempts"] == expected_attempts
        and aggregate["counted_attempts"] == expected_attempts
        if expected_attempts is not None
        else None
    )
    stage1 = run_manifest.get("stage1")
    stage1_identity = None
    if isinstance(stage1, Mapping):
        identity = stage1.get("identity")
        identity = identity if isinstance(identity, Mapping) else stage1
        stage1_identity = {
            "stage1_id": stage1.get("stage1_id"),
            "identity_schema": identity.get("schema_version"),
            "tree_sha256": identity.get("tree_sha256"),
            "executable_sha256": identity.get("executable_sha256"),
            "admission_receipt": stage1.get("admission_receipt"),
            "canonical_reference": True,
            "stage1_copied": False,
        }

    return {
        "schema_version": REPORT_SCHEMA,
        "scoring_schema_version": SCORING_SCHEMA,
        "experiment_id": run_manifest.get("experiment_id"),
        "run_status": run_manifest.get("status"),
        "instance_id": run_manifest.get("instance_id"),
        "task_bank": run_manifest.get("task_bank"),
        "model_profile": run_manifest.get("model_profile"),
        "stage2_identity": run_manifest.get("stage2_identity"),
        "stage1": stage1_identity,
        "repetitions": repetitions,
        "expected_attempts": expected_attempts,
        "experiment_complete": complete,
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "sandbox_version": SANDBOX_VERSION,
        "stage2_limits": run_manifest.get("stage2_limits", stage2_limits()),
        "replay_limits": run_manifest.get("replay_limits", replay_limits()),
        "tool_policy": run_manifest.get("tool_policy", tool_policy()),
        "source_limits": run_manifest.get("source_limits", source_limits()),
        "stage1_admission_policy": run_manifest.get(
            "stage1_admission_policy", stage1_admission_policy()
        ),
        "submission_limits": run_manifest.get(
            "submission_limits", submission_limits()
        ),
        "authoring_budget_policy": run_manifest.get(
            "authoring_budget_policy", authoring_budget_policy()
        ),
        "execution_limits": run_manifest.get(
            "execution_limits", execution_limits()
        ),
        "executor_security": run_manifest.get(
            "executor_security", executor_security()
        ),
        "sandbox_compatibility": run_manifest.get(
            "sandbox_compatibility", sandbox_compatibility()
        ),
        "task_image_pins": run_manifest.get("task_image_pins"),
        "scored_observation_source": "model_free_clean_replay",
        "scoring_validity_boundary": scoring_validity_boundary(),
        "replay_version": REPLAY_VERSION,
        "hidden_replay_inputs": True,
        "replay_input_policy": REPLAY_INPUT_POLICY,
        "hidden_case_set_id": HIDDEN_CASE_SET_ID,
        "hidden_seed_sha256": hidden_seed_digest,
        "generated_at": datetime.now(UTC).isoformat(),
        "aggregate": aggregate,
        "tasks": task_rows,
    }


CSV_FIELDS = [
    "task_id",
    "scored_attempts",
    "full_pass_attempts",
    "full_pass_total",
    "full_pass_rate",
    "testability_progress_score",
    "matched_requirement_groups",
    "total_requirement_groups",
    "observed_requirement_groups",
    "requirement_group_precision",
    "micro_requirement_score",
    "observation_field_f1_macro",
    "matched_observation_fields",
    "total_observation_fields",
    "observed_observation_fields",
    "observation_field_precision",
    "observation_field_recall",
    "observation_field_f1_micro",
    "primary_coverage",
    "branch_coverage",
    "statement_coverage",
    "function_coverage",
    "mutation_score",
    "generation_wall_seconds",
    "uncached_input_tokens",
    "output_tokens",
    "test_file_count",
    "test_lines",
    "replay_stability",
]


def _quality_value(
    row: Mapping[str, Any],
    section: str,
    name: str,
) -> Any:
    quality = row.get("quality_metrics")
    if not isinstance(quality, Mapping):
        return None
    section_value = quality.get(section)
    if not isinstance(section_value, Mapping):
        return None
    metric = section_value.get(name)
    if not isinstance(metric, Mapping):
        return None
    return metric.get("value")


def _render_csv(rows: Sequence[Mapping[str, Any]]) -> str:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        score = row["score"]
        full_pass = score["full_pass"]
        micro = score["micro"]
        fields = score["observation_fields"]
        field_micro = fields["micro"]
        writer.writerow(
            {
                "task_id": row["task_id"],
                "scored_attempts": score["scored_attempts"],
                "full_pass_attempts": full_pass["attempts"],
                "full_pass_total": full_pass["total"],
                "full_pass_rate": full_pass["rate"],
                "testability_progress_score": score["macro"],
                "matched_requirement_groups": micro["matched_requirements"],
                "total_requirement_groups": micro["total_requirements"],
                "observed_requirement_groups": micro["observed_requirements"],
                "requirement_group_precision": micro["precision"],
                "micro_requirement_score": micro["score"],
                "observation_field_f1_macro": fields["macro_f1"],
                "matched_observation_fields": field_micro["matched"],
                "total_observation_fields": field_micro["expected"],
                "observed_observation_fields": field_micro["observed"],
                "observation_field_precision": field_micro["precision"],
                "observation_field_recall": field_micro["recall"],
                "observation_field_f1_micro": field_micro["f1"],
                "primary_coverage": _quality_value(
                    row, "primary_effectiveness", "primary_coverage"
                ),
                "branch_coverage": _quality_value(
                    row, "primary_effectiveness", "branch_coverage"
                ),
                "statement_coverage": _quality_value(
                    row, "primary_effectiveness", "statement_coverage"
                ),
                "function_coverage": _quality_value(
                    row, "primary_effectiveness", "function_coverage"
                ),
                "mutation_score": _quality_value(
                    row, "primary_effectiveness", "mutation_score"
                ),
                "generation_wall_seconds": _quality_value(
                    row, "efficiency", "wall_seconds"
                ),
                "uncached_input_tokens": _quality_value(
                    row, "efficiency", "uncached_input_tokens"
                ),
                "output_tokens": _quality_value(
                    row, "efficiency", "output_tokens"
                ),
                "test_file_count": _quality_value(
                    row, "suite", "test_file_count"
                ),
                "test_lines": _quality_value(row, "suite", "test_lines"),
                "replay_stability": _quality_value(
                    row, "replay", "stability"
                ),
            }
        )
    return stream.getvalue()


def _percent(value: Any) -> str:
    return "n/a" if value is None else f"{100 * float(value):.1f}%"


def _task_bank_markdown_line(value: Any) -> str:
    if not isinstance(value, Mapping):
        return "Task bank: `registry-compatible selection (no frozen bank)`"
    manifest_id = value.get("manifest_id", "unknown")
    revision = value.get("task_bank_revision", "unknown")
    digest = value.get("manifest_sha256", "unknown")
    task_ids = value.get("task_ids", [])
    count = len(task_ids) if isinstance(task_ids, list) else "?"
    return (
        f"Task bank: `{manifest_id}` revision `{revision}` "
        f"digest `{digest}` ({count} exact task ids)"
    )


def _render_markdown(report: Mapping[str, Any]) -> str:
    aggregate = report["aggregate"]
    aggregate_score = aggregate["score"]
    aggregate_full_pass = aggregate_score["full_pass"]
    aggregate_micro = aggregate_score["micro"]
    aggregate_fields = aggregate_score["observation_fields"]
    aggregate_field_micro = aggregate_fields["micro"]
    aggregate_diagnostics = aggregate["protocol_diagnostics"]
    lines = [
        "# Testability workflow report",
        "",
        f"Experiment: `{report.get('experiment_id') or 'unknown'}`",
        "",
        _task_bank_markdown_line(report.get("task_bank")),
        "",
        f"Hidden input commitment: `{report['hidden_seed_sha256']}`",
        "",
        "Only attempts that pass the official protocol gate are included in scores.",
        "Agent-authored result JSON is diagnostic and never scored. Scores come",
        "only from a sealed, model-free clean replay of the submitted harness.",
        "Each clean replay must consume exactly M metered candidate starts. This",
        "proves the execution budget, not semantic dataflow: ordinary test code",
        "can still reimplement logic or ignore candidate bytes, so the report does",
        "not claim that every result field was causally derived from candidate output.",
        "Executor security is reported separately for the zero-capability runner and",
        "the narrow trusted control process; Docker integration remains an explicit gate.",
        "Testability progress (PS) is the fraction of public requirement groups",
        "whose complete observation exactly matches the same-Stage1 golden. It is",
        "completion-gated and macro-averaged over attempts; an extra requirement",
        "group invalidates that attempt's PS. Observation-field F1 is the second",
        "semantic metric: matched leaf observations are compared with both expected",
        "and observed denominators, so extra fields reduce precision. Failures and",
        "incomplete attempts receive zero for both semantic metrics. The standard",
        "test-effectiveness layer separately reports branch coverage and mutation",
        "score; generation cost and suite size remain uncombined efficiency data.",
        "Derived",
        "cross-scenario relations are reported separately and never score either",
        "metric. The legacy semantic_slots key may remain in comparison artifacts,",
        "but is not exposed as a report metric.",
        "",
        "## Results",
        "",
        "| Task | Scored attempts | Full pass | PS (group recall) | "
        "Observation-field F1 | Exact groups | Observation fields |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in report["tasks"]:
        score = row["score"]
        full_pass = score["full_pass"]
        micro = score["micro"]
        fields = score["observation_fields"]
        field_micro = fields["micro"]
        group_ratio = (
            f"{micro['matched_requirements']}/{micro['total_requirements']} "
            f"({_percent(micro['score'])})"
        )
        lines.append(
            (
                "| `{task_id}` | {scored} | {full_pass} | {progress} | "
                "{field_f1} | {groups} | {fields} |"
            ).format(
                task_id=row["task_id"],
                scored=score["scored_attempts"],
                full_pass=(
                    f"{full_pass['attempts']}/{full_pass['total']} "
                    f"({_percent(full_pass['rate'])})"
                ),
                progress=_percent(score["macro"]),
                field_f1=_percent(fields["macro_f1"]),
                groups=group_ratio,
                fields=(
                    f"{field_micro['matched']}/{field_micro['expected']} "
                    f"({_percent(field_micro['f1'])})"
                ),
            )
        )
    lines.extend(
        [
            "",
            "## Standard testability metrics",
            "",
            "Coverage and mutation are reported separately from semantic PS/F1 "
            "and are never combined into a weighted score. Missing trusted "
            "instrumentation is `n/a`, not zero.",
            "",
            "| Task | Primary coverage | Mutation score | Uncached input tokens | "
            "Generation seconds | Test lines | Replay stability |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for row in report["tasks"]:
        uncached = _quality_value(row, "efficiency", "uncached_input_tokens")
        wall = _quality_value(row, "efficiency", "wall_seconds")
        test_lines = _quality_value(row, "suite", "test_lines")
        lines.append(
            "| `{task_id}` | {branch} | {mutation} | {tokens} | {wall} | "
            "{test_lines} | {stability} |".format(
                task_id=row["task_id"],
                branch=_percent(
                    _quality_value(
                        row, "primary_effectiveness", "primary_coverage"
                    )
                ),
                mutation=_percent(
                    _quality_value(row, "primary_effectiveness", "mutation_score")
                ),
                tokens=uncached if uncached is not None else "n/a",
                wall=f"{wall:.3f}" if wall is not None else "n/a",
                test_lines=test_lines if test_lines is not None else "n/a",
                stability=_percent(
                    _quality_value(row, "replay", "stability")
                ),
            )
        )

    aggregate_quality = aggregate.get("quality_metrics", {})
    aggregate_effectiveness = (
        aggregate_quality.get("primary_effectiveness", {})
        if isinstance(aggregate_quality, Mapping)
        else {}
    )
    aggregate_efficiency = (
        aggregate_quality.get("efficiency", {})
        if isinstance(aggregate_quality, Mapping)
        else {}
    )
    aggregate_suite = (
        aggregate_quality.get("suite", {})
        if isinstance(aggregate_quality, Mapping)
        else {}
    )
    aggregate_replay = (
        aggregate_quality.get("replay", {})
        if isinstance(aggregate_quality, Mapping)
        else {}
    )
    lines.extend(
        [
            "",
            "## Aggregate",
            "",
            "- Macro testability progress score: "
            f"{_percent(aggregate_score['macro'])}",
            "- Macro observation-field F1: "
            f"{_percent(aggregate_fields['macro_f1'])}",
            "- Full-pass attempts: "
            f"{aggregate_full_pass['attempts']}/{aggregate_full_pass['total']} "
            f"({_percent(aggregate_full_pass['rate'])})",
            "- Exact requirement groups: "
            f"{aggregate_micro['matched_requirements']}/"
            f"{aggregate_micro['total_requirements']} "
            f"({_percent(aggregate_micro['score'])})",
            "- Micro observation fields: "
            f"{aggregate_field_micro['matched']}/"
            f"{aggregate_field_micro['expected']} expected, "
            f"{aggregate_field_micro['observed']} observed "
            f"({_percent(aggregate_field_micro['f1'])} F1)",
            "- Primary coverage (branch, statement fallback): "
            f"{_percent((aggregate_effectiveness.get('primary_coverage') or {}).get('value'))}",
            "- Branch coverage: "
            f"{_percent((aggregate_effectiveness.get('branch_coverage') or {}).get('value'))}",
            "- Mutation score: "
            f"{_percent((aggregate_effectiveness.get('mutation_score') or {}).get('value'))}",
            "- Uncached input tokens: "
            f"{(aggregate_efficiency.get('uncached_input_tokens') or {}).get('value', 'n/a')}",
            "- Test lines: "
            f"{(aggregate_suite.get('test_lines') or {}).get('value', 'n/a')}",
            "- Replay stability: "
            f"{_percent((aggregate_replay.get('stability') or {}).get('value'))}",
            "",
            "## Protocol diagnostics",
            "",
            f"- Recorded attempts: {aggregate['recorded_attempts']}",
            f"- Counted attempts: {aggregate['counted_attempts']}",
            f"- Clean replays completed: {aggregate['clean_replays_completed']}",
            "- Schema exact rate: "
            f"{_percent(aggregate_diagnostics['schema_exact_rate'])}",
            "- Whole-vector exact rate: "
            f"{_percent(aggregate_diagnostics['whole_vector_exact_rate'])}",
            "",
        ]
    )
    return "\n".join(lines)


def write_report(
    run_manifest: Mapping[str, Any] | str | Path,
    report_dir: str | Path,
) -> JsonObject:
    """Write the three stable workflow report artifacts and return the payload."""

    base_dir: Path | None = None
    if isinstance(run_manifest, Mapping):
        manifest = dict(run_manifest)
    else:
        manifest_path = Path(run_manifest)
        manifest = _read_object(manifest_path)
        base_dir = manifest_path.parent

    report = build_report(manifest, base_dir=base_dir)
    destination = Path(report_dir)
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(destination, 0o700)
    manifest_path = destination / "report_manifest.json"
    csv_path = destination / "task_scores.csv"
    markdown_path = destination / "report.md"
    csv_bytes = _render_csv(report["tasks"]).encode("utf-8")
    markdown_bytes = _render_markdown(report).encode("utf-8")
    report["artifacts"] = {
        "task_scores.csv": {
            "bytes": len(csv_bytes),
            "sha256": hashlib.sha256(csv_bytes).hexdigest(),
        },
        "report.md": {
            "bytes": len(markdown_bytes),
            "sha256": hashlib.sha256(markdown_bytes).hexdigest(),
        },
    }
    manifest_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    csv_path.write_bytes(csv_bytes)
    markdown_path.write_bytes(markdown_bytes)
    for path in (manifest_path, csv_path, markdown_path):
        path.chmod(0o600)
    return report
