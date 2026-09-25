"""Auditable model-call and token accounting for Stage2 trajectories."""

from __future__ import annotations

import json
import hashlib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


TRAJECTORY_COST_SCHEMA = "pb-reusability-trajectory-cost-v1"
CONSTRUCTION_COST_SCHEMA = "pb-reusability-construction-cost-v1"
CELL_SCHEMA = "pb-reusability-cell-v1"
TOKEN_ACCOUNTING_POLICY = "persisted-response-usage-sum-testability-compatible-v1"
NUMERIC_FIELDS = (
    "api_calls",
    "usage_records",
    "api_calls_without_usage",
    "input_tokens",
    "cached_input_tokens",
    "uncached_input_tokens",
    "output_tokens",
    "reasoning_tokens",
    "total_tokens",
)


def cell_identity(
    *,
    experiment_id: str,
    task_id: str,
    instance_id: str,
    task_package_manifest_sha256: str,
    stage1_identity: Mapping[str, Any],
    stage2_identity: Mapping[str, Any],
    run_label: str,
) -> dict[str, Any]:
    """Create a stable identity for one task/artifact/model experiment cell."""
    dimensions = {
        "experiment_id": str(experiment_id),
        "task_id": str(task_id),
        "instance_id": str(instance_id),
        "task_package_manifest_sha256": str(task_package_manifest_sha256),
        "stage1_tree_sha256": stage1_identity.get("tree_sha256"),
        "stage1_executable_sha256": stage1_identity.get("executable_sha256"),
        "stage2_profile": stage2_identity.get("profile"),
        "stage2_resolved_model": stage2_identity.get("resolved_model"),
        "stage2_api_base_sha256": stage2_identity.get("api_base_sha256"),
        "stage2_model_class": stage2_identity.get("model_class"),
        "run_label": str(run_label),
    }
    encoded = json.dumps(
        dimensions, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return {
        "schema_version": CELL_SCHEMA,
        "cell_id": "cell-" + hashlib.sha256(encoded).hexdigest()[:24],
        **dimensions,
    }


def _integer(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    parsed = int(value)
    return parsed if parsed >= 0 else None


def _message_usage(message: Mapping[str, Any]) -> Mapping[str, Any] | None:
    usage = message.get("usage")
    if isinstance(usage, Mapping):
        return usage
    response = message.get("response")
    if isinstance(response, Mapping) and isinstance(response.get("usage"), Mapping):
        return response["usage"]
    extra = message.get("extra")
    response = extra.get("response") if isinstance(extra, Mapping) else None
    if isinstance(response, Mapping) and isinstance(response.get("usage"), Mapping):
        return response["usage"]
    return None


def trajectory_cost(trajectory: Mapping[str, Any]) -> dict[str, Any]:
    """Match Testability's per-response usage sum without guessing missing tokens."""
    messages = trajectory.get("messages")
    records: list[Mapping[str, Any]] = []
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, Mapping):
                continue
            usage = _message_usage(message)
            if usage is not None:
                records.append(usage)
    totals = {
        "input_tokens": 0,
        "cached_input_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "total_tokens": 0,
    }
    for usage in records:
        input_tokens = _integer(usage.get("input_tokens"))
        if input_tokens is None:
            input_tokens = _integer(usage.get("prompt_tokens"))
        input_tokens = input_tokens or 0
        output_tokens = _integer(usage.get("output_tokens"))
        if output_tokens is None:
            output_tokens = _integer(usage.get("completion_tokens"))
        output_tokens = output_tokens or 0
        input_details = usage.get("input_tokens_details")
        if not isinstance(input_details, Mapping):
            input_details = usage.get("prompt_tokens_details")
        cached = (
            _integer(input_details.get("cached_tokens"))
            if isinstance(input_details, Mapping) else None
        ) or 0
        output_details = usage.get("output_tokens_details")
        if not isinstance(output_details, Mapping):
            output_details = usage.get("completion_tokens_details")
        reasoning = (
            _integer(output_details.get("reasoning_tokens"))
            if isinstance(output_details, Mapping) else None
        ) or 0
        total = _integer(usage.get("total_tokens"))
        totals["input_tokens"] += input_tokens
        totals["cached_input_tokens"] += min(cached, input_tokens)
        totals["output_tokens"] += output_tokens
        totals["reasoning_tokens"] += min(reasoning, output_tokens)
        totals["total_tokens"] += (
            total if total is not None else input_tokens + output_tokens
        )
    info = trajectory.get("info")
    model_stats = info.get("model_stats") if isinstance(info, Mapping) else None
    api_calls = (
        _integer(model_stats.get("api_calls"))
        if isinstance(model_stats, Mapping) else None
    )
    if api_calls is None:
        api_calls = len(records)
    usage_records = len(records)
    return {
        "schema_version": TRAJECTORY_COST_SCHEMA,
        "status": "collected" if records else "not_collected",
        "reason": None if records else "trajectory contains no response usage records",
        "token_accounting_policy": TOKEN_ACCOUNTING_POLICY,
        "api_calls": api_calls,
        "usage_records": usage_records,
        "api_calls_without_usage": max(0, api_calls - usage_records),
        **totals,
        "uncached_input_tokens": max(
            0, totals["input_tokens"] - totals["cached_input_tokens"]
        ),
    }


def trajectory_cost_file(path: Path) -> dict[str, Any]:
    """Read one trajectory, returning an auditable unavailable result on absence."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "schema_version": TRAJECTORY_COST_SCHEMA,
            "status": "unavailable",
            "reason": f"trajectory is missing or invalid: {type(exc).__name__}",
            "token_accounting_policy": TOKEN_ACCOUNTING_POLICY,
            **{field: None for field in NUMERIC_FIELDS},
        }
    if not isinstance(value, Mapping):
        return {
            "schema_version": TRAJECTORY_COST_SCHEMA,
            "status": "unavailable",
            "reason": "trajectory root is not an object",
            "token_accounting_policy": TOKEN_ACCOUNTING_POLICY,
            **{field: None for field in NUMERIC_FIELDS},
        }
    return trajectory_cost(value)


def cumulative_construction_cost(
    costs: Iterable[Mapping[str, Any]],
    *,
    correctness_passed: bool,
    submission_budget_exhausted: bool,
    cell: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Sum independent Stage2 sessions through acceptance or terminal failure."""
    rows = list(costs)
    expected_cell_id = str(cell["cell_id"]) if isinstance(cell, Mapping) and cell.get("cell_id") else None
    row_cell_ids = {str(row["cell_id"]) for row in rows if row.get("cell_id")}
    if len(row_cell_ids) > 1:
        raise ValueError("construction costs contain multiple cell identities")
    if expected_cell_id and row_cell_ids and row_cell_ids != {expected_cell_id}:
        raise ValueError("construction cost is bound to a different cell")
    if expected_cell_id and any(not row.get("cell_id") for row in rows):
        raise ValueError("construction cost contains an unbound submission")
    available = [row for row in rows if row.get("status") == "collected"]
    if correctness_passed:
        outcome = "accepted"
    elif submission_budget_exhausted:
        outcome = "budget_exhausted"
    else:
        outcome = "incomplete"
    if len(available) == len(rows) and rows:
        status = "collected"
        reason = None
    elif available:
        status = "partial"
        reason = "one or more submission trajectories have no persisted usage"
    else:
        status = "not_collected"
        reason = "no submission trajectory has persisted usage"
    result: dict[str, Any] = {
        "schema_version": CONSTRUCTION_COST_SCHEMA,
        "status": status,
        "reason": reason,
        "outcome": outcome,
        "token_accounting_policy": TOKEN_ACCOUNTING_POLICY,
        "submissions_included": len(rows),
        "token_totals_are_persisted_usage_lower_bound": True,
    }
    if expected_cell_id:
        result["cell_id"] = expected_cell_id
        result["cell"] = dict(cell)
    elif row_cell_ids:
        result["cell_id"] = next(iter(row_cell_ids))
    for field in NUMERIC_FIELDS:
        values = [
            value for row in available
            if (value := _integer(row.get(field))) is not None
        ]
        result[field] = sum(values) if values else (0 if available else None)
    return result


__all__ = [
    "CELL_SCHEMA",
    "CONSTRUCTION_COST_SCHEMA",
    "NUMERIC_FIELDS",
    "TOKEN_ACCOUNTING_POLICY",
    "TRAJECTORY_COST_SCHEMA",
    "cumulative_construction_cost",
    "cell_identity",
    "trajectory_cost",
    "trajectory_cost_file",
]
