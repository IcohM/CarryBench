"""Three-layer metrics for the active testability workflow.

Coverage remains the only effectiveness score.  Construction and suite costs
are descriptive evaluator outputs: missing values stay unavailable and the
three layers are never composed into one score.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


EVALUATION_SCHEMA = "pb-testability-evaluation-v1"
COLLECTED = "collected"
NOT_COLLECTED = "not_collected"

CONSTRUCTION_METRICS = (
    "authoring_wall_seconds",
    "model_requests",
    "input_tokens",
    "cached_input_tokens",
    "uncached_input_tokens",
    "output_tokens",
    "reasoning_tokens",
    "total_tokens",
    "source_calls",
    "source_bytes_returned",
    "tool_successes",
    "tool_failures",
    "edit_calls",
    "authoring_candidate_starts",
    "authoring_harness_runs",
)

SUITE_METRICS = (
    "suite_file_count",
    "suite_bytes",
    "test_lines",
    "measurement_candidate_starts",
    "harness_runs",
    "harness_wall_seconds",
    "harness_exit_code",
)

UNITS = {
    "authoring_wall_seconds": "second",
    "model_requests": "request",
    "input_tokens": "token",
    "cached_input_tokens": "token",
    "uncached_input_tokens": "token",
    "output_tokens": "token",
    "reasoning_tokens": "token",
    "total_tokens": "token",
    "source_calls": "call",
    "source_bytes_returned": "byte",
    "tool_successes": "call",
    "tool_failures": "call",
    "edit_calls": "call",
    "authoring_candidate_starts": "candidate_start",
    "authoring_harness_runs": "harness_run",
    "suite_file_count": "file",
    "suite_bytes": "byte",
    "test_lines": "physical_text_line",
    "measurement_candidate_starts": "candidate_start",
    "harness_runs": "harness_run",
    "harness_wall_seconds": "second",
    "harness_exit_code": "exit_code",
}


def _metric(
    name: str,
    value: int | float | None,
    *,
    reason: str | None = None,
) -> dict[str, Any]:
    if value is None:
        return {
            "status": NOT_COLLECTED,
            "value": None,
            "unit": UNITS[name],
            "reason": reason or "metric was not present in the attempt artifacts",
        }
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return _metric(name, None, reason="metric was not numeric")
    numeric = float(value)
    if not math.isfinite(numeric):
        return _metric(name, None, reason="metric was not finite")
    return {
        "status": COLLECTED,
        "value": value,
        "unit": UNITS[name],
        "reason": None,
    }


def _integer(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _number(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0:
        return None
    return value


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _authoring_root(attempt_dir: Path) -> tuple[Path, str]:
    origin = attempt_dir / "origin_authoring"
    if (origin / "trajectory.json").is_file() or (
        origin / "run_metadata.json"
    ).is_file():
        return origin, "origin_stage2"
    return attempt_dir, "current_stage2"


def _usage_value(usage: Mapping[str, Any], *names: str) -> int | None:
    for name in names:
        value = _integer(usage.get(name))
        if value is not None:
            return value
    return None


def _usage_detail(
    usage: Mapping[str, Any],
    *,
    containers: tuple[str, ...],
    field: str,
) -> int | None:
    for name in containers:
        details = usage.get(name)
        if isinstance(details, Mapping):
            value = _integer(details.get(field))
            if value is not None:
                return value
    return None


def _token_metrics(trajectory: Mapping[str, Any] | None) -> dict[str, Any]:
    missing = {
        name: _metric(name, None, reason="trajectory has no usable usage records")
        for name in (
            "model_requests",
            "input_tokens",
            "cached_input_tokens",
            "uncached_input_tokens",
            "output_tokens",
            "reasoning_tokens",
            "total_tokens",
        )
    }
    if trajectory is None:
        return missing
    messages = trajectory.get("messages")
    if not isinstance(messages, list):
        return missing
    records = [
        message["usage"]
        for message in messages
        if isinstance(message, Mapping) and isinstance(message.get("usage"), Mapping)
    ]
    if not records:
        return missing

    inputs = [
        _usage_value(record, "input_tokens", "prompt_tokens") for record in records
    ]
    outputs = [
        _usage_value(record, "output_tokens", "completion_tokens")
        for record in records
    ]
    cached = [
        _usage_detail(
            record,
            containers=("input_tokens_details", "prompt_tokens_details"),
            field="cached_tokens",
        )
        for record in records
    ]
    reasoning = [
        _usage_detail(
            record,
            containers=("output_tokens_details", "completion_tokens_details"),
            field="reasoning_tokens",
        )
        for record in records
    ]
    totals = [_usage_value(record, "total_tokens") for record in records]

    def complete_sum(values: list[int | None]) -> int | None:
        return sum(value for value in values if value is not None) if all(
            value is not None for value in values
        ) else None

    input_total = complete_sum(inputs)
    output_total = complete_sum(outputs)
    cached_total = complete_sum(cached)
    reasoning_total = complete_sum(reasoning)
    total_total = complete_sum(totals)
    if total_total is None and input_total is not None and output_total is not None:
        total_total = input_total + output_total
    uncached_total = (
        max(input_total - cached_total, 0)
        if input_total is not None and cached_total is not None
        else None
    )

    info = trajectory.get("info")
    model_stats = info.get("model_stats") if isinstance(info, Mapping) else None
    requests = (
        _integer(model_stats.get("api_calls"))
        if isinstance(model_stats, Mapping)
        else None
    )
    if requests is None:
        requests = len(records)
    return {
        "model_requests": _metric("model_requests", requests),
        "input_tokens": _metric("input_tokens", input_total),
        "cached_input_tokens": _metric("cached_input_tokens", cached_total),
        "uncached_input_tokens": _metric("uncached_input_tokens", uncached_total),
        "output_tokens": _metric("output_tokens", output_total),
        "reasoning_tokens": _metric("reasoning_tokens", reasoning_total),
        "total_tokens": _metric("total_tokens", total_total),
    }


def _nested_mapping(value: Any, *path: str) -> Mapping[str, Any] | None:
    current = value
    for name in path:
        if not isinstance(current, Mapping):
            return None
        current = current.get(name)
    return current if isinstance(current, Mapping) else None


def _tool_usage(
    metadata: Mapping[str, Any] | None,
    trajectory: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    usage = _nested_mapping(metadata, "agent_result", "tool_usage")
    if usage is not None:
        return usage
    return _nested_mapping(trajectory, "info", "testability", "tool_usage")


def _counter_map(value: Any) -> dict[str, int]:
    if not isinstance(value, Mapping):
        return {}
    result: dict[str, int] = {}
    for name, raw in value.items():
        parsed = _integer(raw)
        if parsed is not None:
            result[str(name)] = parsed
    return dict(sorted(result.items()))


def _runtime_budget(
    metadata: Mapping[str, Any] | None,
    trajectory: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    budget = _nested_mapping(metadata, "runtime", "candidate_budget")
    if budget is not None:
        return budget
    return _nested_mapping(
        trajectory, "info", "testability", "runtime", "candidate_budget"
    )


def _layer_status(metrics: Mapping[str, Mapping[str, Any]]) -> str:
    available = sum(metric.get("status") == COLLECTED for metric in metrics.values())
    if available == len(metrics):
        return "complete"
    if available:
        return "partial"
    return "unavailable"


def _construction_cost(attempt_dir: Path) -> dict[str, Any]:
    root, source = _authoring_root(attempt_dir)
    trajectory = _read_json(root / "trajectory.json")
    metadata = _read_json(root / "run_metadata.json")
    metrics = _token_metrics(trajectory)
    usage = _tool_usage(metadata, trajectory)
    successes = _counter_map(usage.get("successes")) if usage is not None else {}
    failures = _counter_map(usage.get("failures")) if usage is not None else {}
    budget = _runtime_budget(metadata, trajectory)

    metrics.update(
        {
            "authoring_wall_seconds": _metric(
                "authoring_wall_seconds",
                _number(metadata.get("elapsed_seconds")) if metadata else None,
            ),
            "source_calls": _metric(
                "source_calls",
                _integer(usage.get("source_calls")) if usage else None,
            ),
            "source_bytes_returned": _metric(
                "source_bytes_returned",
                _integer(usage.get("source_bytes_returned")) if usage else None,
            ),
            "tool_successes": _metric(
                "tool_successes", sum(successes.values()) if usage else None
            ),
            "tool_failures": _metric(
                "tool_failures", sum(failures.values()) if usage else None
            ),
            "edit_calls": _metric(
                "edit_calls",
                successes.get("edit_test_file", 0)
                + failures.get("edit_test_file", 0)
                if usage
                else None,
            ),
            "authoring_candidate_starts": _metric(
                "authoring_candidate_starts",
                _integer(budget.get("used")) if budget else None,
            ),
            "authoring_harness_runs": _metric(
                "authoring_harness_runs",
                _integer(usage.get("harness_runs")) if usage else None,
            ),
        }
    )
    ordered = {name: metrics[name] for name in CONSTRUCTION_METRICS}
    return {
        "status": _layer_status(ordered),
        "source": source,
        "metrics": ordered,
        "tool_calls_by_name": {
            name: {
                "successes": successes.get(name, 0),
                "failures": failures.get(name, 0),
            }
            for name in sorted(set(successes) | set(failures))
        },
    }


def _physical_lines(data: bytes) -> int | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def inspect_suite(sealed_harness: Path | None) -> dict[str, int] | None:
    if sealed_harness is None or not sealed_harness.is_dir():
        return None
    files: list[Path] = []
    for directory, dirnames, filenames in os.walk(
        sealed_harness, followlinks=False
    ):
        dirnames[:] = sorted(dirnames)
        for name in sorted(filenames):
            path = Path(directory) / name
            relative = path.relative_to(sealed_harness).as_posix()
            if relative == "seal_manifest.json":
                continue
            if path.is_symlink() or not path.is_file():
                return None
            files.append(path)
    total_bytes = 0
    text_lines = 0
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            return None
        total_bytes += len(data)
        lines = _physical_lines(data)
        if lines is not None:
            text_lines += lines
    return {
        "file_count": len(files),
        "bytes": total_bytes,
        "text_lines": text_lines,
    }


def _execution_summary(receipt: Mapping[str, Any]) -> Mapping[str, Any] | None:
    coverage = receipt.get("coverage")
    metadata = coverage.get("metadata") if isinstance(coverage, Mapping) else None
    if not isinstance(metadata, Mapping):
        return None
    summary = metadata.get("execution_summary")
    if isinstance(summary, Mapping):
        return summary
    # Compatibility with v2 receipts that retained only candidate starts.
    starts = _integer(metadata.get("candidate_starts"))
    return {"candidate_starts": starts} if starts is not None else None


def _suite_cost(
    attempt_dir: Path,
    receipt: Mapping[str, Any],
    sealed_harness: Path | None,
) -> dict[str, Any]:
    executed = inspect_suite(sealed_harness)
    provenance = _read_json(attempt_dir / "import_provenance.json")
    original = (
        provenance.get("agent_suite_metrics")
        if isinstance(provenance, Mapping)
        and isinstance(provenance.get("agent_suite_metrics"), Mapping)
        else None
    )
    agent_suite = original if original is not None else executed
    execution = _execution_summary(receipt)
    values = {
        "suite_file_count": (
            _integer(agent_suite.get("file_count"))
            if isinstance(agent_suite, Mapping)
            else None
        ),
        "suite_bytes": (
            _integer(agent_suite.get("bytes"))
            if isinstance(agent_suite, Mapping)
            else None
        ),
        "test_lines": (
            _integer(agent_suite.get("text_lines"))
            if isinstance(agent_suite, Mapping)
            else None
        ),
        "measurement_candidate_starts": (
            _integer(execution.get("candidate_starts"))
            if isinstance(execution, Mapping)
            else None
        ),
        "harness_runs": (
            _integer(execution.get("harness_runs"))
            if isinstance(execution, Mapping)
            else None
        ),
        "harness_wall_seconds": (
            _number(execution.get("harness_wall_seconds"))
            if isinstance(execution, Mapping)
            else None
        ),
        "harness_exit_code": (
            execution.get("harness_exit_code")
            if isinstance(execution, Mapping)
            and isinstance(execution.get("harness_exit_code"), int)
            and not isinstance(execution.get("harness_exit_code"), bool)
            else None
        ),
    }
    metrics = {name: _metric(name, values[name]) for name in SUITE_METRICS}
    return {
        "status": _layer_status(metrics),
        "source": (
            "origin_agent_suite"
            if original is not None
            else "executed_sealed_harness"
        ),
        "metrics": metrics,
        "executed_suite": executed,
        "evaluator_rewrite_present": bool(
            isinstance(provenance, Mapping) and provenance.get("compatibility")
        ),
    }


def build_attempt_evaluation(
    *,
    attempt_dir: Path | str,
    score: Mapping[str, Any],
    measurement_receipt: Mapping[str, Any],
    sealed_harness: Path | str | None,
    golden_sanity: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    directory = Path(attempt_dir).expanduser().resolve()
    seal = (
        Path(sealed_harness).expanduser().resolve()
        if sealed_harness is not None
        else None
    )
    return {
        "schema_version": EVALUATION_SCHEMA,
        "composition": "none",
        "layers": {
            "test_effectiveness": {
                "primary_metric": "production_source_coverage",
                "score": dict(score),
            },
            "test_construction_cost": _construction_cost(directory),
            "test_suite_cost": _suite_cost(
                directory, measurement_receipt, seal
            ),
        },
        "diagnostics": {
            "golden_observer_sanity": (
                dict(golden_sanity) if golden_sanity is not None else None
            ),
        },
    }


def _summary(
    evaluations: Iterable[Mapping[str, Any]],
    *,
    layer: str,
    metric: str,
) -> dict[str, Any]:
    rows = list(evaluations)
    values: list[float] = []
    statuses: dict[str, int] = {}
    unit = UNITS[metric]
    for evaluation in rows:
        layers = evaluation.get("layers")
        layer_value = layers.get(layer) if isinstance(layers, Mapping) else None
        metrics = (
            layer_value.get("metrics")
            if isinstance(layer_value, Mapping)
            else None
        )
        value = metrics.get(metric) if isinstance(metrics, Mapping) else None
        status = (
            str(value.get("status"))
            if isinstance(value, Mapping)
            else NOT_COLLECTED
        )
        statuses[status] = statuses.get(status, 0) + 1
        raw = value.get("value") if isinstance(value, Mapping) else None
        if status == COLLECTED and isinstance(raw, (int, float)) and not isinstance(
            raw, bool
        ):
            values.append(float(raw))
    return {
        "unit": unit,
        "mean": sum(values) / len(values) if values else None,
        "sum": sum(values) if values else None,
        "min": min(values) if values else None,
        "max": max(values) if values else None,
        "n_available": len(values),
        "n_total": len(rows),
        "n_missing": len(rows) - len(values),
        "status_counts": dict(sorted(statuses.items())),
    }


def aggregate_cost_layers(
    evaluations: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    rows = list(evaluations)
    return {
        "schema_version": EVALUATION_SCHEMA,
        "composition": "none",
        "test_construction_cost": {
            metric: _summary(
                rows, layer="test_construction_cost", metric=metric
            )
            for metric in CONSTRUCTION_METRICS
        },
        "test_suite_cost": {
            metric: _summary(rows, layer="test_suite_cost", metric=metric)
            for metric in SUITE_METRICS
        },
    }


def metric_value(
    evaluation: Mapping[str, Any],
    layer: str,
    metric: str,
) -> int | float | None:
    layers = evaluation.get("layers")
    selected = layers.get(layer) if isinstance(layers, Mapping) else None
    metrics = selected.get("metrics") if isinstance(selected, Mapping) else None
    item = metrics.get(metric) if isinstance(metrics, Mapping) else None
    if not isinstance(item, Mapping) or item.get("status") != COLLECTED:
        return None
    value = item.get("value")
    return (
        value
        if isinstance(value, (int, float)) and not isinstance(value, bool)
        else None
    )


__all__ = [
    "COLLECTED",
    "CONSTRUCTION_METRICS",
    "EVALUATION_SCHEMA",
    "NOT_COLLECTED",
    "SUITE_METRICS",
    "aggregate_cost_layers",
    "build_attempt_evaluation",
    "inspect_suite",
    "metric_value",
]
