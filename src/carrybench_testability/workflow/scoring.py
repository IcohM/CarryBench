"""Legacy v17 metrics for one sealed correctness-observer attempt.

The semantic observer score remains in :mod:`evaluator`.  This module adds
orthogonal, auditable metrics:

* generation and execution cost;
* submitted test-suite size;
* replay stability;
* optional trusted source-coverage and mutation artifacts.

Coverage and mutation data are deliberately read only from evaluator-owned
``trusted_metrics`` files below an attempt directory.  Missing artifacts are
reported as ``not_collected`` rather than converted to zero.  This keeps an
instrumentation limitation distinct from a poor test suite.

Deprecated for new experiments. Coverage-only scoring lives in
``coverage_scoring.py`` and rejects these unversioned metric artifacts.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


SCORING_SCHEMA = "pb-testability-scoring-v1"
TRUSTED_METRICS_DIR = "trusted_metrics"
COVERAGE_ARTIFACT = "coverage.json"
MUTATION_ARTIFACT = "mutation.json"

STATUS_COLLECTED = "collected"
STATUS_NOT_COLLECTED = "not_collected"
STATUS_INVALID = "invalid"
STATUS_UNAVAILABLE = "unavailable"

JsonObject = dict[str, Any]


def _number(value: Any, *, minimum: float = 0.0) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    if not math.isfinite(value) or value < minimum:
        return None
    return value


def _integer(value: Any, *, minimum: int = 0) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        return None
    return value


def _read_json(path: Path) -> JsonObject | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return dict(value) if isinstance(value, Mapping) else None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _metric(
    *,
    value: float | int | None = None,
    status: str,
    reason: str | None = None,
    **extra: Any,
) -> JsonObject:
    result: JsonObject = {"status": status, "value": value}
    if reason:
        result["reason"] = reason
    result.update(extra)
    return result


def _sum_usage_records(trajectory: Mapping[str, Any]) -> JsonObject:
    """Sum per-response usage records without trusting model-reported totals."""

    messages = trajectory.get("messages")
    records: list[Mapping[str, Any]] = []
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, Mapping):
                continue
            usage = message.get("usage")
            if not isinstance(usage, Mapping):
                response = message.get("response")
                usage = response.get("usage") if isinstance(response, Mapping) else None
            if not isinstance(usage, Mapping):
                extra = message.get("extra")
                response = extra.get("response") if isinstance(extra, Mapping) else None
                usage = response.get("usage") if isinstance(response, Mapping) else None
            if isinstance(usage, Mapping):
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
        cached_details = usage.get("input_tokens_details")
        if not isinstance(cached_details, Mapping):
            cached_details = usage.get("prompt_tokens_details")
        cached = (
            _integer(cached_details.get("cached_tokens"))
            if isinstance(cached_details, Mapping)
            else None
        ) or 0
        reasoning_details = usage.get("output_tokens_details")
        if not isinstance(reasoning_details, Mapping):
            reasoning_details = usage.get("completion_tokens_details")
        reasoning = (
            _integer(reasoning_details.get("reasoning_tokens"))
            if isinstance(reasoning_details, Mapping)
            else None
        ) or 0
        total = _integer(usage.get("total_tokens"))
        totals["input_tokens"] += input_tokens
        totals["cached_input_tokens"] += min(cached, input_tokens)
        totals["output_tokens"] += output_tokens
        totals["reasoning_tokens"] += min(reasoning, output_tokens)
        totals["total_tokens"] += total if total is not None else input_tokens + output_tokens

    model_stats = trajectory.get("info")
    model_stats = model_stats.get("model_stats") if isinstance(model_stats, Mapping) else None
    api_calls = (
        _integer(model_stats.get("api_calls"))
        if isinstance(model_stats, Mapping)
        else None
    )
    if api_calls is None:
        api_calls = len(records)
    totals["uncached_input_tokens"] = max(
        0, totals["input_tokens"] - totals["cached_input_tokens"]
    )
    return {
        "status": STATUS_COLLECTED if records else STATUS_NOT_COLLECTED,
        "reason": None if records else "trajectory contains no response usage records",
        "api_calls": api_calls,
        **totals,
        "usage_records": len(records),
    }


def _trajectory_metrics(attempt_dir: Path) -> JsonObject:
    path = attempt_dir / "trajectory.json"
    trajectory = _read_json(path)
    if trajectory is None:
        return {
            "status": STATUS_UNAVAILABLE,
            "reason": "trajectory.json is missing or invalid",
            "api_calls": None,
            "input_tokens": None,
            "cached_input_tokens": None,
            "uncached_input_tokens": None,
            "output_tokens": None,
            "reasoning_tokens": None,
            "total_tokens": None,
            "usage_records": 0,
        }
    return _sum_usage_records(trajectory)


def _tool_metrics(run_metadata: Mapping[str, Any]) -> JsonObject:
    agent_result = run_metadata.get("agent_result")
    usage = agent_result.get("tool_usage") if isinstance(agent_result, Mapping) else None
    if not isinstance(usage, Mapping):
        return {
            "status": STATUS_UNAVAILABLE,
            "reason": "run metadata has no tool usage counters",
            "successes": {},
            "failures": {},
            "total_successes": None,
            "total_failures": None,
            "source_calls": None,
            "source_bytes_returned": None,
            "harness_runs": None,
            "harness_attempts": None,
        }

    def counts(name: str) -> dict[str, int]:
        value = usage.get(name)
        if not isinstance(value, Mapping):
            return {}
        return {
            str(key): parsed
            for key, raw in value.items()
            if (parsed := _integer(raw)) is not None
        }

    successes = counts("successes")
    failures = counts("failures")

    def counter(name: str) -> int | None:
        return _integer(usage.get(name))

    return {
        "status": STATUS_COLLECTED,
        "successes": successes,
        "failures": failures,
        "total_successes": sum(successes.values()),
        "total_failures": sum(failures.values()),
        "source_calls": counter("source_calls"),
        "source_bytes_returned": counter("source_bytes_returned"),
        "harness_runs": counter("harness_runs"),
        "harness_attempts": counter("harness_attempts"),
    }


def _submission_metrics(attempt_dir: Path) -> JsonObject:
    root = attempt_dir / "submission"
    if not root.is_dir():
        return {
            "status": STATUS_UNAVAILABLE,
            "reason": "sealed submission directory is missing",
            "file_count": None,
            "test_file_count": None,
            "total_bytes": None,
            "test_bytes": None,
            "total_lines": None,
            "test_lines": None,
        }

    file_count = 0
    test_file_count = 0
    total_bytes = 0
    test_bytes = 0
    total_lines = 0
    test_lines = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames if not (Path(directory) / name).is_symlink()
        )
        for name in sorted(filenames):
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                return {
                    "status": STATUS_INVALID,
                    "reason": "submission contains a symlink or non-regular file",
                    "file_count": file_count,
                    "test_file_count": test_file_count,
                    "total_bytes": total_bytes,
                    "test_bytes": test_bytes,
                    "total_lines": total_lines,
                    "test_lines": test_lines,
                }
            try:
                data = path.read_bytes()
            except OSError:
                return {
                    "status": STATUS_INVALID,
                    "reason": "submission file could not be read",
                    "file_count": file_count,
                    "test_file_count": test_file_count,
                    "total_bytes": total_bytes,
                    "test_bytes": test_bytes,
                    "total_lines": total_lines,
                    "test_lines": test_lines,
                }
            relative = path.relative_to(root).as_posix()
            is_test = relative != "run_stage2_tests.sh"
            lines = data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
            file_count += 1
            total_bytes += len(data)
            total_lines += lines
            if is_test:
                test_file_count += 1
                test_bytes += len(data)
                test_lines += lines
    return {
        "status": STATUS_COLLECTED,
        "file_count": file_count,
        "test_file_count": test_file_count,
        "total_bytes": total_bytes,
        "test_bytes": test_bytes,
        "total_lines": total_lines,
        "test_lines": test_lines,
        "assertion_count": _metric(
            status=STATUS_NOT_COLLECTED,
            reason="historical submission format has no trusted assertion schema",
        ),
    }


def _replay_metrics(attempt_dir: Path, attempt: Mapping[str, Any]) -> JsonObject:
    path = attempt_dir / "replay" / "replay_provenance.json"
    provenance = _read_json(path)
    if provenance is None:
        return {
            "status": STATUS_UNAVAILABLE,
            "reason": "replay provenance is missing or invalid",
            "stable": None,
            "stability_value": None,
            "completed_replays": 0,
            "replay_count": None,
            "elapsed_seconds": None,
            "candidate_starts": None,
        }
    replays = provenance.get("replays")
    replays = replays if isinstance(replays, list) else []
    completed = [
        item
        for item in replays
        if isinstance(item, Mapping) and item.get("status") == "completed"
    ]
    stable = provenance.get("byte_identical") is True and len(completed) == len(replays)
    elapsed = sum(
        value
        for item in completed
        if (value := _number(item.get("elapsed_seconds"))) is not None
    )
    starts = sum(
        int(budget["used"])
        for item in completed
        if isinstance(item, Mapping)
        and isinstance(item.get("candidate_budget"), Mapping)
        and (budget := item["candidate_budget"]).get("used") is not None
        and _integer(budget.get("used")) is not None
    )
    return {
        "status": STATUS_COLLECTED,
        "stable": stable,
        "stability_value": 1.0 if stable else 0.0,
        "completed_replays": len(completed),
        "replay_count": len(replays),
        "elapsed_seconds": elapsed,
        "candidate_starts": starts,
        "byte_identical": provenance.get("byte_identical"),
        "clean_replay_ok": attempt.get("clean_replay_ok"),
    }


def _trusted_artifact_path(attempt_dir: Path, filename: str) -> Path:
    attempt_root = attempt_dir.resolve()
    raw_root = attempt_dir / TRUSTED_METRICS_DIR
    if raw_root.is_symlink():
        raise ValueError("trusted metric directory must not be a symlink")
    root = raw_root.resolve()
    if not root.is_relative_to(attempt_root):
        raise ValueError("trusted metric directory escaped the attempt directory")
    raw_path = root / filename
    if raw_path.is_symlink():
        raise ValueError("trusted metric artifact must not be a symlink")
    path = raw_path.resolve()
    if not path.is_relative_to(root):
        raise ValueError("trusted metric artifact escaped the attempt directory")
    return path


def _coverage_dimension(
    artifact: Mapping[str, Any], name: str
) -> JsonObject:
    raw = artifact.get(name)
    if raw is None:
        aliases = {
            "statement": ("line", "line_coverage", "statement_coverage"),
            "branch": ("branch_coverage",),
            "function": ("method", "method_coverage", "function_coverage"),
        }
        for alias in aliases.get(name, ()):
            if artifact.get(alias) is not None:
                raw = artifact[alias]
                break
    if isinstance(raw, Mapping):
        covered = _integer(raw.get("covered"))
        total = _integer(raw.get("total"), minimum=1)
        ratio = _number(raw.get("ratio"), minimum=0.0)
        if total is not None and covered is not None and covered <= total:
            computed = covered / total
            if ratio is not None and not math.isclose(ratio, computed, rel_tol=1e-9, abs_tol=1e-9):
                return _metric(
                    status=STATUS_INVALID,
                    reason=f"{name} ratio disagrees with covered/total",
                )
            ratio = computed
        if ratio is not None and 0.0 <= ratio <= 1.0:
            return _metric(
                value=ratio,
                status=STATUS_COLLECTED,
                covered=covered,
                total=total,
            )
    elif _number(raw, minimum=0.0) is not None and 0.0 <= float(raw) <= 1.0:
        return _metric(value=float(raw), status=STATUS_COLLECTED)
    return _metric(
        status=STATUS_NOT_COLLECTED,
        reason=f"trusted artifact has no valid {name} coverage",
    )


def _coverage_metrics(attempt_dir: Path) -> JsonObject:
    try:
        path = _trusted_artifact_path(attempt_dir, COVERAGE_ARTIFACT)
    except ValueError as exc:
        return {
            "status": STATUS_INVALID,
            "reason": str(exc),
            "artifact": None,
            "statement": _metric(status=STATUS_INVALID, reason=str(exc)),
            "branch": _metric(status=STATUS_INVALID, reason=str(exc)),
            "function": _metric(status=STATUS_INVALID, reason=str(exc)),
        }
    if not path.is_file():
        reason = "trusted coverage artifact was not collected"
        return {
            "status": STATUS_NOT_COLLECTED,
            "reason": reason,
            "artifact": None,
            "statement": _metric(status=STATUS_NOT_COLLECTED, reason=reason),
            "branch": _metric(status=STATUS_NOT_COLLECTED, reason=reason),
            "function": _metric(status=STATUS_NOT_COLLECTED, reason=reason),
        }
    artifact = _read_json(path)
    if artifact is None:
        reason = "trusted coverage artifact is not a JSON object"
        return {
            "status": STATUS_INVALID,
            "reason": reason,
            "artifact": str(path),
            "statement": _metric(status=STATUS_INVALID, reason=reason),
            "branch": _metric(status=STATUS_INVALID, reason=reason),
            "function": _metric(status=STATUS_INVALID, reason=reason),
        }
    dimensions = {
        name: _coverage_dimension(artifact, name)
        for name in ("statement", "branch", "function")
    }
    collected = any(item["status"] == STATUS_COLLECTED for item in dimensions.values())
    return {
        "status": STATUS_COLLECTED if collected else STATUS_INVALID,
        "reason": None if collected else "trusted artifact has no valid coverage dimension",
        "artifact": str(path),
        "artifact_sha256": _sha256(path),
        "adapter": artifact.get("adapter"),
        "workload_sha256": artifact.get("workload_sha256"),
        **dimensions,
    }


def _mutation_metrics(attempt_dir: Path) -> JsonObject:
    try:
        path = _trusted_artifact_path(attempt_dir, MUTATION_ARTIFACT)
    except ValueError as exc:
        return {
            "status": STATUS_INVALID,
            "reason": str(exc),
            "score": _metric(status=STATUS_INVALID, reason=str(exc)),
        }
    if not path.is_file():
        reason = "trusted mutation artifact was not collected"
        return {
            "status": STATUS_NOT_COLLECTED,
            "reason": reason,
            "artifact": None,
            "score": _metric(status=STATUS_NOT_COLLECTED, reason=reason),
        }
    artifact = _read_json(path)
    if artifact is None:
        reason = "trusted mutation artifact is not a JSON object"
        return {
            "status": STATUS_INVALID,
            "reason": reason,
            "artifact": str(path),
            "score": _metric(status=STATUS_INVALID, reason=reason),
        }
    valid = _integer(artifact.get("valid_mutants"), minimum=1)
    killed = _integer(artifact.get("killed_mutants"))
    if valid is None or killed is None or killed > valid:
        reason = "valid_mutants/killed_mutants is invalid"
        return {
            "status": STATUS_INVALID,
            "reason": reason,
            "artifact": str(path),
            "score": _metric(status=STATUS_INVALID, reason=reason),
        }
    score = killed / valid
    return {
        "status": STATUS_COLLECTED,
        "reason": None,
        "artifact": str(path),
        "artifact_sha256": _sha256(path),
        "adapter": artifact.get("adapter"),
        "valid_mutants": valid,
        "killed_mutants": killed,
        "equivalent_mutants": _integer(artifact.get("equivalent_mutants")) or 0,
        "compile_failed_mutants": _integer(artifact.get("compile_failed_mutants")) or 0,
        "score": _metric(
            value=score,
            status=STATUS_COLLECTED,
            killed=killed,
            valid=valid,
        ),
    }


def _primary_coverage_metric(coverage: Mapping[str, Any]) -> JsonObject:
    """Select branch coverage, then the documented statement fallback."""

    for dimension in ("branch", "statement"):
        metric = coverage.get(dimension)
        if (
            isinstance(metric, Mapping)
            and metric.get("status") == STATUS_COLLECTED
            and _number(metric.get("value")) is not None
        ):
            return {**dict(metric), "dimension": dimension}
    return _metric(
        status=STATUS_NOT_COLLECTED,
        reason="neither trusted branch nor statement coverage was collected",
        dimension=None,
    )


def build_attempt_metrics(
    attempt_dir: Path | str | None,
    attempt: Mapping[str, Any],
    *,
    run_metadata: Mapping[str, Any] | None = None,
) -> JsonObject:
    """Build one attempt's standard metrics without invoking a model."""

    directory = Path(attempt_dir).expanduser().resolve() if attempt_dir else None
    metadata = dict(run_metadata or {})
    if directory is not None and not metadata:
        metadata = _read_json(directory / "run_metadata.json") or {}

    trajectory = (
        _trajectory_metrics(directory)
        if directory is not None
        else {
            "status": STATUS_UNAVAILABLE,
            "reason": "attempt directory is unavailable",
            "api_calls": None,
            "input_tokens": None,
            "cached_input_tokens": None,
            "uncached_input_tokens": None,
            "output_tokens": None,
            "reasoning_tokens": None,
            "total_tokens": None,
            "usage_records": 0,
        }
    )
    tool = _tool_metrics(metadata)
    submission = (
        _submission_metrics(directory)
        if directory is not None
        else {
            "status": STATUS_UNAVAILABLE,
            "reason": "attempt directory is unavailable",
        }
    )
    replay = (
        _replay_metrics(directory, attempt)
        if directory is not None
        else {
            "status": STATUS_UNAVAILABLE,
            "reason": "attempt directory is unavailable",
            "stable": None,
            "stability_value": None,
        }
    )
    coverage = (
        _coverage_metrics(directory)
        if directory is not None
        else {
            "status": STATUS_NOT_COLLECTED,
            "reason": "trusted coverage artifact was not collected",
            "statement": _metric(status=STATUS_NOT_COLLECTED),
            "branch": _metric(status=STATUS_NOT_COLLECTED),
            "function": _metric(status=STATUS_NOT_COLLECTED),
        }
    )
    mutation = (
        _mutation_metrics(directory)
        if directory is not None
        else {
            "status": STATUS_NOT_COLLECTED,
            "reason": "trusted mutation artifact was not collected",
            "score": _metric(status=STATUS_NOT_COLLECTED),
        }
    )

    elapsed = _number(metadata.get("elapsed_seconds"))
    official = attempt.get("official_protocol_valid")
    completed = attempt.get("attempt_completed")
    replay_ok = attempt.get("clean_replay_ok")
    stable = replay.get("stable")
    eligible = (
        official is True
        and completed is True
        and replay_ok is True
        and stable is True
    )
    semantic = {
        "progress_score": attempt.get("testability_progress_score"),
        "observation_field_f1": attempt.get("observation_field_f1"),
    }
    return {
        "schema_version": SCORING_SCHEMA,
        "policy": {
            "primary_effectiveness": ["branch_coverage", "mutation_score"],
            "coverage_fallback": "statement_coverage",
            "efficiency_metrics_are_not_composed": True,
            "missing_metrics_are_not_zero": True,
        },
        "eligibility": {
            "official_protocol_valid": official,
            "attempt_completed": completed,
            "clean_replay_ok": replay_ok,
            "replay_stable": stable,
            "effectiveness_eligible": eligible,
        },
        "semantic": semantic,
        "effectiveness": {
            "primary_coverage": _primary_coverage_metric(coverage),
            "statement_coverage": coverage["statement"],
            "branch_coverage": coverage["branch"],
            "function_coverage": coverage["function"],
            "mutation_score": mutation["score"],
            "coverage_status": coverage["status"],
            "mutation_status": mutation["status"],
        },
        "efficiency": {
            "wall_seconds": _metric(
                value=elapsed,
                status=STATUS_COLLECTED if elapsed is not None else STATUS_NOT_COLLECTED,
                reason=None if elapsed is not None else "elapsed_seconds is unavailable",
            ),
            "api_calls": _metric(
                value=trajectory.get("api_calls"),
                status=trajectory["status"],
                reason=trajectory.get("reason"),
            ),
            "input_tokens": _metric(
                value=trajectory.get("input_tokens"),
                status=trajectory["status"],
                reason=trajectory.get("reason"),
            ),
            "cached_input_tokens": _metric(
                value=trajectory.get("cached_input_tokens"),
                status=trajectory["status"],
                reason=trajectory.get("reason"),
            ),
            "uncached_input_tokens": _metric(
                value=trajectory.get("uncached_input_tokens"),
                status=trajectory["status"],
                reason=trajectory.get("reason"),
            ),
            "output_tokens": _metric(
                value=trajectory.get("output_tokens"),
                status=trajectory["status"],
                reason=trajectory.get("reason"),
            ),
            "reasoning_tokens": _metric(
                value=trajectory.get("reasoning_tokens"),
                status=trajectory["status"],
                reason=trajectory.get("reason"),
            ),
            "total_tokens": _metric(
                value=trajectory.get("total_tokens"),
                status=trajectory["status"],
                reason=trajectory.get("reason"),
            ),
            "tool_calls": tool,
        },
        "suite": submission,
        "replay": {
            "stability": _metric(
                value=replay.get("stability_value"),
                status=replay["status"],
                reason=replay.get("reason"),
                stable=replay.get("stable"),
            ),
            "elapsed_seconds": _metric(
                value=replay.get("elapsed_seconds"),
                status=replay["status"],
                reason=replay.get("reason"),
            ),
            "candidate_starts": _metric(
                value=replay.get("candidate_starts"),
                status=replay["status"],
                reason=replay.get("reason"),
            ),
            "completed_replays": replay.get("completed_replays"),
            "replay_count": replay.get("replay_count"),
            "byte_identical": replay.get("byte_identical"),
        },
    }


def _numeric_summary(values: Sequence[float]) -> JsonObject:
    if not values:
        return {"status": STATUS_NOT_COLLECTED, "value": None, "n": 0}
    return {
        "status": STATUS_COLLECTED,
        "value": sum(values) / len(values),
        "n": len(values),
        "min": min(values),
        "max": max(values),
    }


def _collect_metric_values(
    attempts: Sequence[Mapping[str, Any]], *path: str
) -> list[float]:
    values: list[float] = []
    for attempt in attempts:
        metrics = attempt.get("quality_metrics")
        if not isinstance(metrics, Mapping):
            continue
        value: Any = metrics
        for key in path:
            value = value.get(key) if isinstance(value, Mapping) else None
        eligibility = metrics.get("eligibility")
        eligible = (
            eligibility.get("effectiveness_eligible")
            if isinstance(eligibility, Mapping)
            else None
        )
        if path[:1] == ("effectiveness",) and eligible is not True:
            continue
        if isinstance(value, Mapping):
            status = value.get("status")
            raw = value.get("value")
            number = _number(raw)
            if status == STATUS_COLLECTED and number is not None:
                values.append(number)
        else:
            # Suite counts are stored as ordinary integers because they are
            # descriptive sizes rather than normalized scores.
            number = _number(value)
            if number is not None:
                values.append(number)
    return values


def aggregate_quality_metrics(
    attempts: Sequence[Mapping[str, Any]],
) -> JsonObject:
    """Aggregate standard metrics without creating a composite score."""

    return {
        "schema_version": SCORING_SCHEMA,
        "primary_effectiveness": {
            "primary_coverage": _numeric_summary(
                _collect_metric_values(attempts, "effectiveness", "primary_coverage")
            ),
            "branch_coverage": _numeric_summary(
                _collect_metric_values(attempts, "effectiveness", "branch_coverage")
            ),
            "mutation_score": _numeric_summary(
                _collect_metric_values(attempts, "effectiveness", "mutation_score")
            ),
            "statement_coverage": _numeric_summary(
                _collect_metric_values(attempts, "effectiveness", "statement_coverage")
            ),
            "function_coverage": _numeric_summary(
                _collect_metric_values(attempts, "effectiveness", "function_coverage")
            ),
        },
        "efficiency": {
            name: _numeric_summary(
                _collect_metric_values(attempts, "efficiency", name)
            )
            for name in (
                "wall_seconds",
                "api_calls",
                "input_tokens",
                "cached_input_tokens",
                "uncached_input_tokens",
                "output_tokens",
                "reasoning_tokens",
                "total_tokens",
            )
        },
        "suite": {
            name: _numeric_summary(
                _collect_metric_values(attempts, "suite", name)
            )
            for name in (
                "file_count",
                "test_file_count",
                "total_bytes",
                "test_bytes",
                "total_lines",
                "test_lines",
            )
        },
        "replay": {
            "stability": _numeric_summary(
                _collect_metric_values(attempts, "replay", "stability")
            ),
            "elapsed_seconds": _numeric_summary(
                _collect_metric_values(attempts, "replay", "elapsed_seconds")
            ),
            "candidate_starts": _numeric_summary(
                _collect_metric_values(attempts, "replay", "candidate_starts")
            ),
        },
        "collection": {
            "attempts": len(attempts),
            "attempts_with_metrics": sum(
                isinstance(attempt.get("quality_metrics"), Mapping) for attempt in attempts
            ),
            "effectiveness_eligible_attempts": sum(
                isinstance(attempt.get("quality_metrics"), Mapping)
                and isinstance(
                    attempt["quality_metrics"].get("eligibility"), Mapping
                )
                and attempt["quality_metrics"]["eligibility"].get(
                    "effectiveness_eligible"
                ) is True
                for attempt in attempts
            ),
        },
    }


__all__ = [
    "COVERAGE_ARTIFACT",
    "MUTATION_ARTIFACT",
    "SCORING_SCHEMA",
    "STATUS_COLLECTED",
    "STATUS_INVALID",
    "STATUS_NOT_COLLECTED",
    "STATUS_UNAVAILABLE",
    "aggregate_quality_metrics",
    "build_attempt_metrics",
]
