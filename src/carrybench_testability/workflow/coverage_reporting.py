"""Small reports for coverage-only testability runs."""

from __future__ import annotations

import csv
import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .coverage_protocol import (
    PRIMARY_METRIC,
    PROTOCOL_VERSION,
    REPORT_SCHEMA,
    SCORING_SCHEMA,
    canonical_json_sha256,
    validate_measurement_policy,
)
from .coverage_scoring import aggregate_scores
from .evaluation_metrics import (
    EVALUATION_SCHEMA,
    aggregate_cost_layers,
    metric_value,
)


CSV_FIELDS = (
    "attempt_id",
    "stage1_id",
    "repetition",
    "status",
    "counted",
    "coverage",
    "covered_units",
    "eligible_units",
    "count_unit",
    "language",
    "adapter",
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
    "suite_file_count",
    "suite_bytes",
    "test_lines",
    "measurement_candidate_starts",
    "harness_runs",
    "harness_wall_seconds",
    "harness_exit_code",
    "reason",
)


def _atomic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def build_coverage_report(
    *,
    experiment_id: str,
    measurement_policy: Mapping[str, Any],
    manifest_sha256: str,
    attempts: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    """Build one report without PS/F1, exact matching, or mutation."""

    policy = validate_measurement_policy(measurement_policy)
    rows = [dict(attempt) for attempt in attempts]
    scores = []
    for row in rows:
        score = row.get("score")
        if not isinstance(score, Mapping):
            raise ValueError("attempt report row lacks score")
        if score.get("schema_version") != SCORING_SCHEMA:
            raise ValueError("attempt report row uses another scoring schema")
        scores.append(score)
    aggregate = aggregate_scores(scores)
    evaluations = [
        row["evaluation"] if isinstance(row.get("evaluation"), Mapping) else {}
        for row in rows
    ]
    costs = aggregate_cost_layers(evaluations)
    golden_values = []
    for evaluation in evaluations:
        diagnostics = evaluation.get("diagnostics")
        golden = (
            diagnostics.get("golden_observer_sanity")
            if isinstance(diagnostics, Mapping)
            else None
        )
        if isinstance(golden, Mapping):
            golden_values.append(dict(golden))
    golden_sanity: dict[str, Any] | None = None
    if golden_values:
        fingerprints = {
            canonical_json_sha256(value) for value in golden_values
        }
        if len(fingerprints) == 1:
            golden_sanity = golden_values[0]
        else:
            golden_sanity = {
                "schema_version": "pb-testability-golden-sanity-report-v1",
                "status": "inconsistent",
                "value": 0,
                "expected_value": 1,
                "scored": False,
                "reason": (
                    "attempt diagnostics disagree; coverage and cost "
                    "reporting continued"
                ),
                "distinct_diagnostics": len(fingerprints),
            }
    return {
        "schema_version": REPORT_SCHEMA,
        "protocol_version": PROTOCOL_VERSION,
        "experiment_id": experiment_id,
        "manifest_sha256": manifest_sha256,
        "measurement_policy": policy,
        "measurement_policy_sha256": canonical_json_sha256(policy),
        "primary_metric": PRIMARY_METRIC,
        "attempts": rows,
        "aggregate": aggregate,
        "evaluation": {
            "schema_version": EVALUATION_SCHEMA,
            "composition": "none",
            "layers": {
                "test_effectiveness": {
                    "primary_metric": PRIMARY_METRIC,
                    "aggregate": aggregate,
                },
                "test_construction_cost": costs["test_construction_cost"],
                "test_suite_cost": costs["test_suite_cost"],
            },
        },
        "diagnostics": {
            "golden_observer_sanity": golden_sanity,
        },
        "deprecated_metrics_present": False,
    }


def _csv_text(report: Mapping[str, Any]) -> str:
    from io import StringIO

    buffer = StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(CSV_FIELDS), extrasaction="ignore")
    writer.writeheader()
    for attempt in report["attempts"]:
        score = attempt["score"]
        evaluation = attempt.get("evaluation", {})
        value = score.get("value")
        writer.writerow(
            {
                "attempt_id": attempt.get("attempt_id"),
                "stage1_id": attempt.get("stage1_id"),
                "repetition": attempt.get("repetition"),
                "status": score.get("status"),
                "counted": str(bool(score.get("counted"))).lower(),
                "coverage": "" if value is None else f"{float(value):.12g}",
                "covered_units": (
                    "" if score.get("covered") is None else score.get("covered")
                ),
                "eligible_units": (
                    "" if score.get("total") is None else score.get("total")
                ),
                "count_unit": score.get("count_unit"),
                "language": score.get("language"),
                "adapter": score.get("adapter"),
                "authoring_wall_seconds": _csv_metric(
                    evaluation, "test_construction_cost", "authoring_wall_seconds"
                ),
                "model_requests": _csv_metric(
                    evaluation, "test_construction_cost", "model_requests"
                ),
                "input_tokens": _csv_metric(
                    evaluation, "test_construction_cost", "input_tokens"
                ),
                "cached_input_tokens": _csv_metric(
                    evaluation, "test_construction_cost", "cached_input_tokens"
                ),
                "uncached_input_tokens": _csv_metric(
                    evaluation, "test_construction_cost", "uncached_input_tokens"
                ),
                "output_tokens": _csv_metric(
                    evaluation, "test_construction_cost", "output_tokens"
                ),
                "reasoning_tokens": _csv_metric(
                    evaluation, "test_construction_cost", "reasoning_tokens"
                ),
                "total_tokens": _csv_metric(
                    evaluation, "test_construction_cost", "total_tokens"
                ),
                "source_calls": _csv_metric(
                    evaluation, "test_construction_cost", "source_calls"
                ),
                "source_bytes_returned": _csv_metric(
                    evaluation,
                    "test_construction_cost",
                    "source_bytes_returned",
                ),
                "tool_successes": _csv_metric(
                    evaluation, "test_construction_cost", "tool_successes"
                ),
                "tool_failures": _csv_metric(
                    evaluation, "test_construction_cost", "tool_failures"
                ),
                "edit_calls": _csv_metric(
                    evaluation, "test_construction_cost", "edit_calls"
                ),
                "authoring_candidate_starts": _csv_metric(
                    evaluation,
                    "test_construction_cost",
                    "authoring_candidate_starts",
                ),
                "authoring_harness_runs": _csv_metric(
                    evaluation,
                    "test_construction_cost",
                    "authoring_harness_runs",
                ),
                "suite_file_count": _csv_metric(
                    evaluation, "test_suite_cost", "suite_file_count"
                ),
                "suite_bytes": _csv_metric(
                    evaluation, "test_suite_cost", "suite_bytes"
                ),
                "test_lines": _csv_metric(
                    evaluation, "test_suite_cost", "test_lines"
                ),
                "measurement_candidate_starts": _csv_metric(
                    evaluation,
                    "test_suite_cost",
                    "measurement_candidate_starts",
                ),
                "harness_runs": _csv_metric(
                    evaluation, "test_suite_cost", "harness_runs"
                ),
                "harness_wall_seconds": _csv_metric(
                    evaluation, "test_suite_cost", "harness_wall_seconds"
                ),
                "harness_exit_code": _csv_metric(
                    evaluation, "test_suite_cost", "harness_exit_code"
                ),
                "reason": score.get("reason") or "",
            }
        )
    return buffer.getvalue()


def _percent(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{float(value) * 100:.2f}%"


def _csv_metric(
    evaluation: Mapping[str, Any],
    layer: str,
    metric: str,
) -> str:
    value = metric_value(evaluation, layer, metric)
    return "" if value is None else f"{value}"


def _display_metric(
    evaluation: Mapping[str, Any],
    layer: str,
    metric: str,
    *,
    decimals: int | None = None,
) -> str:
    value = metric_value(evaluation, layer, metric)
    if value is None:
        return "n/a"
    if decimals is not None:
        return f"{float(value):.{decimals}f}"
    return f"{value:g}" if isinstance(value, float) else str(value)


def _markdown_text(report: Mapping[str, Any]) -> str:
    aggregate = report["aggregate"]
    lines = [
        "# Testability Evaluation Report",
        "",
        f"- Experiment: `{report['experiment_id']}`",
        f"- Protocol: `{report['protocol_version']}`",
        f"- Primary metric: `{report['primary_metric']}`",
        f"- Attempt-macro production coverage: **{_percent(aggregate['value'])}**",
        (
            f"- Completeness: {aggregate['n_scored']}/{aggregate['n_total']} "
            f"scored, {aggregate['n_missing']} infrastructure-missing"
        ),
    ]
    golden = report.get("diagnostics", {}).get("golden_observer_sanity")
    if isinstance(golden, Mapping):
        if golden.get("value") is None:
            rendered_golden = str(golden.get("status", "n/a"))
        else:
            rendered_golden = (
                f"{golden.get('value')} ({golden.get('status', 'unknown')})"
            )
        lines.append(
            "- Golden-observer sanity: "
            f"**{rendered_golden}**; expected `1`, diagnostic only"
        )
        if golden.get("reason"):
            lines.append(f"- Golden diagnostic: `{golden['reason']}`")
    lines.extend(
        [
        "",
        "| attempt | Stage1 | repetition | status | coverage | count unit | language | adapter |",
        "| --- | --- | ---: | --- | ---: | --- | --- | --- |",
        ]
    )
    for attempt in report["attempts"]:
        score = attempt["score"]
        lines.append(
            "| {attempt} | {stage1} | {repetition} | {status} | {value} | "
            "{count_unit} | {language} | {adapter} |".format(
                attempt=attempt.get("attempt_id", ""),
                stage1=attempt.get("stage1_id", ""),
                repetition=attempt.get("repetition", ""),
                status=score.get("status", ""),
                value=_percent(score.get("value")),
                count_unit=score.get("count_unit", ""),
                language=score.get("language", ""),
                adapter=score.get("adapter", ""),
            )
        )
    lines.extend(
        [
            "",
            "## Test Construction Cost",
            "",
            "| attempt | requests | total tokens | uncached input | output | source calls | source bytes | edits | tool failures | candidate starts | harness runs | wall s |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for attempt in report["attempts"]:
        evaluation = attempt.get("evaluation", {})
        lines.append(
            "| {attempt} | {requests} | {total_tokens} | {uncached} | {output} | "
            "{source_calls} | {source_bytes} | {edits} | {tool_failures} | "
            "{candidate_starts} | {harness_runs} | {wall_s} |".format(
                attempt=attempt.get("attempt_id", ""),
                requests=_display_metric(
                    evaluation, "test_construction_cost", "model_requests"
                ),
                total_tokens=_display_metric(
                    evaluation, "test_construction_cost", "total_tokens"
                ),
                uncached=_display_metric(
                    evaluation,
                    "test_construction_cost",
                    "uncached_input_tokens",
                ),
                output=_display_metric(
                    evaluation, "test_construction_cost", "output_tokens"
                ),
                source_calls=_display_metric(
                    evaluation, "test_construction_cost", "source_calls"
                ),
                source_bytes=_display_metric(
                    evaluation,
                    "test_construction_cost",
                    "source_bytes_returned",
                ),
                edits=_display_metric(
                    evaluation, "test_construction_cost", "edit_calls"
                ),
                tool_failures=_display_metric(
                    evaluation, "test_construction_cost", "tool_failures"
                ),
                candidate_starts=_display_metric(
                    evaluation,
                    "test_construction_cost",
                    "authoring_candidate_starts",
                ),
                harness_runs=_display_metric(
                    evaluation,
                    "test_construction_cost",
                    "authoring_harness_runs",
                ),
                wall_s=_display_metric(
                    evaluation,
                    "test_construction_cost",
                    "authoring_wall_seconds",
                    decimals=3,
                ),
            )
        )
    lines.extend(
        [
            "",
            "## Test Suite Cost",
            "",
            "| attempt | files | bytes | text lines | candidate starts | harness runs | wall s | exit |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for attempt in report["attempts"]:
        evaluation = attempt.get("evaluation", {})
        lines.append(
            "| {attempt} | {suite_files} | {suite_bytes} | {test_lines} | "
            "{candidate_starts} | {harness_runs} | {wall_s} | {exit_code} |".format(
                attempt=attempt.get("attempt_id", ""),
                suite_files=_display_metric(
                    evaluation, "test_suite_cost", "suite_file_count"
                ),
                suite_bytes=_display_metric(
                    evaluation, "test_suite_cost", "suite_bytes"
                ),
                test_lines=_display_metric(
                    evaluation, "test_suite_cost", "test_lines"
                ),
                candidate_starts=_display_metric(
                    evaluation,
                    "test_suite_cost",
                    "measurement_candidate_starts",
                ),
                harness_runs=_display_metric(
                    evaluation, "test_suite_cost", "harness_runs"
                ),
                wall_s=_display_metric(
                    evaluation,
                    "test_suite_cost",
                    "harness_wall_seconds",
                    decimals=3,
                ),
                exit_code=_display_metric(
                    evaluation, "test_suite_cost", "harness_exit_code"
                ),
            )
        )
    lines.extend(
        [
            "",
            "## Language strata",
            "",
            "| language | scored/total | missing | coverage | count units |",
            "| --- | ---: | ---: | ---: | --- |",
        ]
    )
    for language, group in aggregate["by_language"].items():
        lines.append(
            "| {language} | {scored}/{total} | {missing} | {value} | {units} |".format(
                language=language,
                scored=group["n_scored"],
                total=group["n_total"],
                missing=group["n_missing"],
                value=_percent(group["value"]),
                units=", ".join(group["count_units"]),
            )
        )
    lines.extend(
        [
            "",
            "The report has three separate evaluation layers: production coverage, "
            "test-construction cost, and test-suite cost. They are not combined "
            "into a weighted score. Missing cost data is `n/a`, never zero.",
            "",
            "Golden-observer sanity is diagnostic only. The current protocol does "
            "not compute PS/F1, exact-result agreement, branch-as-primary fallback, "
            "or mutation score.",
            "",
        ]
    )
    return "\n".join(lines)


def write_coverage_report(
    report_dir: Path | str,
    report: Mapping[str, Any],
) -> dict[str, str]:
    """Atomically publish JSON, CSV, and Markdown from one report object."""

    destination = Path(report_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    json_path = destination / "report.json"
    csv_path = destination / "attempts.csv"
    markdown_path = destination / "summary.md"
    _atomic_text(
        json_path,
        json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
    )
    _atomic_text(csv_path, _csv_text(report))
    _atomic_text(markdown_path, _markdown_text(report))
    return {
        "json": str(json_path),
        "csv": str(csv_path),
        "markdown": str(markdown_path),
    }


__all__ = [
    "CSV_FIELDS",
    "build_coverage_report",
    "write_coverage_report",
]
