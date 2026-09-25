#!/usr/bin/env python3
"""Batch orchestration and formal E2E budget accounting for reusability runs."""

from __future__ import annotations

import argparse
import json
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from . import cli
from .oracle import load_json, load_task_package


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_batch(path: Path) -> dict[str, Any]:
    value = load_json(path)
    if value.get("schema_version") != "pb-reusability-batch-config-v1":
        raise ValueError("unsupported reusability batch config schema")
    if not isinstance(value.get("tasks"), list) or not value["tasks"]:
        raise ValueError("batch config has no tasks")
    return value


def task_rows(batch: Mapping[str, Any], selected: set[str] | None = None) -> list[dict[str, Any]]:
    rows = []
    for task in batch["tasks"]:
        task_root = cli.resolve(task["task_pack"])
        contract = load_task_package(task_root)
        row = {**dict(task), "task_id": contract["task_id"], "instance_id": contract["instance_id"]}
        if selected is None or row["task_id"] in selected or row["instance_id"] in selected:
            rows.append(row)
    if selected and len(rows) != len(selected):
        found = {row["task_id"] for row in rows} | {row["instance_id"] for row in rows}
        raise ValueError(f"unknown selected tasks: {sorted(selected - found)}")
    return rows


def single_config(batch: Mapping[str, Any], task: Mapping[str, Any], label: str) -> dict[str, Any]:
    run_root = cli.resolve(batch["run_root"]) / task["task_id"] / label
    log_root = cli.resolve(batch["log_root"]) / task["task_id"] / label
    return {
        "schema_version": "pb-reusability-run-config-v2",
        "experiment_id": f"{batch['experiment_id']}:{task['task_id']}:{label}",
        "task_pack": task["task_pack"],
        "stage1_artifact": task["stage1_artifact"],
        "stage2_profile": batch["stage2_profile"],
        "run_root": str(run_root),
        "log_root": str(log_root),
        "run_label": label,
        "stage2_limits": dict(batch.get("stage2_limits", {})),
        "max_submissions": int(batch.get("max_submissions", cli.MAX_SUBMISSIONS)),
    }


def ledger_path(batch: Mapping[str, Any]) -> Path:
    return cli.resolve(batch["run_root"]) / "formal_e2e_budget.json"


def load_ledger(batch: Mapping[str, Any]) -> dict[str, Any]:
    path = ledger_path(batch)
    maximum = int(batch.get("formal_e2e_budget", 20))
    if path.is_file():
        value = load_json(path)
        if int(value["maximum_attempts"]) != maximum:
            raise ValueError("configured budget disagrees with existing formal ledger")
        return value
    return {
        "schema_version": "pb-reusability-formal-budget-v1",
        "experiment_id": batch["experiment_id"],
        "maximum_attempts": maximum,
        "attempts": [],
    }


def save_ledger(batch: Mapping[str, Any], ledger: Mapping[str, Any]) -> None:
    cli.write_json(ledger_path(batch), ledger)


def formal_attempt_key(
    attempts: list[Mapping[str, Any]], task_id: str, label: str
) -> tuple[str, int]:
    base = f"{task_id}:{label}"
    attempt_index = sum(
        1
        for row in attempts
        if str(row.get("task_id")) == task_id and str(row.get("label")) == label
    ) + 1
    key = base if attempt_index == 1 else f"{base}:retry-{attempt_index}"
    return key, attempt_index


def reserve_attempt(batch: Mapping[str, Any], task: Mapping[str, Any], label: str) -> int:
    ledger = load_ledger(batch)
    attempts = ledger["attempts"]
    key, attempt_index = formal_attempt_key(attempts, str(task["task_id"]), label)
    if any(row["key"] == key for row in attempts):
        raise RuntimeError(f"formal attempt key collision: {key}")
    if len(attempts) >= int(ledger["maximum_attempts"]):
        raise RuntimeError("formal E2E budget exhausted")
    prepared_config = single_config(batch, task, label)
    manifest_path = cli.run_paths(prepared_config)["manifest"]
    prepared_manifest = load_json(manifest_path) if manifest_path.is_file() else {}
    number = len(attempts) + 1
    attempts.append({
        "number": number,
        "key": key,
        "attempt_index": attempt_index,
        "task_id": task["task_id"],
        "instance_id": task["instance_id"],
        "label": label,
        "stage1_artifact": str(cli.resolve(task["stage1_artifact"])),
        "stage2_profile": batch["stage2_profile"],
        "cell_id": prepared_manifest.get("cell_id"),
        "cell": prepared_manifest.get("cell"),
        "status": "agent_running",
        "reserved_at": utc_now(),
    })
    save_ledger(batch, ledger)
    return number


def finish_attempt(
    batch: Mapping[str, Any],
    number: int,
    status: str,
    detail: str = "",
    metadata: Mapping[str, Any] | None = None,
) -> None:
    ledger = load_ledger(batch)
    row = next(item for item in ledger["attempts"] if int(item["number"]) == number)
    row.update({"status": status, "finished_at": utc_now()})
    if metadata:
        row.update(dict(metadata))
    if detail:
        row["detail"] = detail[-2000:]
    save_ledger(batch, ledger)


def write_summary(batch: Mapping[str, Any], rows: list[dict[str, Any]]) -> None:
    root = cli.resolve(batch["run_root"])
    summary_path = root / "batch_summary.json"
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    if summary_path.is_file():
        previous = load_json(summary_path)
        for row in previous.get("tasks", []):
            merged[(str(row["task_id"]), str(row["label"]))] = row
    for manifest_path in root.glob("*/*/run_manifest.json"):
        manifest = load_json(manifest_path)
        label = manifest_path.parent.name
        task_id = str(manifest["task_id"])
        key = (task_id, label)
        if key in merged:
            continue
        row = {
            "task_id": task_id,
            "instance_id": str(manifest["instance_id"]),
            "label": label,
            "status": str(manifest.get("status", "unknown")),
        }
        score_path = manifest_path.parent / "evaluation" / "score.json"
        if score_path.is_file():
            row["score"] = load_json(score_path)
        merged[key] = row
    for row in rows:
        merged[(str(row["task_id"]), str(row["label"]))] = row
    cli.write_json(root / "batch_summary.json", {
        "schema_version": "pb-reusability-batch-summary-v1",
        "experiment_id": batch["experiment_id"],
        "updated_at": utc_now(),
        "tasks": sorted(merged.values(), key=lambda row: (row["task_id"], row["label"])),
        "budget": load_ledger(batch),
    })


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--task", action="append", dest="tasks")
    parser.add_argument("--label", default="attempt-01")
    parser.add_argument("command", choices=["prepare", "run", "evaluate"])
    args = parser.parse_args()
    batch = load_batch(args.config.resolve())
    selected = set(args.tasks) if args.tasks else None
    tasks = task_rows(batch, selected)
    save_ledger(batch, load_ledger(batch))
    summary_rows = []
    exit_code = 0
    for task in tasks:
        config = single_config(batch, task, args.label)
        row = {"task_id": task["task_id"], "instance_id": task["instance_id"], "label": args.label}
        try:
            if args.command == "prepare":
                cli.prepare(config)
                row["status"] = "prepared"
            elif args.command == "evaluate":
                score = cli.evaluate(config)
                row.update({"status": "evaluated", "score": score})
            else:
                paths = cli.run_paths(config)
                if not paths["manifest"].is_file():
                    cli.prepare(config)
                number = reserve_attempt(batch, task, args.label)
                try:
                    score = cli.run_after_prepare(config)
                except Exception as exc:
                    finish_attempt(batch, number, "failed", traceback.format_exc())
                    raise exc
                status = "correct" if score["correctness_qualified"] else "incorrect"
                process = score.get("correctness_process", {})
                cost = score.get("construction_cost", {})
                finish_attempt(batch, number, status, metadata={
                    "submissions_used": process.get("submissions_used", 1),
                    "feedback_rounds_used": process.get("feedback_rounds_used", 0),
                    "first_correct_submission": process.get("first_correct_submission"),
                    "submission_budget_exhausted": process.get("submission_budget_exhausted", False),
                    "agent_api_calls": cost.get("api_calls"),
                    "agent_total_tokens": cost.get("total_tokens"),
                    "agent_cost_status": cost.get("status"),
                    "agent_cost_outcome": cost.get("outcome"),
                    "cell_id": score.get("cell_id"),
                })
                row.update({"status": status, "attempt_number": number, "score": score})
        except Exception as exc:
            exit_code = 1
            row.update({"status": "failed", "error": str(exc), "traceback": traceback.format_exc()[-4000:]})
        summary_rows.append(row)
        write_summary(batch, summary_rows)
        print(json.dumps(row, ensure_ascii=False))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
