#!/usr/bin/env python3
"""Command-line entrypoint for the coverage-only testability lifecycle."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence


# Support the documented direct invocation from the workspace root as well as
# ``python -m carrybench_testability.workflow.cli``.
if __package__ in {None, ""}:
    workspace_root = Path(__file__).resolve().parents[2]
    if str(workspace_root) not in sys.path:
        sys.path.insert(0, str(workspace_root))

from carrybench_testability.workflow.coverage_pipeline import (
    evaluate,
    make_launch_plan,
    measure,
    prepare_experiment,
    report,
    run_agent,
    run_all,
    write_launch_config,
)
from carrybench_testability.workflow.locking import experiment_lock


def _render(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _add_config_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        required=True,
        type=Path,
        help="experiment config previously created by launch",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Measure normalized production-code coverage of a "
            "Stage2-authored test suite"
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    launch = subparsers.add_parser(
        "launch",
        help="create a config and run the complete workflow",
    )
    launch.add_argument("--experiment-id", required=True)
    launch.add_argument("--st1-path", required=True, type=Path)
    launch.add_argument("--model-profile", required=True)
    launch.add_argument("--repetitions", type=int, default=1)
    launch.add_argument(
        "--instance-id",
        help="registered instance id; required only for an anonymous bare workspace",
    )
    launch.add_argument(
        "--task-id",
        help="registered benchmark task id; omit for the generic internal task",
    )
    launch.add_argument(
        "--candidate-start-limit",
        type=int,
        default=12,
        help="upper bound on Stage1 process starts per authoring/measurement attempt",
    )
    launch.add_argument(
        "--harness-run-limit",
        type=int,
        default=3,
        help="upper bound on authoring diagnostic harness runs",
    )
    launch.add_argument(
        "--registry",
        type=Path,
        help=argparse.SUPPRESS,
    )
    launch.add_argument(
        "--dry-run",
        action="store_true",
        help="print the resolved plan without creating any file or directory",
    )

    for name, help_text in (
        ("prepare", "freeze Stage1, language adapter, and measurement contract"),
        ("run-agent", "run missing Stage2 attempts"),
        ("measure", "run each sealed harness once with trusted instrumentation"),
        ("eval", "validate coverage receipts and compute production coverage"),
        ("report", "write coverage-only JSON, CSV, and Markdown"),
        ("run-all", "resume every unfinished workflow phase"),
    ):
        command = subparsers.add_parser(name, help=help_text)
        _add_config_argument(command)
        if name == "prepare":
            command.add_argument(
                "--skip-tool-probe",
                action="store_true",
                help="model-free development only; record the native-tool probe as not run",
            )

    return parser


def _launch(args: argparse.Namespace) -> dict[str, Any]:
    plan = make_launch_plan(
        experiment_id=args.experiment_id,
        st1_path=args.st1_path,
        model_profile=args.model_profile,
        repetitions=args.repetitions,
        instance_id=args.instance_id,
        task_id=args.task_id,
        registry_path=args.registry,
        candidate_start_limit=args.candidate_start_limit,
        harness_run_limit=args.harness_run_limit,
    )
    if args.dry_run:
        return {"dry_run": True, "plan": plan}
    with experiment_lock(args.experiment_id):
        config_path = write_launch_config(plan)
        result = run_all(config_path, _acquire_lock=False)
    report_value = result["report"]
    diagnostics = report_value.get("diagnostics", {})
    return {
        "dry_run": False,
        "config": str(config_path),
        "run": plan["paths"]["run"],
        "report": plan["paths"]["report"],
        "log": plan["paths"]["log"],
        "status": result["manifest"]["status"],
        "report_aggregate": report_value["aggregate"],
        "golden_observer_sanity": diagnostics.get(
            "golden_observer_sanity"
        ),
    }


def dispatch(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "launch":
        return _launch(args)
    if args.command == "prepare":
        return prepare_experiment(
            args.config, probe_tools=not bool(args.skip_tool_probe)
        )
    if args.command == "run-agent":
        return run_agent(args.config)
    if args.command == "measure":
        return measure(args.config)
    if args.command == "eval":
        return evaluate(args.config)
    if args.command == "report":
        return report(args.config)
    if args.command == "run-all":
        return run_all(args.config)
    raise AssertionError(f"unhandled command: {args.command}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = dispatch(args)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    sys.stdout.write(_render(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
