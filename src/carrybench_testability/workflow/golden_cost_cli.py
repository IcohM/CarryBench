#!/usr/bin/env python3
"""CLI for golden-admitted, cost-based testability evaluation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence


if __package__ in {None, ""}:
    workspace_root = Path(__file__).resolve().parents[2]
    if str(workspace_root) not in sys.path:
        sys.path.insert(0, str(workspace_root))

from carrybench_testability.workflow.golden_cost_pipeline import (
    make_launch_plan,
    prepare_experiment,
    report,
    run_agent,
    run_all,
    write_launch_config,
)
from carrybench_testability.workflow.golden_cost_protocol import (
    DEFAULT_AGENT_STEP_LIMIT,
    DEFAULT_CANDIDATE_START_LIMIT,
    DEFAULT_HARNESS_RUN_LIMIT,
    DEFAULT_SUBMISSION_CHECK_LIMIT,
    DEFAULT_RUNNER_IMAGE,
)


def _render(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _config(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", required=True, type=Path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Admit Stage2 Python suites by hidden golden replay, then report "
            "construction cost and suite complexity"
        )
    )
    commands = parser.add_subparsers(dest="command", required=True)
    launch = commands.add_parser("launch")
    launch.add_argument("--experiment-id", required=True)
    launch.add_argument("--st1-path", required=True, type=Path)
    launch.add_argument("--task-id", required=True)
    launch.add_argument("--instance-id")
    launch.add_argument("--model-profile", required=True)
    launch.add_argument(
        "--runner-image",
        default=DEFAULT_RUNNER_IMAGE,
        help="Python runner image used for Stage2 test execution",
    )
    launch.add_argument(
        "--agent-step-limit",
        type=int,
        default=DEFAULT_AGENT_STEP_LIMIT,
    )
    launch.add_argument(
        "--submission-check-limit",
        type=int,
        default=DEFAULT_SUBMISSION_CHECK_LIMIT,
    )
    launch.add_argument(
        "--candidate-start-limit",
        type=int,
        default=DEFAULT_CANDIDATE_START_LIMIT,
    )
    launch.add_argument(
        "--harness-run-limit",
        type=int,
        default=DEFAULT_HARNESS_RUN_LIMIT,
    )
    launch.add_argument("--budget-ledger", type=Path)
    launch.add_argument("--dry-run", action="store_true")
    launch.add_argument(
        "--prepare-only",
        action="store_true",
        help="write the config and complete model-free preparation only",
    )
    for name in ("prepare", "run-agent", "report", "run-all"):
        command = commands.add_parser(name)
        _config(command)
    return parser


def dispatch(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "launch":
        plan = make_launch_plan(
            experiment_id=args.experiment_id,
            st1_path=args.st1_path,
            task_id=args.task_id,
            model_profile=args.model_profile,
            instance_id=args.instance_id,
            agent_step_limit=args.agent_step_limit,
            candidate_start_limit=args.candidate_start_limit,
            harness_run_limit=args.harness_run_limit,
            submission_check_limit=args.submission_check_limit,
            budget_ledger=args.budget_ledger,
            runner_image=args.runner_image,
        )
        if args.dry_run:
            return {"dry_run": True, "plan": plan}
        config = write_launch_config(plan)
        if args.prepare_only:
            manifest = prepare_experiment(config)
            return {
                "dry_run": False,
                "prepared_only": True,
                "config": str(config),
                "status": manifest["status"],
                "run": plan["paths"]["run"],
            }
        result = run_all(config)
        return {
            "dry_run": False,
            "config": str(config),
            "status": result["manifest"]["status"],
            "report": plan["paths"]["report"],
        }
    if args.command == "prepare":
        return prepare_experiment(args.config)
    if args.command == "run-agent":
        return run_agent(args.config)
    if args.command == "report":
        return report(args.config)
    if args.command == "run-all":
        return run_all(args.config)
    raise AssertionError(args.command)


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
