"""Runtime entrypoint for frozen-bank Analysability experiments."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from carrybench_analysability_runtime.exam import load_jsonl
from carrybench_analysability_runtime.pytest_contract import grade_contract_answers
from carrybench_analysability_runtime.question_bank import prepare_exam_from_question_bank


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _stage1_workspace(template: str, question: dict[str, Any]) -> Path:
    values = {
        "task_id": question.get("task_id", ""),
        "test_id": question.get("test_id", ""),
        "case_id": question.get("case_id", ""),
        "branch": question.get("branch", ""),
    }
    return Path(template.format(**values))


def _result_eval_paths(mapping: dict[str, Any]) -> dict[str, Path]:
    return {str(label): Path(str(path)) for label, path in mapping.items()}


def run_experiment(args: argparse.Namespace) -> None:
    config_path = Path(args.config)
    config = _load_json(config_path)
    experiment_id = str(config.get("experiment_id") or config_path.stem)
    run_root = Path(str(config.get("run_root") or f"runs/{experiment_id}"))
    log_dir = Path(str(config.get("log_dir") or f"logs/{experiment_id}"))
    tests_root = Path(str(config.get("tests_root", "src/carrybench_stage1/data/tasks")))
    result_eval_paths = _result_eval_paths(config.get("result_evals", {}))
    if not result_eval_paths:
        raise SystemExit("run-experiment config requires non-empty result_evals")
    run_root.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    model_config = config.get("stage2_model", {})
    model_profile = model_config.get("profile")
    model_name = model_config.get("name")
    chat_completions = bool(model_config.get("chat_completions", False))
    step_limit = int(model_config.get("step_limit", 200))
    read_tool_budget = int(model_config.get("read_tool_budget", 5))
    cost_limit = model_config.get("cost_limit")
    compare_config = config.get("compare", {})
    docker_timeout = int(compare_config.get("docker_timeout", 180))
    compare_workers = int(compare_config.get("workers", 1))
    sampling_defaults = config.get("sampling_defaults", {})
    if not isinstance(sampling_defaults, dict):
        raise ValueError("sampling_defaults must be an object")

    from carrybench_analysability_runtime.runner import (
        CHAT_MODEL_CLASS,
        DEFAULT_MODEL_CLASS,
        run_exam,
    )

    model_class = CHAT_MODEL_CLASS if chat_completions else DEFAULT_MODEL_CLASS
    exam_manifests: dict[str, dict[str, Any]] = {}
    for task_id, exam_config in config.get("exams", {}).items():
        exam_out = run_root / "exam_packs" / str(task_id)
        exam_sampling = exam_config.get("sampling", {})
        if not isinstance(exam_sampling, dict):
            raise ValueError(f"sampling config must be an object: {task_id}")
        sampling = {**sampling_defaults, **exam_sampling}
        sample_size = sampling.get("sample_size", exam_config.get("sample_size"))
        sample_seed = int(sampling.get("seed", sampling.get("sample_seed", 0)))
        stratify_fields = sampling.get("strata", sampling.get("stratify_fields"))
        exam_manifests[str(task_id)] = prepare_exam_from_question_bank(
            bank_dir=Path(str(exam_config["question_bank"])),
            out_dir=exam_out,
            result_eval_paths=result_eval_paths,
            tests_root=tests_root,
            sample_size=int(sample_size) if sample_size is not None else None,
            sample_seed=sample_seed,
            stratify_fields=(
                [str(field) for field in stratify_fields]
                if stratify_fields
                else None
            ),
            sampling_config=sampling,
        )

    run_summaries: list[dict[str, Any]] = []
    for run_config in config.get("runs", []):
        run_id = str(run_config["run_id"])
        task_id = str(run_config["task_id"])
        exam_dir = run_root / "exam_packs" / task_id
        questions_path = exam_dir / "questions.jsonl"
        references_path = exam_dir / "references.jsonl"
        run_dir = run_root / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        if not questions_path.exists() or questions_path.stat().st_size == 0:
            summary = {
                "run_id": run_id,
                "task_id": task_id,
                "stage1_result": run_config.get("stage1_result", ""),
                "status": "skipped_no_selected_questions",
            }
            run_summaries.append(summary)
            (run_dir / "run_summary.json").write_text(
                json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            continue
        questions = load_jsonl(questions_path)
        stage1_workspace = _stage1_workspace(
            str(run_config["stage1_workspace"]), questions[0]
        )
        answers_dir = run_dir / "answers"
        comparison_dir = run_dir / "comparison_contract"
        answer = run_exam(
            questions=questions,
            out_dir=answers_dir,
            stage1_workspace=stage1_workspace,
            model_profile=(
                str(run_config.get("model_profile") or model_profile)
                if run_config.get("model_profile") or model_profile
                else None
            ),
            model_name=(
                str(run_config.get("model_name") or model_name)
                if run_config.get("model_name") or model_name
                else None
            ),
            model_class=model_class,
            task_image=run_config.get("task_image"),
            step_limit=int(run_config.get("step_limit", step_limit)),
            read_tool_budget=int(
                run_config.get("read_tool_budget", read_tool_budget)
            ),
            cost_limit=run_config.get("cost_limit", cost_limit),
        )
        comparison = grade_contract_answers(
            questions_path=questions_path,
            answers_root=answers_dir,
            references_path=references_path,
            out_dir=comparison_dir,
            docker_timeout=docker_timeout,
            workers=compare_workers,
        )
        summary = {
            "run_id": run_id,
            "task_id": task_id,
            "stage1_result": run_config.get("stage1_result", ""),
            "stage1_workspace": str(stage1_workspace),
            "answers_dir": str(answers_dir),
            "comparison_dir": str(comparison_dir),
            "answer": {
                "exit_status": answer.get("exit_status"),
                "test_count": answer.get("test_count"),
                "invocation_count": answer.get("invocation_count"),
                "submission_metadata": answer.get("submission_metadata", {}),
                "agent_run": answer.get("agent_run", {}),
            },
            "comparison": comparison,
        }
        run_summaries.append(summary)
        (run_dir / "run_summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    workflow_summary = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "experiment_id": experiment_id,
        "config_path": str(config_path),
        "run_root": str(run_root),
        "log_dir": str(log_dir),
        "exam_manifests": exam_manifests,
        "runs": run_summaries,
    }
    summary_path = run_root / "workflow_summary.json"
    summary_path.write_text(
        json.dumps(workflow_summary, ensure_ascii=False, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "experiment_id": experiment_id,
                "summary_path": str(summary_path),
                "run_count": len(run_summaries),
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run a frozen-bank CarryBench Analysability experiment."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run-experiment")
    run.add_argument("--config", required=True)
    run.set_defaults(func=run_experiment)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
