from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from minisweagent.agents import get_agent
from minisweagent.environments import get_environment
from minisweagent.models import get_model
from minisweagent.run.utilities.config import configure_if_first_time

from .answer_sheet import (
    CONTAINER_ANSWER_SHEET_PATH,
    build_answer_sheet_from_submission,
    load_submission_answer,
    write_answer_artifacts,
)
from .ids import safe_output_name
from .preload import copy_workspace_for_analysis


DEFAULT_MODEL_CLASS = "carrybench_analysability_runtime.readonly_model.AnalysabilityLitellmResponseModel"
CHAT_MODEL_CLASS = "carrybench_analysability_runtime.readonly_model.AnalysabilityLitellmModel"

SYSTEM_PROMPT = """You are evaluating code analysability by reasoning only.

You must infer the expected process result from the stage1 code and the managed
answer sheet. You may inspect files with the read-only tools, but you must not
run code, execute tests, invoke shells, edit source files, access the network, or
probe the program behavior.

Use list_dir, read_file, and search to understand the code and fixtures. Use
record_answer to update the managed answer sheet one question at a time, and
answer_status to check completion. When every invocation has a prediction, call
finish_exam. Do not call finish_exam with answer content; the answer sheet is the
artifact.

Some exams impose a source/fixture inspection budget. list_dir, read_file, and
search spend that budget only when they inspect source code or fixture paths.
Reading the managed answer sheet or other /workspace/.analysability exam
materials does not spend the budget. record_answer, answer_status, and
finish_exam also do not spend the budget. Tool observations report the remaining
inspection budget. If the budget is exhausted, stop trying to inspect source or
fixture files and finish the exam from prior observations.

stdout and stderr must be exact, including trailing newlines from print, println,
echo, or diagnostic helpers.

The visible question IDs are opaque. Do not infer expected behavior from hidden
pytest names or labels. For each invocation, infer the exit code, stdout, and
stderr from the provided argv/cwd/env/stdin/files and the stage1 code.

Use the minimum inspection needed across the whole exam. Reuse what you learn
from the stage1 code across questions. Do not browse unrelated documentation,
version-control metadata, generated build artifacts, system directories, or the
official test files.
"""


def _public_test_id(index: int) -> str:
    return f"q{index + 1:05d}"


def build_public_exam_payload(questions: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    visible_questions = []
    question_id_map: list[dict[str, Any]] = []
    for index, question in enumerate(questions):
        public_test_id = _public_test_id(index)
        visible_invocations = []
        for invocation in question.get("invocations", []):
            if not isinstance(invocation, dict):
                continue
            visible_invocations.append(
                {
                    "invocation_id": invocation.get("invocation_id"),
                    "index": invocation.get("index"),
                    "input": invocation.get("input"),
                }
            )
        visible_questions.append(
            {
                "test_id": public_test_id,
                "task_id": question.get("task_id"),
                "command_name": question.get("command_name"),
                "invocation_count": len(visible_invocations),
                "invocations": visible_invocations,
            }
        )
        question_id_map.append(
            {
                "public_test_id": public_test_id,
                "test_id": question.get("test_id"),
                "task_id": question.get("task_id"),
                "branch": question.get("branch"),
                "source_test": question.get("source_test"),
                "canonical_test": question.get("canonical_test"),
            }
        )
    task_ids = sorted({str(question.get("task_id", "")) for question in questions})
    payload = {
        "question_id_schema": "opaque_qid_v1",
        "task_ids": task_ids,
        "test_count": len(visible_questions),
        "invocation_count": sum(len(question.get("invocations", [])) for question in visible_questions),
        "questions": visible_questions,
    }
    return payload, question_id_map


def build_exam_payload(questions: list[dict[str, Any]]) -> dict[str, Any]:
    payload, _question_id_map = build_public_exam_payload(questions)
    return payload


def build_exam_prompt(payload: dict[str, Any], *, read_tool_budget: int = 0) -> str:
    if read_tool_budget > 0:
        budget_text = (
            f"This exam has a source/fixture inspection budget of {read_tool_budget} calls. "
            "list_dir, read_file, and search consume it only when inspecting source code or fixture paths. "
            f"Reading {CONTAINER_ANSWER_SHEET_PATH} or other /workspace/.analysability exam materials does not consume it. "
            "Every tool result reports read_tool_used, read_tool_budget, and read_tool_remaining. If a read tool "
            "returns read_tool_budget_exhausted, do not call more source/fixture inspection tools; use "
            "record_answer, answer_status, and finish_exam to complete the exam from prior observations.\n\n"
        )
    else:
        budget_text = (
            "This exam has no read-tool budget. Still use the minimum inspection needed and reuse observations "
            "across questions.\n\n"
        )
    return (
        "Infer the process outputs for every ProgramBench question in this exam.\n\n"
        f"The full exam and blank answer template are in {CONTAINER_ANSWER_SHEET_PATH}.\n"
        "Each question contains one or more invocations.\n"
        "Question IDs are opaque; use them only for record_answer.\n"
        "Read the answer sheet, reason from the stage1 code, and record predictions with record_answer.\n"
        "stdout and stderr must be exact, including trailing newlines. Use an empty string when a stream is empty.\n\n"
        f"{budget_text}"
        "For each question, call record_answer using this argument shape:\n"
        "{\n"
        '  "test_id": "<copy one test_id from the answer sheet>",\n'
        '  "invocations": [\n'
        "    {\n"
        '      "invocation_id": "<copy one invocation_id from this test>",\n'
        '      "index": 0,\n'
        '      "exit_code": 0,\n'
        '      "stdout": "<exact stdout, including trailing newlines; use empty string if none>",\n'
        '      "stderr": "<exact stderr, including trailing newlines; use empty string if none>",\n'
        '      "explanation": "<brief code-reasoning summary>"\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "Use answer_status when you need the missing list or want to inspect one recorded answer.\n"
        "When answer_status reports complete=true, call finish_exam with an empty argument object.\n\n"
        "Exam summary:\n"
        f"{json.dumps({**payload, 'questions': '<stored in answer_sheet.json>'}, ensure_ascii=False, indent=2, sort_keys=True)}\n"
    )


def task_image_for_task_id(task_id: str) -> str:
    instance_id = task_id.replace("__", "_1776_")
    return f"programbench/{instance_id}:task_cleanroom"


def _invocation_environment_requirement(invocation: dict[str, Any]) -> str:
    input_dependency = invocation.get("classification_v2", {}).get("input_dependency", {})
    if input_dependency.get("path_dependency") == "uncovered_paths":
        return "needs_live_workspace_or_extra_capture"
    if input_dependency.get("file_fixture") not in (None, "", "none"):
        return "needs_replayed_fixture_paths"
    if input_dependency.get("path_dependency") == "all_paths_snapshot":
        return "needs_replayed_fixture_paths"
    return "prompt_only"


def environment_requirement(question: dict[str, Any]) -> str:
    invocations = question.get("invocations")
    if isinstance(invocations, list):
        requirements = [_invocation_environment_requirement(inv) for inv in invocations if isinstance(inv, dict)]
        if "needs_live_workspace_or_extra_capture" in requirements:
            return "needs_live_workspace_or_extra_capture"
        if "needs_replayed_fixture_paths" in requirements:
            return "needs_replayed_fixture_paths"
        return "prompt_only"
    return _invocation_environment_requirement(question)


def exam_environment_requirements(questions: list[dict[str, Any]]) -> dict[str, int]:
    return dict(sorted(Counter(environment_requirement(question) for question in questions).items()))


def configure_model_profile(model_profile: str | None):
    if not model_profile:
        return None
    try:
        from carrybench_stage1.model_config import load_profiles, load_project_dotenv, profile_to_env
    except ImportError as exc:
        raise RuntimeError(
            "ProgramBench model profiles require programbench to be importable. "
            "Run from the ProgramBench environment or set MSWEA_MODEL_NAME/API env vars directly."
        ) from exc

    load_project_dotenv()
    profiles = load_profiles()
    if model_profile not in profiles:
        available = ", ".join(sorted(profiles)) or "(none)"
        raise ValueError(f"Unknown model profile '{model_profile}'. Available: {available}")
    profile = profiles[model_profile]
    for key, value in profile_to_env(profile).items():
        os.environ[key] = value
    return None


def _profile_model_kwargs() -> dict[str, Any]:
    raw = os.environ.get("PROGRAMBENCH_MINI_MODEL_KWARGS", "")
    if not raw:
        return {}
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("PROGRAMBENCH_MINI_MODEL_KWARGS must contain a JSON object")
    return value


def _wrap_context_window_model(model: Any, model_name: str) -> Any:
    try:
        from carrybench_stage1.agent.context_window import ContextWindowModel, MODEL_CONTEXT_POLICIES
    except ImportError:
        return model
    policy = MODEL_CONTEXT_POLICIES.get(model_name)
    if policy is None:
        return model
    return ContextWindowModel(model, model_name=model_name, policy=policy)


def _validate_single_task_exam(questions: list[dict[str, Any]]) -> str:
    if not questions:
        raise ValueError("Exam has no questions.")
    task_ids = {str(question.get("task_id", "")) for question in questions}
    if len(task_ids) != 1:
        raise ValueError(f"run currently expects one task_id per exam, got {sorted(task_ids)}")
    return next(iter(task_ids))


def _remap_submission_test_ids(answer: dict[str, Any], question_id_map: list[dict[str, Any]]) -> dict[str, Any]:
    public_to_original = {
        str(row.get("public_test_id")): str(row.get("test_id"))
        for row in question_id_map
        if row.get("public_test_id") and row.get("test_id")
    }
    raw_tests = answer.get("tests") if isinstance(answer, dict) else None
    if not isinstance(raw_tests, list):
        return {"tests": []}
    remapped_tests: list[dict[str, Any]] = []
    for raw_test in raw_tests:
        if not isinstance(raw_test, dict):
            continue
        public_test_id = str(raw_test.get("test_id", ""))
        mapped_test = dict(raw_test)
        mapped_test["test_id"] = public_to_original.get(public_test_id, public_test_id)
        remapped_tests.append(mapped_test)
    return {"tests": remapped_tests}


def _answers_by_test_id(result_answer: Any) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    raw_tests = result_answer.get("tests") if isinstance(result_answer, dict) else None
    if not isinstance(raw_tests, list):
        return {}, {
            "submitted_test_count": 0,
            "submitted_invocation_count": 0,
            "duplicate_test_ids": [],
            "duplicate_invocation_keys": [],
            "malformed_tests": 0,
            "malformed_invocations": 0,
        }
    answers: dict[str, dict[str, Any]] = {}
    duplicate_test_ids: list[str] = []
    duplicate_invocation_keys: list[str] = []
    malformed_tests = 0
    malformed_invocations = 0
    submitted_invocation_count = 0
    for raw_test in raw_tests:
        if not isinstance(raw_test, dict) or not raw_test.get("test_id"):
            malformed_tests += 1
            continue
        test_id = str(raw_test["test_id"])
        if test_id in answers:
            duplicate_test_ids.append(test_id)
            continue
        raw_invocations = raw_test.get("invocations")
        if not isinstance(raw_invocations, list):
            malformed_tests += 1
            continue
        invocations: list[dict[str, Any]] = []
        seen_invocation_keys: set[str] = set()
        for raw_invocation in raw_invocations:
            if not isinstance(raw_invocation, dict):
                malformed_invocations += 1
                continue
            invocation_id = raw_invocation.get("invocation_id")
            index = raw_invocation.get("index")
            if not isinstance(invocation_id, str) or invocation_id == "":
                malformed_invocations += 1
                continue
            try:
                parsed_index = int(index)
                exit_code = int(raw_invocation.get("exit_code"))
            except (TypeError, ValueError):
                malformed_invocations += 1
                continue
            invocation_key = f"{test_id}::{invocation_id}::{parsed_index}"
            if invocation_key in seen_invocation_keys:
                duplicate_invocation_keys.append(invocation_key)
                continue
            seen_invocation_keys.add(invocation_key)
            invocations.append(
                {
                    "invocation_id": invocation_id,
                    "index": parsed_index,
                    "exit_code": exit_code,
                    "stdout": str(raw_invocation.get("stdout", "")),
                    "stderr": str(raw_invocation.get("stderr", "")),
                    "explanation": str(raw_invocation.get("explanation", "")),
                }
            )
        answers[test_id] = {
            "test_id": test_id,
            "invocations": invocations,
        }
        submitted_invocation_count += len(invocations)
    metadata = {
        "submitted_test_count": len(answers),
        "submitted_invocation_count": submitted_invocation_count,
        "duplicate_test_ids": sorted(set(duplicate_test_ids)),
        "duplicate_invocation_keys": sorted(set(duplicate_invocation_keys)),
        "malformed_tests": malformed_tests,
        "malformed_invocations": malformed_invocations,
    }
    return answers, metadata


def _expected_invocation_keys(question: dict[str, Any]) -> list[tuple[str, int]]:
    keys: list[tuple[str, int]] = []
    invocations = question.get("invocations", [])
    if not isinstance(invocations, list):
        return keys
    for invocation in invocations:
        if not isinstance(invocation, dict):
            continue
        invocation_id = invocation.get("invocation_id")
        if not isinstance(invocation_id, str) or invocation_id == "":
            continue
        try:
            index = int(invocation.get("index"))
        except (TypeError, ValueError):
            continue
        keys.append((invocation_id, index))
    return keys


def _submitted_invocation_keys(answer: dict[str, Any]) -> set[tuple[str, int]]:
    keys: set[tuple[str, int]] = set()
    invocations = answer.get("invocations", [])
    if not isinstance(invocations, list):
        return keys
    for invocation in invocations:
        if not isinstance(invocation, dict):
            continue
        invocation_id = invocation.get("invocation_id")
        if not isinstance(invocation_id, str) or invocation_id == "":
            continue
        try:
            index = int(invocation.get("index"))
        except (TypeError, ValueError):
            continue
        keys.add((invocation_id, index))
    return keys


def submission_completeness(
    *,
    questions: list[dict[str, Any]],
    result_answer: Any,
) -> dict[str, Any]:
    answers_by_test_id, submission_metadata = _answers_by_test_id(result_answer)
    expected_test_ids = [str(question["test_id"]) for question in questions]
    expected_test_id_set = set(expected_test_ids)
    unknown_answer_test_ids = sorted(set(answers_by_test_id) - expected_test_id_set)
    expected_invocation_count = sum(len(_expected_invocation_keys(question)) for question in questions)

    matched_test_count = 0
    complete_test_count = 0
    matched_expected_invocation_count = 0
    missing_test_ids: list[str] = []
    incomplete_test_ids: list[str] = []
    missing_invocation_keys: list[dict[str, Any]] = []

    for question in questions:
        test_id = str(question["test_id"])
        expected_keys = _expected_invocation_keys(question)
        answer = answers_by_test_id.get(test_id)
        if answer is None:
            missing_test_ids.append(test_id)
            for invocation_id, index in expected_keys:
                missing_invocation_keys.append(
                    {"test_id": test_id, "invocation_id": invocation_id, "index": index}
                )
            continue

        matched_test_count += 1
        submitted_keys = _submitted_invocation_keys(answer)
        missing_keys = [key for key in expected_keys if key not in submitted_keys]
        matched_expected_invocation_count += len(expected_keys) - len(missing_keys)
        if missing_keys:
            incomplete_test_ids.append(test_id)
            for invocation_id, index in missing_keys:
                missing_invocation_keys.append(
                    {"test_id": test_id, "invocation_id": invocation_id, "index": index}
                )
        else:
            complete_test_count += 1

    test_count = len(questions)
    missing_test_count = len(missing_test_ids)
    missing_invocation_count = len(missing_invocation_keys)
    test_coverage = matched_test_count / test_count if test_count else 1.0
    complete_test_coverage = complete_test_count / test_count if test_count else 1.0
    invocation_coverage = (
        matched_expected_invocation_count / expected_invocation_count if expected_invocation_count else 1.0
    )
    return {
        **submission_metadata,
        "test_count": test_count,
        "invocation_count": expected_invocation_count,
        "matched_test_count": matched_test_count,
        "complete_test_count": complete_test_count,
        "matched_expected_invocation_count": matched_expected_invocation_count,
        "matched_invocation_count": matched_expected_invocation_count,
        "missing_test_count": missing_test_count,
        "missing_invocation_count": missing_invocation_count,
        "unknown_answer_test_ids": unknown_answer_test_ids,
        "missing_test_ids": missing_test_ids,
        "incomplete_test_ids": incomplete_test_ids,
        "missing_invocation_keys": missing_invocation_keys,
        "submission_test_coverage": test_coverage,
        "submission_complete_test_coverage": complete_test_coverage,
        "submission_invocation_coverage": invocation_coverage,
        "complete": missing_test_count == 0 and missing_invocation_count == 0,
    }


def write_split_answer_outputs(
    *,
    questions: list[dict[str, Any]],
    out_dir: Path,
    result: dict[str, Any],
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    answers_by_test_id, _submission_metadata = _answers_by_test_id(result.get("answer"))
    submission_metadata = submission_completeness(questions=questions, result_answer=result.get("answer"))
    matched_test_count = 0
    matched_invocation_count = 0
    index_rows: list[dict[str, Any]] = []
    for question in questions:
        test_id = str(question["test_id"])
        answer = answers_by_test_id.get(test_id)
        exit_status = "Submitted" if answer is not None else "missing_from_exam_submission"
        test_out_dir = out_dir / safe_output_name(test_id)
        submitted_invocation_count = len(answer.get("invocations", [])) if answer else 0
        row = {
            "test_id": test_id,
            "task_id": question.get("task_id"),
            "branch": question.get("branch"),
            "source_test": question.get("source_test"),
            "out_dir": str(test_out_dir),
            "exit_status": exit_status,
            "invocation_count": len(question.get("invocations", [])),
            "submitted_invocation_count": submitted_invocation_count,
        }
        index_rows.append(row)
        if answer is None:
            continue
        matched_test_count += 1
        matched_invocation_count += submitted_invocation_count
        test_out_dir.mkdir(parents=True, exist_ok=True)
        answer_payload = {
            "test_id": test_id,
            "task_id": question.get("task_id"),
            "branch": question.get("branch"),
            "source_test": question.get("source_test"),
            "exit_status": "Submitted",
            "submission": json.dumps(answer, ensure_ascii=False, sort_keys=True),
            "answer": answer,
        }
        (test_out_dir / "answer.json").write_text(
            json.dumps(answer_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    with (out_dir / "index.jsonl").open("w", encoding="utf-8") as fh:
        for row in index_rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    return {**submission_metadata, "matched_test_count": matched_test_count, "matched_invocation_count": matched_invocation_count}


def run_exam(
    *,
    questions: list[dict[str, Any]],
    out_dir: Path,
    stage1_workspace: Path,
    model_profile: str | None = None,
    model_name: str | None = None,
    model_class: str = DEFAULT_MODEL_CLASS,
    task_image: str | None = None,
    container_timeout: str = "6h",
    command_timeout: int = 120,
    model_request_timeout: int = 300,
    step_limit: int = 200,
    read_tool_budget: int = 0,
    cost_limit: float | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    exam_path = out_dir / "exam.json"
    prompt_path = out_dir / "prompt.txt"
    traj_path = out_dir / "trajectory.json"
    answer_path = out_dir / "exam_answer.json"
    answer_sheet_path = out_dir / "answer_sheet.json"
    question_id_map_path = out_dir / "question_id_map.jsonl"
    public_submission_answer_path = out_dir / "submission_answer_public.json"
    submission_answer_path = out_dir / "submission_answer.json"
    answer_status_path = out_dir / "answer_status.json"
    metadata_path = out_dir / "metadata.json"
    preload_workspace = out_dir / "preload" / "workspace"

    task_id = _validate_single_task_exam(questions)
    exam_payload, question_id_map = build_public_exam_payload(questions)
    exam_path.write_text(json.dumps(exam_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with question_id_map_path.open("w", encoding="utf-8") as fh:
        for row in question_id_map:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    prompt_text = build_exam_prompt(exam_payload, read_tool_budget=read_tool_budget)
    prompt_path.write_text(prompt_text, encoding="utf-8")
    copy_workspace_for_analysis(stage1_workspace, preload_workspace)
    configure_model_profile(model_profile)
    try:
        resolved_model_name = model_name or os.environ.get("PROGRAMBENCH_MINI_MODEL") or os.environ.get("MSWEA_MODEL_NAME")
        if not resolved_model_name:
            raise ValueError("Set model_name, PROGRAMBENCH_MINI_MODEL, or MSWEA_MODEL_NAME.")
        os.environ["MSWEA_GLOBAL_CONFIG_DIR"] = str(out_dir / "mini_swe_agent_home")
        os.environ.setdefault("MSWEA_CONFIGURED", "true")
        os.environ.setdefault("MSWEA_SILENT_STARTUP", "1")
        if registry := os.environ.get("PROGRAMBENCH_MINI_MODEL_REGISTRY"):
            os.environ["LITELLM_MODEL_REGISTRY_PATH"] = registry
        configure_if_first_time()

        model_kwargs: dict[str, Any] = _profile_model_kwargs()
        model_kwargs["timeout"] = model_request_timeout
        if api_base := os.environ.get("PROGRAMBENCH_MINI_API_BASE") or os.environ.get("PROGRAMBENCH_OPENAI_API_BASE"):
            model_kwargs["api_base"] = api_base
        if provider := os.environ.get("PROGRAMBENCH_MINI_CUSTOM_LLM_PROVIDER"):
            model_kwargs["custom_llm_provider"] = provider
        if reasoning_effort := os.environ.get("PROGRAMBENCH_MINI_REASONING_EFFORT"):
            model_kwargs["reasoning_effort"] = reasoning_effort

        agent_config: dict[str, Any] = {
            "agent_class": "default",
            "system_template": SYSTEM_PROMPT,
            "instance_template": "{{task}}",
            "output_path": traj_path,
            "step_limit": step_limit,
        }
        if cost_limit is not None:
            agent_config["cost_limit"] = cost_limit

        base_config = {
            "model": {
                "model_name": resolved_model_name,
                "model_class": model_class,
                "model_kwargs": model_kwargs,
                "cost_tracking": os.environ.get("PROGRAMBENCH_MINI_COST_TRACKING", "ignore_errors"),
            },
            "environment": {
                "environment_class": "carrybench_analysability_runtime.readonly_env.AnalysabilityReadOnlyDockerEnvironment",
                "image": task_image or task_image_for_task_id(task_id),
                "cwd": "/workspace",
                "run_args": ["--rm", "--network", "none"],
                "container_timeout": container_timeout,
                "timeout": command_timeout,
                "preload_dir": str(preload_workspace),
                "container_workspace": "/workspace",
                "exam_path": str(exam_path),
                "answer_sheet_out": str(answer_sheet_path),
                "submission_answer_out": str(public_submission_answer_path),
                "answer_status_out": str(answer_status_path),
                "export_on_cleanup": False,
                "read_tool_budget": int(read_tool_budget),
            },
            "agent": agent_config,
        }

        model = _wrap_context_window_model(
            get_model(config=base_config["model"]),
            resolved_model_name,
        )
        env = get_environment(base_config["environment"], default_type="local")
        agent = get_agent(model, env, base_config["agent"], default_type="default")
        try:
            result = agent.run(prompt_text)
        finally:
            if hasattr(env, "cleanup"):
                env.cleanup()

        public_result_answer = load_submission_answer(public_submission_answer_path)
        read_tool_usage = env.read_tool_usage() if hasattr(env, "read_tool_usage") else {}
        if public_result_answer is None:
            public_result_answer = result.get("answer") if isinstance(result.get("answer"), dict) else {"tests": []}
        result_answer = _remap_submission_test_ids(public_result_answer, question_id_map)
        final_submission = json.dumps(result_answer, ensure_ascii=False, sort_keys=True)
        final_answer_sheet = build_answer_sheet_from_submission(exam_payload["questions"], public_result_answer)
        write_answer_artifacts(
            final_answer_sheet,
            answer_sheet_path=answer_sheet_path,
            submission_answer_path=None,
            answer_status_path=answer_status_path,
        )
        submission_answer_path.write_text(
            json.dumps(result_answer, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        submission_metadata = write_split_answer_outputs(
            questions=questions,
            out_dir=out_dir,
            result={"answer": result_answer},
        )
        api_calls = getattr(agent, "n_calls", None)
        agent_run = {
            "scope": "full_exam",
            "question_count": len(questions),
            "invocation_count": sum(len(question.get("invocations", [])) for question in questions),
            "answer_path": str(answer_path),
            "answer_sheet_path": str(answer_sheet_path),
            "question_id_map_path": str(question_id_map_path),
            "public_submission_answer_path": str(public_submission_answer_path),
            "submission_answer_path": str(submission_answer_path),
            "answer_status_path": str(answer_status_path),
            "prompt_path": str(prompt_path),
            "trajectory": str(traj_path),
            "step_limit": step_limit,
            "read_tool_budget": int(read_tool_budget),
            "read_tool_usage": read_tool_usage,
            "api_calls": api_calls,
            "submission_metadata": submission_metadata,
        }
        answer_payload = {
            "task_id": task_id,
            "test_count": len(questions),
            "invocation_count": sum(len(question.get("invocations", [])) for question in questions),
            "exit_status": result.get("exit_status", ""),
            "submission": final_submission,
            "answer": result_answer,
            "public_answer": public_result_answer,
            "submission_metadata": submission_metadata,
            "agent_run": agent_run,
            "total_api_calls": api_calls,
            "answer_sheet_path": str(answer_sheet_path),
            "question_id_map_path": str(question_id_map_path),
            "public_submission_answer_path": str(public_submission_answer_path),
            "submission_answer_path": str(submission_answer_path),
            "answer_status_path": str(answer_status_path),
        }
        answer_path.write_text(json.dumps(answer_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        metadata_path.write_text(
            json.dumps(
                {
                    "model_name": resolved_model_name,
                    "model_class": model_class,
                    "task_image": base_config["environment"]["image"],
                    "stage1_workspace": str(stage1_workspace),
                    "preload_workspace": str(preload_workspace),
                    "environment_requirements": exam_environment_requirements(questions),
                    "test_count": len(questions),
                    "invocation_count": sum(len(question.get("invocations", [])) for question in questions),
                    "agent_run": agent_run,
                    "read_tool_usage": read_tool_usage,
                    "submission_metadata": submission_metadata,
                    "answer_sheet_path": str(answer_sheet_path),
                    "question_id_map_path": str(question_id_map_path),
                    "public_submission_answer_path": str(public_submission_answer_path),
                    "submission_answer_path": str(submission_answer_path),
                    "answer_status_path": str(answer_status_path),
                    "trajectory": str(traj_path),
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        return answer_payload
    finally:
        pass


def load_questions(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def import_path_setup(workspace_root: Path) -> None:
    root = str(workspace_root)
    if root not in sys.path:
        sys.path.insert(0, root)
