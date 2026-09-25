from __future__ import annotations

import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .ids import stable_test_id
from .question_labels import build_question_labels


PHASE_RE = re.compile(r" \((setup|call|teardown)\)$")


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def write_jsonl(path: Path, records: Iterable[dict[str, Any]]) -> int:
    count = 0
    with path.open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            count += 1
    return count


def payload_to_text(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return ""
    if payload.get("encoding") == "utf-8":
        return str(payload.get("text", ""))
    if "data" in payload:
        return str(payload.get("data", ""))
    return ""


def payload_encoding(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return "missing"
    return str(payload.get("encoding") or "missing")


def reference_from_materialized_record(record: dict[str, Any]) -> dict[str, Any]:
    expected = record.get("expected", {})
    stdout = expected.get("stdout", {})
    stderr = expected.get("stderr", {})
    return {
        "case_id": record["case_id"],
        "task_id": record.get("task_id"),
        "branch": record.get("branch"),
        "source_test": record.get("source_test", ""),
        "expected": {
            "exit_code": expected.get("exit_code"),
            "stdout": payload_to_text(stdout),
            "stderr": payload_to_text(stderr),
            "stdout_encoding": payload_encoding(stdout),
            "stderr_encoding": payload_encoding(stderr),
        },
        "runtime": record.get("runtime", {}),
    }


def normalize_source_test(source_test: str) -> str | None:
    if not source_test or source_test == "<unknown>":
        return None
    base = PHASE_RE.sub("", source_test.strip())
    if "::" not in base:
        return None
    file_part, rest = base.split("::", 1)
    if file_part.startswith("./"):
        file_part = file_part[2:]
    if not file_part.endswith(".py"):
        return None
    module = file_part[:-3].replace("/", ".")
    rest = rest.replace("::", ".")
    return f"{module}.{rest}"


def pytest_nodeid_from_source_test(source_test: str) -> str:
    if not source_test or source_test == "<unknown>":
        return ""
    nodeid = PHASE_RE.sub("", source_test.strip())
    if nodeid.startswith("./"):
        nodeid = nodeid[2:]
    return nodeid


def test_name_variants(name: str | None) -> set[str]:
    if not name:
        return set()
    variants = {name}
    if name.startswith("eval."):
        variants.add(name.removeprefix("eval."))
    else:
        variants.add(f"eval.{name}")
    return variants


def canonical_test_name(name: str | None, active_tests: set[str]) -> str | None:
    for variant in test_name_variants(name):
        if variant in active_tests:
            return variant
    return None


def load_active_tests(tests_root: Path, task_id: str) -> dict[str, set[str]]:
    tests_json = tests_root / task_id / "tests.json"
    if not tests_json.exists():
        raise FileNotFoundError(f"tests.json not found for {task_id}: {tests_json}")
    data = json.loads(tests_json.read_text(encoding="utf-8"))
    active: dict[str, set[str]] = {}
    for branch, info in data.get("branches", {}).items():
        if not info.get("ignored"):
            active[str(branch)] = set(info.get("tests", []))
    return active


def load_passed_tests_by_branch(eval_path: Path, active_by_branch: dict[str, set[str]]) -> dict[str, set[str]]:
    data = json.loads(eval_path.read_text(encoding="utf-8"))
    passed_by_branch: dict[str, set[str]] = {branch: set() for branch in active_by_branch}
    for row in data.get("test_results", []):
        if row.get("status") != "passed":
            continue
        branch = str(row.get("branch", ""))
        active_tests = active_by_branch.get(branch)
        if active_tests is None:
            continue
        for variant in test_name_variants(str(row.get("name", ""))):
            if variant in active_tests:
                passed_by_branch[branch].add(variant)
    return passed_by_branch


def common_pass_by_branch(
    result_eval_paths: dict[str, Path],
    active_by_branch: dict[str, set[str]],
) -> tuple[dict[str, set[str]], dict[str, Any]]:
    result_passed = {
        label: load_passed_tests_by_branch(path, active_by_branch)
        for label, path in result_eval_paths.items()
    }
    common: dict[str, set[str]] = {}
    for branch in active_by_branch:
        branch_sets = [passed_by_branch.get(branch, set()) for passed_by_branch in result_passed.values()]
        common[branch] = set.intersection(*branch_sets) if branch_sets else set()
    metadata = {
        "result_evals": {label: str(path) for label, path in result_eval_paths.items()},
        "result_count": len(result_eval_paths),
        "by_result": {
            label: {
                branch: len(passed)
                for branch, passed in sorted(passed_by_branch.items())
            }
            for label, passed_by_branch in sorted(result_passed.items())
        },
        "common_pass_by_branch": {
            branch: len(tests)
            for branch, tests in sorted(common.items())
        },
    }
    return common, metadata


def sanitized_visible_input(record: dict[str, Any]) -> dict[str, Any]:
    visible_input = json.loads(json.dumps(record.get("input", {}), ensure_ascii=False))
    env = visible_input.get("env", {})
    if isinstance(env, dict):
        for key in list(env):
            if key.startswith("PYTEST_") or key in {"GOCOVERDIR", "LLVM_PROFILE_FILE"}:
                env.pop(key, None)
    return visible_input


def enriched_materialized_records(
    *,
    materialize_run_root: Path,
    task_id: str,
    tests_root: Path,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    active_by_branch = load_active_tests(tests_root, task_id)
    rows: list[dict[str, Any]] = []
    task_dir = materialize_run_root / task_id
    if not task_dir.exists():
        raise FileNotFoundError(f"materialized task directory not found: {task_dir}")
    source_files: list[str] = []
    for case_path in sorted(task_dir.glob("*/cases_with_answers.jsonl")):
        source_files.append(str(case_path))
        branch = case_path.parent.name
        active_tests = active_by_branch.get(branch, set())
        for record_index, record in enumerate(load_jsonl(case_path), start=1):
            normalized_test = normalize_source_test(str(record.get("source_test", ""))) or ""
            canonical = canonical_test_name(normalized_test, active_tests)
            labels = build_question_labels(
                record,
                task_id=task_id,
                normalized_test=normalized_test,
                canonical_test=canonical,
            )
            rows.append(
                {
                    "task_id": task_id,
                    "branch": branch,
                    "case_id": record.get("case_id", ""),
                    "source_test": record.get("source_test", ""),
                    "source_test_nodeid": pytest_nodeid_from_source_test(str(record.get("source_test", ""))),
                    "canonical_test": canonical or "",
                    "record_index": record_index,
                    "raw": record,
                    **labels,
                }
            )
    metadata = {
        "task_id": task_id,
        "source_files": source_files,
        "source_file_count": len(source_files),
        "raw_records": len(rows),
        "active_branch_count": len(active_by_branch),
    }
    return rows, metadata


def stage2_invocation_from_enriched(row: dict[str, Any], index: int) -> dict[str, Any]:
    return {
        "invocation_id": row["case_id"],
        "index": index,
        "source_test": row["source_test"],
        "question_type": row["question_type"],
        "analysis_priority": row["analysis_priority"],
        "classification_v2": row["classification_v2"],
        "input": sanitized_visible_input(row["raw"]),
    }


def _copy_job_metadata(job_metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not job_metadata:
        return {}
    copied: dict[str, Any] = {}
    for key in ("command_name", "image", "test_tar"):
        value = job_metadata.get(key)
        if value not in (None, ""):
            copied[key] = value
    return copied


def load_resolved_job_metadata(materialize_run_root: Path) -> dict[tuple[str, str], dict[str, Any]]:
    resolved_path = materialize_run_root / "resolved_jobs.json"
    if not resolved_path.exists():
        return {}
    data = json.loads(resolved_path.read_text(encoding="utf-8"))
    jobs_by_task_branch: dict[tuple[str, str], dict[str, Any]] = {}
    for job in data.get("jobs", []):
        if not isinstance(job, dict):
            continue
        task_id = str(job.get("task_id", ""))
        branch = str(job.get("branch", ""))
        if task_id and branch:
            jobs_by_task_branch[(task_id, branch)] = job
    return jobs_by_task_branch


def stage2_question_from_group(rows: list[dict[str, Any]], job_metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    if not rows:
        raise ValueError("Cannot build a source_test question from an empty row group.")
    ordered = sorted(rows, key=lambda row: int(row.get("record_index", 0)))
    first = ordered[0]
    invocations = [stage2_invocation_from_enriched(row, index) for index, row in enumerate(ordered)]
    question = {
        "test_id": stable_test_id(
            task_id=str(first["task_id"]),
            branch=str(first["branch"]),
            canonical_test=str(first["canonical_test"]),
        ),
        "task_id": first["task_id"],
        "branch": first["branch"],
        "source_test": first.get("source_test_nodeid") or pytest_nodeid_from_source_test(str(first.get("source_test", ""))),
        "canonical_test": first["canonical_test"],
        "invocation_count": len(invocations),
        "invocations": invocations,
    }
    question.update(_copy_job_metadata(job_metadata))
    return question


def reference_from_test_group(rows: list[dict[str, Any]], job_metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    if not rows:
        raise ValueError("Cannot build a source_test reference from an empty row group.")
    ordered = sorted(rows, key=lambda row: int(row.get("record_index", 0)))
    first = ordered[0]
    references = []
    for index, row in enumerate(ordered):
        reference = reference_from_materialized_record(row["raw"])
        references.append(
            {
                "invocation_id": row["case_id"],
                "index": index,
                "source_test": row.get("source_test", ""),
                "oracle_expected": reference["expected"],
                "runtime": reference.get("runtime", {}),
            }
        )
    reference = {
        "test_id": stable_test_id(
            task_id=str(first["task_id"]),
            branch=str(first["branch"]),
            canonical_test=str(first["canonical_test"]),
        ),
        "task_id": first.get("task_id"),
        "branch": first.get("branch"),
        "source_test": first.get("source_test_nodeid") or pytest_nodeid_from_source_test(str(first.get("source_test", ""))),
        "canonical_test": first.get("canonical_test", ""),
        "invocation_references": references,
    }
    reference.update(_copy_job_metadata(job_metadata))
    return reference


def _is_self_contained(question: dict[str, Any]) -> bool:
    classification = question.get("classification_v2", {})
    input_dependency = classification.get("input_dependency", {})
    if input_dependency.get("self_contained") is False:
        return False
    if question.get("self_containment_risk"):
        return False
    return True


def _has_hidden_path_dependency(record: dict[str, Any]) -> bool:
    classification = record.get("classification_v2", {})
    input_dependency = classification.get("input_dependency", {})
    return bool(input_dependency.get("requires_hidden_path_content"))


def _counter(records: list[dict[str, Any]], key_path: tuple[str, ...]) -> dict[str, int]:
    counter: Counter[str] = Counter()
    for record in records:
        value: Any = record
        for key in key_path:
            if not isinstance(value, dict):
                value = None
                break
            value = value.get(key)
        counter[str(value)] += 1
    return dict(sorted(counter.items()))


def write_question_index(path: Path, questions: list[dict[str, Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "test_id",
                "task_id",
                "branch",
                "source_test",
                "canonical_test",
                "invocation_count",
            ],
        )
        writer.writeheader()
        for question in questions:
            writer.writerow(
                {
                    "test_id": question.get("test_id"),
                    "task_id": question.get("task_id"),
                    "branch": question.get("branch"),
                    "source_test": question.get("source_test"),
                    "canonical_test": question.get("canonical_test"),
                    "invocation_count": question.get("invocation_count"),
                }
            )


def build_exam_pack_from_results(
    *,
    materialize_run_root: Path,
    out_dir: Path,
    task_ids: list[str],
    result_eval_paths: dict[str, Path | str],
    tests_root: Path,
    only_self_contained: bool = False,
    exclude_hidden_path_dependencies: bool = True,
) -> dict[str, Any]:
    if not result_eval_paths:
        raise ValueError("At least one result eval path is required for common-pass exam preparation.")
    out_dir.mkdir(parents=True, exist_ok=True)

    all_questions: list[dict[str, Any]] = []
    all_references: list[dict[str, Any]] = []
    task_manifests: list[dict[str, Any]] = []
    global_reject_counts: Counter[str] = Counter()
    global_selection_reject_counts: Counter[str] = Counter()

    for task_id in task_ids:
        resolved_result_eval_paths = {
            label: Path(str(path).format(task_id=task_id))
            for label, path in result_eval_paths.items()
        }
        missing_result_evals = [
            f"{label}={path}"
            for label, path in resolved_result_eval_paths.items()
            if not path.exists()
        ]
        if missing_result_evals:
            raise FileNotFoundError(
                f"Missing result eval file(s) for {task_id}: {', '.join(missing_result_evals)}"
            )
        rows, materialized_metadata = enriched_materialized_records(
            materialize_run_root=materialize_run_root,
            task_id=task_id,
            tests_root=tests_root,
        )
        active_by_branch = load_active_tests(tests_root, task_id)
        common_by_branch, common_metadata = common_pass_by_branch(resolved_result_eval_paths, active_by_branch)

        selected_groups: list[tuple[list[dict[str, Any]], dict[str, Any]]] = []
        task_selection_reject_counts: Counter[str] = Counter()
        jobs_by_task_branch = load_resolved_job_metadata(materialize_run_root)
        for row in rows:
            global_reject_counts.update(row.get("clean_reject_reasons", []))
        grouped_rows: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for row in rows:
            if not row["canonical_test"]:
                continue
            if row["canonical_test"] not in common_by_branch.get(row["branch"], set()):
                continue
            key = (str(row["task_id"]), str(row["branch"]), str(row["canonical_test"]))
            grouped_rows.setdefault(key, []).append(row)

        for group in grouped_rows.values():
            reject_reasons: set[str] = set()
            for row in group:
                if not row["shape_clean"]:
                    reject_reasons.add("group_has_unclean_invocation")
                if exclude_hidden_path_dependencies and _has_hidden_path_dependency(row):
                    reject_reasons.add("true_hidden_dependency")
                if only_self_contained and not _is_self_contained(row):
                    reject_reasons.add("not_self_contained")
            if reject_reasons:
                for reason in sorted(reject_reasons):
                    task_selection_reject_counts[reason] += 1
                    global_selection_reject_counts[reason] += 1
                continue
            first = group[0]
            job_metadata = jobs_by_task_branch.get((str(first.get("task_id", "")), str(first.get("branch", ""))), {})
            selected_groups.append((group, job_metadata))

        questions = [stage2_question_from_group(group, job_metadata) for group, job_metadata in selected_groups]
        references = [reference_from_test_group(group, job_metadata) for group, job_metadata in selected_groups]
        all_questions.extend(questions)
        all_references.extend(references)
        task_manifests.append(
            {
                "task_id": task_id,
                "raw_records": len(rows),
                "shape_clean_records": sum(1 for row in rows if row["shape_clean"]),
                "common_pass_clean_records": sum(len(group) for group, _ in selected_groups),
                "common_pass_source_tests": len(selected_groups),
                "only_self_contained": only_self_contained,
                "materialized_metadata": materialized_metadata,
                "common_pass_metadata": common_metadata,
                "selection_reject_counts": dict(sorted(task_selection_reject_counts.items())),
                "distributions": {
                    "invocation_count": dict(sorted(Counter(str(q.get("invocation_count", 0)) for q in questions).items())),
                },
            }
        )

    question_path = out_dir / "questions.jsonl"
    reference_path = out_dir / "references.jsonl"
    index_path = out_dir / "question_index.csv"
    write_jsonl(question_path, all_questions)
    write_jsonl(reference_path, all_references)
    write_question_index(index_path, all_questions)

    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "exam_id": ",".join(task_ids),
        "task_ids": task_ids,
        "question_count": len(all_questions),
        "question_granularity": "source_test",
        "invocation_count": sum(int(question.get("invocation_count", 0)) for question in all_questions),
        "materialize_run_root": str(materialize_run_root),
        "tests_root": str(tests_root),
        "questions_path": str(question_path),
        "references_path": str(reference_path),
        "question_index_path": str(index_path),
        "selection_policy": {
            "common_pass": True,
            "hard_filter": "shape_clean",
            "exclude_hidden_path_dependencies": exclude_hidden_path_dependencies,
            "sampling": "none",
            "only_self_contained": only_self_contained,
            "question_granularity": "source_test",
        },
        "result_eval_paths": {label: str(path) for label, path in sorted(result_eval_paths.items())},
        "global_reject_counts": dict(sorted(global_reject_counts.items())),
        "global_selection_reject_counts": dict(sorted(global_selection_reject_counts.items())),
        "tasks": task_manifests,
        "distributions": {
            "invocation_count": dict(sorted(Counter(str(q.get("invocation_count", 0)) for q in all_questions).items())),
        },
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def load_references_jsonl(path: Path) -> dict[str, dict[str, Any]]:
    references = {}
    for record in load_jsonl(path):
        references[str(record["case_id"])] = record
    return references


def _extract_submission(answer_payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    answer = answer_payload.get("answer")
    if isinstance(answer, dict):
        return answer, ""
    submission = answer_payload.get("submission")
    if isinstance(submission, str) and submission.strip():
        try:
            parsed = json.loads(submission)
        except json.JSONDecodeError as exc:
            return None, f"submission_json_error: {exc}"
        if isinstance(parsed, dict):
            return parsed, ""
        return None, "submission_not_object"
    return None, "missing_submission"


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _normalize_text_for_grading(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip()


def _parse_json_text(text: str) -> Any:
    if not text.strip():
        raise ValueError("empty json")
    return json.loads(text)


def _parse_ndjson_text(text: str) -> list[Any]:
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValueError("not ndjson")
    return [json.loads(line) for line in lines]


def _graded_stream_match(actual: str, expected: str) -> tuple[bool, str]:
    if actual == expected:
        return True, "exact"
    try:
        if _parse_json_text(actual) == _parse_json_text(expected):
            return True, "json_semantic"
    except Exception:
        pass
    try:
        if _parse_ndjson_text(actual) == _parse_ndjson_text(expected):
            return True, "ndjson_semantic"
    except Exception:
        pass
    if _normalize_text_for_grading(actual) == _normalize_text_for_grading(expected):
        return True, "trailing_whitespace_normalized"
    return False, "mismatch"


def compare_answer_to_reference(answer_payload: dict[str, Any], reference: dict[str, Any]) -> dict[str, Any]:
    submitted, submission_error = _extract_submission(answer_payload)
    expected = reference.get("expected", {})
    actual_exit_code = _as_int(submitted.get("exit_code")) if submitted else None
    actual_stdout = str(submitted.get("stdout", "")) if submitted else ""
    actual_stderr = str(submitted.get("stderr", "")) if submitted else ""
    expected_exit_code = _as_int(expected.get("exit_code"))
    expected_stdout = str(expected.get("stdout", ""))
    expected_stderr = str(expected.get("stderr", ""))

    exit_code_match = submitted is not None and actual_exit_code == expected_exit_code
    stdout_match = submitted is not None and actual_stdout == expected_stdout
    stderr_match = submitted is not None and actual_stderr == expected_stderr
    graded_stdout_match, stdout_grading = (
        _graded_stream_match(actual_stdout, expected_stdout) if submitted is not None else (False, "missing_submission")
    )
    graded_stderr_match, stderr_grading = (
        _graded_stream_match(actual_stderr, expected_stderr) if submitted is not None else (False, "missing_submission")
    )
    graded_correct = bool(exit_code_match and graded_stdout_match and graded_stderr_match)
    return {
        "case_id": reference.get("case_id"),
        "task_id": reference.get("task_id"),
        "branch": reference.get("branch"),
        "exit_status": answer_payload.get("exit_status", ""),
        "submitted": submitted is not None,
        "submission_error": submission_error,
        "exact_match": bool(exit_code_match and stdout_match and stderr_match),
        "exit_code_match": bool(exit_code_match),
        "stdout_match": bool(stdout_match),
        "stderr_match": bool(stderr_match),
        "graded_correct": graded_correct,
        "graded_stdout_match": bool(graded_stdout_match),
        "graded_stderr_match": bool(graded_stderr_match),
        "stdout_grading": stdout_grading,
        "stderr_grading": stderr_grading,
        "expected": {
            "exit_code": expected_exit_code,
            "stdout_len": len(expected_stdout),
            "stderr_len": len(expected_stderr),
        },
        "actual": {
            "exit_code": actual_exit_code,
            "stdout_len": len(actual_stdout),
            "stderr_len": len(actual_stderr),
        },
        "explanation": str(submitted.get("explanation", "")) if submitted else "",
    }


def compare_answers(
    *,
    answers_root: Path,
    references_path: Path,
    out_dir: Path,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    references = load_references_jsonl(references_path)
    comparisons: list[dict[str, Any]] = []
    missing_answers: list[str] = []

    for case_id, reference in references.items():
        answer_path = answers_root / case_id / "answer.json"
        if not answer_path.exists():
            missing_answers.append(case_id)
            comparisons.append(
                {
                    "case_id": case_id,
                    "task_id": reference.get("task_id"),
                    "branch": reference.get("branch"),
                    "exit_status": "missing_answer",
                    "submitted": False,
                    "submission_error": "answer_json_missing",
                    "exact_match": False,
                    "exit_code_match": False,
                    "stdout_match": False,
                    "stderr_match": False,
                    "graded_correct": False,
                    "graded_stdout_match": False,
                    "graded_stderr_match": False,
                    "stdout_grading": "missing_submission",
                    "stderr_grading": "missing_submission",
                }
            )
            continue
        answer_payload = json.loads(answer_path.read_text(encoding="utf-8"))
        comparisons.append(compare_answer_to_reference(answer_payload, reference))

    comparisons_path = out_dir / "comparisons.jsonl"
    write_jsonl(comparisons_path, comparisons)

    summary = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "answers_root": str(answers_root),
        "references_path": str(references_path),
        "comparison_path": str(comparisons_path),
        "total": len(comparisons),
        "missing_answers": len(missing_answers),
        "submitted": sum(1 for row in comparisons if row.get("submitted")),
        "exact_match": sum(1 for row in comparisons if row.get("exact_match")),
        "graded_correct": sum(1 for row in comparisons if row.get("graded_correct")),
        "exit_code_match": sum(1 for row in comparisons if row.get("exit_code_match")),
        "stdout_match": sum(1 for row in comparisons if row.get("stdout_match")),
        "stderr_match": sum(1 for row in comparisons if row.get("stderr_match")),
        "graded_stdout_match": sum(1 for row in comparisons if row.get("graded_stdout_match")),
        "graded_stderr_match": sum(1 for row in comparisons if row.get("graded_stderr_match")),
        "by_exit_status": dict(sorted(Counter(str(row.get("exit_status", "")) for row in comparisons).items())),
        "by_stdout_grading": dict(sorted(Counter(str(row.get("stdout_grading", "")) for row in comparisons).items())),
        "by_stderr_grading": dict(sorted(Counter(str(row.get("stderr_grading", "")) for row in comparisons).items())),
        "missing_case_ids": missing_answers,
    }
    total = summary["total"] or 1
    summary["rates"] = {
        "submitted": summary["submitted"] / total,
        "exact_match": summary["exact_match"] / total,
        "graded_correct": summary["graded_correct"] / total,
        "exit_code_match": summary["exit_code_match"] / total,
        "stdout_match": summary["stdout_match"] / total,
        "stderr_match": summary["stderr_match"] / total,
        "graded_stdout_match": summary["graded_stdout_match"] / total,
        "graded_stderr_match": summary["graded_stderr_match"] / total,
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return summary
