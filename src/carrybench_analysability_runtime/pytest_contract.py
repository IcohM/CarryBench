from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import textwrap
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .exam import load_jsonl, write_jsonl
from .ids import safe_output_name


PREDICTION_EXECUTABLE = r'''#!/usr/bin/env python3
import fcntl
import json
import os
from pathlib import Path
import sys

ROOT = Path(os.environ.get("PB_ANALYSABILITY_CONTRACT_ROOT", "/analysis"))
PREDICTIONS = ROOT / "predictions.json"
CURSOR = ROOT / "cursor.json"
CONSUMED = ROOT / "consumed.jsonl"
MISSING = ROOT / "missing.jsonl"


def load_predictions():
    with PREDICTIONS.open(encoding="utf-8") as fh:
        data = json.load(fh)
    values = data.get("predictions", [])
    return values if isinstance(values, list) else []


def append_jsonl(path, record):
    with path.open("a", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        fh.flush()
        fcntl.flock(fh, fcntl.LOCK_UN)


def next_prediction(predictions):
    ROOT.mkdir(parents=True, exist_ok=True)
    with CURSOR.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        raw = fh.read().strip()
        try:
            cursor = json.loads(raw).get("next", 0) if raw else 0
        except Exception:
            cursor = 0
        if cursor >= len(predictions):
            fh.seek(0)
            fh.truncate()
            fh.write(json.dumps({"next": cursor}, sort_keys=True))
            fh.flush()
            fcntl.flock(fh, fcntl.LOCK_UN)
            return None, cursor
        prediction = predictions[cursor]
        fh.seek(0)
        fh.truncate()
        fh.write(json.dumps({"next": cursor + 1}, sort_keys=True))
        fh.flush()
        fcntl.flock(fh, fcntl.LOCK_UN)
    return prediction, cursor


def main():
    predictions = load_predictions()
    prediction, cursor = next_prediction(predictions)
    argv = sys.argv[1:]
    if prediction is None:
        append_jsonl(MISSING, {"cursor": cursor, "argv": argv, "cwd": os.getcwd()})
        sys.stderr.write("carrybench_analysability missing prediction\n")
        raise SystemExit(127)
    append_jsonl(
        CONSUMED,
        {
            "cursor": cursor,
            "invocation_id": prediction.get("invocation_id"),
            "index": prediction.get("index"),
            "argv": argv,
            "cwd": os.getcwd(),
        },
    )
    sys.stdout.write(str(prediction.get("stdout", "")))
    sys.stdout.flush()
    sys.stderr.write(str(prediction.get("stderr", "")))
    sys.stderr.flush()
    try:
        exit_code = int(prediction.get("exit_code", 0))
    except Exception:
        exit_code = 127
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
'''


def task_image_for_task_id(task_id: str) -> str:
    return f"programbench/{task_id.replace('__', '_1776_')}:task_cleanroom"


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def index_records_by_test_id(path: Path) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for record in load_jsonl(path):
        test_id = str(record.get("test_id", ""))
        if test_id:
            records[test_id] = record
    return records


def load_split_answers(answers_root: Path, questions: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    answers: dict[str, dict[str, Any]] = {}
    for question in questions:
        test_id = str(question.get("test_id", ""))
        if not test_id:
            continue
        answer_path = answers_root / safe_output_name(test_id) / "answer.json"
        if answer_path.exists():
            answers[test_id] = _load_json(answer_path)
    return answers


def oracle_predictions_from_reference(reference: dict[str, Any]) -> list[dict[str, Any]]:
    predictions: list[dict[str, Any]] = []
    for item in reference.get("invocation_references", []):
        if not isinstance(item, dict):
            continue
        expected = item.get("oracle_expected", {})
        predictions.append(
            {
                "invocation_id": item.get("invocation_id"),
                "index": item.get("index"),
                "exit_code": expected.get("exit_code", 127),
                "stdout": str(expected.get("stdout", "")),
                "stderr": str(expected.get("stderr", "")),
            }
        )
    return predictions


def submitted_predictions_from_answer(
    *,
    question: dict[str, Any],
    answer_payload: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    expected_by_key = {
        (str(invocation.get("invocation_id", "")), int(invocation.get("index", -1)))
        for invocation in question.get("invocations", [])
        if isinstance(invocation, dict)
    }
    answer = answer_payload.get("answer") if isinstance(answer_payload, dict) else None
    raw_invocations = answer.get("invocations") if isinstance(answer, dict) else None
    if not isinstance(raw_invocations, list):
        return [], {
            "submitted": False,
            "missing_invocations": len(expected_by_key),
            "unknown_invocations": 0,
            "duplicate_invocations": 0,
            "malformed_invocations": 0,
        }

    predictions_by_key: dict[tuple[str, int], dict[str, Any]] = {}
    unknown_invocations = 0
    duplicate_invocations = 0
    malformed_invocations = 0
    for raw_invocation in raw_invocations:
        if not isinstance(raw_invocation, dict):
            malformed_invocations += 1
            continue
        invocation_id = raw_invocation.get("invocation_id")
        try:
            index = int(raw_invocation.get("index"))
            exit_code = int(raw_invocation.get("exit_code"))
        except (TypeError, ValueError):
            malformed_invocations += 1
            continue
        key = (str(invocation_id), index)
        if key not in expected_by_key:
            unknown_invocations += 1
            continue
        if key in predictions_by_key:
            duplicate_invocations += 1
            continue
        predictions_by_key[key] = {
            "invocation_id": str(invocation_id),
            "index": index,
            "exit_code": exit_code,
            "stdout": str(raw_invocation.get("stdout", "")),
            "stderr": str(raw_invocation.get("stderr", "")),
        }

    predictions: list[dict[str, Any]] = []
    missing_invocations = 0
    for invocation in question.get("invocations", []):
        if not isinstance(invocation, dict):
            continue
        key = (str(invocation.get("invocation_id", "")), int(invocation.get("index", -1)))
        prediction = predictions_by_key.get(key)
        if prediction is None:
            missing_invocations += 1
            continue
        predictions.append(prediction)
    metadata = {
        "submitted": True,
        "missing_invocations": missing_invocations,
        "unknown_invocations": unknown_invocations,
        "duplicate_invocations": duplicate_invocations,
        "malformed_invocations": malformed_invocations,
    }
    return predictions, metadata


def resolve_test_tar(question: dict[str, Any], test_tar_root: Path | None = None) -> Path:
    direct = question.get("test_tar")
    if direct:
        path = Path(str(direct))
        if path.exists():
            return path
    task_id = str(question.get("task_id", ""))
    branch = str(question.get("branch", ""))
    roots: list[Path] = []
    if test_tar_root is not None:
        roots.append(test_tar_root)
    configured_root = os.environ.get("PROGRAMBENCH_TESTS_DATASET_ROOT")
    if configured_root:
        roots.append(Path(configured_root).expanduser())
    blob_root = os.environ.get("PROGRAMBENCH_BLOB_DIR")
    if blob_root:
        roots.append(Path(blob_root).expanduser())

    candidates: list[Path] = []
    for root in roots:
        candidates.extend(
            [
                root / task_id / "tests" / f"{branch}.tar.gz",
                root / task_id / f"{branch}.tar.gz",
                root / f"{branch}.tar.gz",
            ]
        )
    for candidate in candidates:
        if candidate.exists():
            return candidate

    # Frozen banks name the exact ProgramBench-Tests snapshot revision.  On a
    # clean machine, fetch only this case's test tar into the standard HF cache.
    revision_match = re.search(r"/snapshots/([0-9a-f]{40})/", str(direct or ""))
    if task_id and branch:
        from huggingface_hub import snapshot_download
        from carrybench_stage1.constants import HF_REPO_ID, HF_REVISION

        revision = revision_match.group(1) if revision_match else HF_REVISION
        dataset_root = Path(
            snapshot_download(
                HF_REPO_ID,
                repo_type="dataset",
                revision=revision,
                allow_patterns=f"{task_id}/tests/{branch}.tar.gz",
            )
        )
        downloaded = dataset_root / task_id / "tests" / f"{branch}.tar.gz"
        if downloaded.exists():
            return downloaded
    raise FileNotFoundError(
        f"No test tar found for {question.get('test_id')}; tried "
        + ", ".join(str(candidate) for candidate in candidates)
    )


def _read_jsonl_if_exists(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return load_jsonl(path)


def _read_cursor(run_dir: Path) -> int:
    cursor_path = run_dir / "cursor.json"
    if not cursor_path.exists():
        return 0
    try:
        return int(_load_json(cursor_path).get("next", 0))
    except Exception:
        return 0


def _docker_setup_script(question: dict[str, Any]) -> str:
    source_test = str(question.get("source_test") or question.get("canonical_test") or "")
    if not source_test:
        raise ValueError(f"Question has no source_test: {question.get('test_id')}")
    quoted_source_test = shlex.quote(source_test)
    command_name = str(question.get("command_name") or "").strip()
    symlink_line = ""
    if command_name:
        symlink_line = f"ln -sf /workspace/executable /usr/local/bin/{shlex.quote(command_name)} 2>/dev/null || true"
    return textwrap.dedent(
        f"""
        set -e
        cd /workspace
        tar -xzf /tests.tar.gz -C /workspace
        rm -f /workspace/executable
        cp /analysis/prediction_executable.py /workspace/executable
        chmod +x /workspace/executable
        mkdir -p /workspace/eval
        ln -sf /workspace/executable /workspace/eval/executable 2>/dev/null || true
        {symlink_line}
        cd /workspace/eval
        pip3 install pytest pytest-timeout pytest-xdist -q 2>/dev/null || true
        python3 -m pytest {quoted_source_test} --timeout=30 --tb=short --junitxml=/analysis/results.xml -q
        """
    ).strip()


def run_pytest_contract(
    *,
    question: dict[str, Any],
    predictions: list[dict[str, Any]],
    out_dir: Path,
    test_tar_root: Path | None = None,
    task_image: str | None = None,
    docker_timeout: int = 120,
) -> dict[str, Any]:
    run_dir = (out_dir / safe_output_name(str(question.get("test_id", "question")))).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    for stale_name in (
        "cursor.json",
        "consumed.jsonl",
        "missing.jsonl",
        "pytest_stdout.log",
        "pytest_stderr.log",
        "results.xml",
    ):
        stale_path = run_dir / stale_name
        if stale_path.exists():
            stale_path.unlink()
    prediction_script = run_dir / "prediction_executable.py"
    prediction_script.write_text(PREDICTION_EXECUTABLE, encoding="utf-8")
    prediction_script.chmod(0o755)
    (run_dir / "predictions.json").write_text(
        json.dumps({"predictions": predictions}, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    test_tar = resolve_test_tar(question, test_tar_root)
    image = task_image or str(question.get("image") or "") or task_image_for_task_id(str(question.get("task_id", "")))
    setup = _docker_setup_script(question)
    cmd = [
        "docker",
        "run",
        "--rm",
        "-e",
        "PB_ANALYSABILITY_CONTRACT_ROOT=/analysis",
        "-v",
        f"{run_dir}:/analysis",
        "-v",
        f"{test_tar}:/tests.tar.gz:ro",
        image,
        "bash",
        "-lc",
        setup,
    ]
    (run_dir / "docker_command.json").write_text(
        json.dumps(cmd, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    try:
        result = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=docker_timeout,
        )
        docker_error = ""
    except subprocess.TimeoutExpired as exc:
        result = subprocess.CompletedProcess(cmd, 124, stdout=exc.stdout or "", stderr=exc.stderr or "")
        docker_error = "timeout"
    (run_dir / "pytest_stdout.log").write_text(result.stdout or "", encoding="utf-8")
    (run_dir / "pytest_stderr.log").write_text(result.stderr or "", encoding="utf-8")

    consumed = _read_jsonl_if_exists(run_dir / "consumed.jsonl")
    missing = _read_jsonl_if_exists(run_dir / "missing.jsonl")
    consumed_count = len(consumed)
    missing_count = len(missing)
    prediction_count = len(predictions)
    cursor = _read_cursor(run_dir)
    unused_predictions = max(0, prediction_count - cursor)
    contract_pass = result.returncode == 0 and missing_count == 0 and unused_predictions == 0
    return {
        "test_id": question.get("test_id"),
        "task_id": question.get("task_id"),
        "branch": question.get("branch"),
        "source_test": question.get("source_test"),
        "run_dir": str(run_dir),
        "image": image,
        "test_tar": str(test_tar),
        "docker_returncode": result.returncode,
        "docker_error": docker_error,
        "prediction_count": prediction_count,
        "consumed_count": consumed_count,
        "missing_prediction_calls": missing_count,
        "unused_predictions": unused_predictions,
        "pytest_contract_pass": contract_pass,
    }


def preflight_contract(
    *,
    questions_path: Path,
    references_path: Path,
    out_dir: Path,
    test_tar_root: Path | None = None,
    task_image: str | None = None,
    docker_timeout: int = 120,
    limit: int | None = None,
    workers: int = 1,
) -> dict[str, Any]:
    questions = load_jsonl(questions_path)
    references_by_test_id = index_records_by_test_id(references_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    selected_questions = questions[:limit]
    indexed_rows: list[tuple[int, dict[str, Any]]] = []
    preflight_jobs: list[tuple[int, dict[str, Any], list[dict[str, Any]]]] = []
    for index, question in enumerate(selected_questions):
        test_id = str(question.get("test_id", ""))
        reference = references_by_test_id.get(test_id)
        if reference is None:
            indexed_rows.append(
                (
                    index,
                    {
                        "test_id": test_id,
                        "task_id": question.get("task_id"),
                        "branch": question.get("branch"),
                        "source_test": question.get("source_test"),
                        "pytest_contract_pass": False,
                        "preflight_error": "missing_reference",
                    },
                )
            )
            continue
        predictions = oracle_predictions_from_reference(reference)
        preflight_jobs.append((index, question, predictions))

    def run_one(job: tuple[int, dict[str, Any], list[dict[str, Any]]]) -> tuple[int, dict[str, Any]]:
        index, question, predictions = job
        row = run_pytest_contract(
            question=question,
            predictions=predictions,
            out_dir=out_dir / "tests",
            test_tar_root=test_tar_root,
            task_image=task_image,
            docker_timeout=docker_timeout,
        )
        row["preflight_error"] = "" if row["pytest_contract_pass"] else "oracle_contract_failed"
        return index, row

    if workers <= 1 or len(preflight_jobs) <= 1:
        for job in preflight_jobs:
            indexed_rows.append(run_one(job))
    else:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_job = {executor.submit(run_one, job): job for job in preflight_jobs}
            for future in as_completed(future_to_job):
                indexed_rows.append(future.result())

    rows = [row for _, row in sorted(indexed_rows, key=lambda item: item[0])]
    return _write_contract_summary(
        rows=rows,
        out_dir=out_dir,
        mode="preflight_contract",
        questions_path=questions_path,
        references_path=references_path,
        answers_root=None,
    )


def grade_contract_answers(
    *,
    questions_path: Path,
    references_path: Path,
    answers_root: Path,
    out_dir: Path,
    test_tar_root: Path | None = None,
    task_image: str | None = None,
    docker_timeout: int = 120,
    limit: int | None = None,
    workers: int = 1,
) -> dict[str, Any]:
    questions = load_jsonl(questions_path)
    answers_by_test_id = load_split_answers(answers_root, questions)
    out_dir.mkdir(parents=True, exist_ok=True)
    references_by_test_id = index_records_by_test_id(references_path)
    indexed_rows: list[tuple[int, dict[str, Any]]] = []
    grading_jobs: list[tuple[int, dict[str, Any], list[dict[str, Any]], dict[str, Any]]] = []
    for index, question in enumerate(questions[:limit]):
        test_id = str(question.get("test_id", ""))
        answer_payload = answers_by_test_id.get(test_id)
        predictions, submission_metadata = submitted_predictions_from_answer(
            question=question,
            answer_payload=answer_payload,
        )
        if not submission_metadata["submitted"]:
            indexed_rows.append(
                (
                    index,
                    {
                        "test_id": test_id,
                        "task_id": question.get("task_id"),
                        "branch": question.get("branch"),
                        "source_test": question.get("source_test"),
                        "submitted": False,
                        "pytest_contract_pass": False,
                        "grading_error": "missing_answer",
                        **submission_metadata,
                    },
                )
            )
            continue
        reference = references_by_test_id.get(test_id)
        if reference is None:
            indexed_rows.append(
                (
                    index,
                    {
                        "test_id": test_id,
                        "task_id": question.get("task_id"),
                        "branch": question.get("branch"),
                        "source_test": question.get("source_test"),
                        "submitted": True,
                        "pytest_contract_pass": False,
                        "grading_error": "missing_reference",
                        **submission_metadata,
                    },
                )
            )
            continue
        grading_jobs.append((index, question, predictions, submission_metadata))

    def run_one(job: tuple[int, dict[str, Any], list[dict[str, Any]], dict[str, Any]]) -> tuple[int, dict[str, Any]]:
        index, question, predictions, submission_metadata = job
        row = run_pytest_contract(
            question=question,
            predictions=predictions,
            out_dir=out_dir / "tests",
            test_tar_root=test_tar_root,
            task_image=task_image,
            docker_timeout=docker_timeout,
        )
        row.update(submission_metadata)
        row["submitted"] = True
        row["grading_error"] = "" if row["pytest_contract_pass"] else "pytest_contract_failed"
        return index, row

    if workers <= 1 or len(grading_jobs) <= 1:
        for job in grading_jobs:
            indexed_rows.append(run_one(job))
    else:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_job = {executor.submit(run_one, job): job for job in grading_jobs}
            for future in as_completed(future_to_job):
                indexed_rows.append(future.result())

    rows = [row for _, row in sorted(indexed_rows, key=lambda item: item[0])]
    return _write_contract_summary(
        rows=rows,
        out_dir=out_dir,
        mode="grade_contract_answers",
        questions_path=questions_path,
        references_path=references_path,
        answers_root=answers_root,
    )


def _write_contract_summary(
    *,
    rows: list[dict[str, Any]],
    out_dir: Path,
    mode: str,
    questions_path: Path,
    references_path: Path,
    answers_root: Path | None,
) -> dict[str, Any]:
    comparisons_path = out_dir / "comparisons.jsonl"
    write_jsonl(comparisons_path, rows)
    total = len(rows)
    passed = sum(1 for row in rows if row.get("pytest_contract_pass"))
    summary: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "questions_path": str(questions_path),
        "references_path": str(references_path),
        "answers_root": str(answers_root) if answers_root is not None else "",
        "comparison_path": str(comparisons_path),
        "total": total,
        "pytest_contract_pass": passed,
        "pytest_contract_fail": total - passed,
        "rates": {
            "pytest_contract_pass": passed / total if total else 0.0,
        },
        "by_grading_error": dict(sorted(Counter(str(row.get("grading_error", "")) for row in rows).items())),
        "by_preflight_error": dict(sorted(Counter(str(row.get("preflight_error", "")) for row in rows).items())),
        "by_docker_returncode": dict(sorted(Counter(str(row.get("docker_returncode", "")) for row in rows).items())),
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return summary
