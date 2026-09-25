from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any


INTERNAL_ARGV0 = {"--argc-eval", "--argc-compgen"}
HELP_VERSION_TOKENS = {
    "-h",
    "--help",
    "help",
    "-version",
    "--version",
    "version",
    "--argc-help",
}
FORMAT_FLAGS = {"-o", "--output", "-formatter", "--formatter", "--format"}
MISSING_PATH_RE = re.compile(
    r"no such file|no such directory|not found|does not exist|cannot access|failed to load|stat .+ no such",
    re.IGNORECASE,
)
HIDDEN_RESOURCE_PATH_MARKERS = (
    "/workspace/eval/tests/",
    "/workspace/eval/test_resources/",
    "/tests/resources/",
    "/test_resources/",
)


def payload_len(payload: dict[str, Any] | None) -> int:
    if not isinstance(payload, dict):
        return 0
    if payload.get("encoding") == "utf-8":
        return len(payload.get("text", ""))
    if "data" in payload:
        return len(payload["data"])
    return 0


def payload_text(payload: dict[str, Any] | None) -> str:
    if isinstance(payload, dict) and payload.get("encoding") == "utf-8":
        return str(payload.get("text", ""))
    return ""


def payload_encoding(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return "missing"
    return str(payload.get("encoding") or "missing")


def iter_snapshots(record: dict[str, Any]):
    for group in (
        record.get("input", {}).get("files_before", {}),
        record.get("expected", {}).get("files_after", {}),
    ):
        for snapshot in group.values():
            yield snapshot


def snapshot_is_truncated(snapshot: dict[str, Any]) -> bool:
    if snapshot.get("truncated"):
        return True
    for entry in snapshot.get("entries", {}).values():
        if isinstance(entry, dict) and entry.get("truncated"):
            return True
    return False


def has_truncated_snapshot(record: dict[str, Any]) -> bool:
    return any(snapshot_is_truncated(snapshot) for snapshot in iter_snapshots(record))


def file_state_changed(record: dict[str, Any]) -> bool:
    before = record.get("input", {}).get("files_before", {})
    after = record.get("expected", {}).get("files_after", {})
    return json.dumps(before, sort_keys=True) != json.dumps(after, sort_keys=True)


def stdin_nonempty(record: dict[str, Any]) -> bool:
    return payload_len(record.get("input", {}).get("stdin")) > 0


def snapshot_roots(record: dict[str, Any]) -> set[str]:
    roots: set[str] = set()
    for path, snapshot in record.get("input", {}).get("files_before", {}).items():
        roots.add(str(path))
        if isinstance(snapshot, dict) and snapshot.get("root"):
            roots.add(str(snapshot["root"]))
    return roots


def looks_like_path_arg(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("-"):
        return False
    if "://" in value:
        return False
    return (
        value.startswith("/")
        or value.startswith("./")
        or value.startswith("../")
        or "/" in value
    )


def resolve_arg_path(value: str, cwd: str) -> str:
    path = PurePosixPath(value)
    if not path.is_absolute():
        path = PurePosixPath(cwd) / path
    parts: list[str] = []
    for part in path.parts:
        if part in {"", ".", "/"}:
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    if not parts:
        return "/"
    return "/" + "/".join(parts)


def path_covered_by_snapshot(path: str, roots: set[str]) -> bool:
    normalized = path.rstrip("/") or "/"
    for root in roots:
        root_norm = root.rstrip("/") or "/"
        if normalized == root_norm:
            return True
        if normalized.startswith(root_norm + "/"):
            return True
        if root_norm.startswith(normalized + "/"):
            return True
    return False


def uncovered_path_args(record: dict[str, Any]) -> list[str]:
    inp = record.get("input", {})
    cwd = str(inp.get("cwd") or "/workspace/eval")
    roots = snapshot_roots(record)
    uncovered: list[str] = []
    for arg in inp.get("argv", []):
        if not looks_like_path_arg(arg):
            continue
        resolved = resolve_arg_path(str(arg), cwd)
        if not path_covered_by_snapshot(resolved, roots):
            uncovered.append(str(arg))
    return uncovered


def classify_uncovered_path_kind(
    uncovered: list[str],
    *,
    exit_code: int | None,
    stdout_text: str,
    stderr_text: str,
) -> str:
    if not uncovered:
        return "none"
    if any(any(marker in str(arg) for marker in HIDDEN_RESOURCE_PATH_MARKERS) for arg in uncovered):
        return "true_hidden_dependency"
    if all(str(arg).startswith("/nonexistent") or str(arg).startswith("nonexistent") for arg in uncovered):
        return "intentional_missing_path"
    combined = f"{stdout_text}\n{stderr_text}"
    if exit_code not in (0, None) and MISSING_PATH_RE.search(combined):
        return "missing_path_error"
    return "true_hidden_dependency"


def clean_reject_reasons(fields: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if not fields["mapped_active_test"]:
        reasons.append("not_mapped_to_active_test")
    if fields["runner_internal"]:
        reasons.append("internal_runner_call")
    if fields["stdout_encoding"] != "utf-8" or fields["stderr_encoding"] != "utf-8":
        reasons.append("non_utf8_output")
    if fields["truncated_snapshot"]:
        reasons.append("truncated_snapshot")
    if fields["runtime_exec_error"]:
        reasons.append("runtime_exec_error")
    if fields["file_state_changed"]:
        reasons.append("file_state_changed")
    if fields["exit_code"] == 127:
        reasons.append("exit_code_127")
    if fields["output_len"] > 4000:
        reasons.append("long_output_gt_4000")
    if fields["input_json_len"] > 20000:
        reasons.append("large_visible_input_gt_20000")
    return reasons


def is_help_or_version(
    argv: list[Any],
    source_test: str,
    stdout_text: str,
    stderr_text: str,
) -> bool:
    argv_text = " ".join(str(arg).lower() for arg in argv)
    test_text = source_test.lower()
    if any(str(arg).lower() in HELP_VERSION_TOKENS for arg in argv):
        return True
    if "help" in test_text or "version" in test_text:
        return True
    combined = (stdout_text + "\n" + stderr_text).lower()
    return "usage:" in combined and len(combined) < 2500 and ("help" in argv_text or not argv)


def classify_question(fields: dict[str, Any]) -> str:
    if fields["exit_code"] == 0 and fields["output_len"] == 0:
        return "empty_success"
    if fields["stderr_len"] > 0 or fields["exit_code"] not in (0, None):
        return "diagnostic_or_error"
    if fields["help_or_version"]:
        return "help_or_version"
    if fields["has_files"]:
        return "fixture_to_output"
    return "argument_behavior"


def parses_json(text: str) -> bool:
    if not text.strip():
        return False
    try:
        json.loads(text)
    except json.JSONDecodeError:
        return False
    return True


def parses_ndjson(text: str) -> bool:
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return False
    for line in lines:
        try:
            json.loads(line)
        except json.JSONDecodeError:
            return False
    return True


def looks_like_xml(text: str) -> bool:
    stripped = text.lstrip()
    return stripped.startswith("<?xml") or (
        stripped.startswith("<") and "</" in stripped[:500]
    )


def looks_like_tree_text(text: str) -> bool:
    markers = ("└", "├", "│", "|--", "`--", "[ ", "]")
    return any(marker in text for marker in markers)


def looks_like_table_text(text: str) -> bool:
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return False
    tabbed = sum("\t" in line for line in lines)
    spaced_columns = sum(bool(re.search(r"\S\s{2,}\S", line)) for line in lines)
    return tabbed >= 2 or spaced_columns >= 2


def text_format(
    text: str,
    encoding: str,
    *,
    help_or_version: bool,
    diagnostic: bool,
) -> str:
    if not text:
        return "empty"
    if encoding != "utf-8":
        return "non_utf8"
    if parses_json(text):
        return "json"
    if parses_ndjson(text):
        return "ndjson"
    if looks_like_xml(text):
        return "xml"
    if help_or_version:
        return "help_text"
    if looks_like_tree_text(text):
        return "tree_text"
    if looks_like_table_text(text):
        return "table_text"
    if diagnostic:
        return "diagnostic_text"
    return "plain_text"


def answer_shape(primary_stream: str, stdout_format: str, stderr_format: str) -> str:
    if primary_stream == "none":
        return "no_output_exit_only"
    if primary_stream == "stdout":
        return f"stdout_{stdout_format}"
    if primary_stream == "stderr":
        return f"stderr_{stderr_format}"
    return f"mixed_stdout_{stdout_format}_stderr_{stderr_format}"


def comparison_mode(primary_stream: str, stdout_format: str, stderr_format: str) -> str:
    formats = {stdout_format, stderr_format} - {"empty"}
    if primary_stream == "none":
        return "exit_only"
    if formats <= {"json"}:
        return "json_semantic_possible"
    if formats <= {"ndjson"}:
        return "ndjson_semantic_possible"
    if formats <= {"xml"}:
        return "xml_semantic_possible"
    return "exact_text"


def classify_outcome(fields: dict[str, Any]) -> str:
    if fields["runtime_exec_error"]:
        return "recorder_execution_error"
    if fields["exit_code"] is None:
        return "unknown_exit"
    if fields["exit_code"] == 0 and fields["output_len"] == 0:
        return "success_empty"
    if fields["exit_code"] == 0:
        return "success_output"
    return "expected_failure"


def snapshot_file_counts(record: dict[str, Any]) -> tuple[int, int, int]:
    roots = 0
    files = 0
    dirs = 0
    for snapshot in record.get("input", {}).get("files_before", {}).values():
        roots += 1
        for entry in snapshot.get("entries", {}).values():
            if not isinstance(entry, dict):
                continue
            if entry.get("kind") == "file":
                files += 1
            elif entry.get("kind") == "dir":
                dirs += 1
    return roots, files, dirs


def file_fixture_kind(record: dict[str, Any]) -> str:
    roots, files, dirs = snapshot_file_counts(record)
    if roots == 0:
        return "none"
    if dirs > 0:
        return "directory_tree"
    if files == 1 and roots == 1:
        return "single_file"
    if files > 1:
        return "multi_file"
    return "path_snapshot"


def stdin_kind(record: dict[str, Any]) -> str:
    stdin = record.get("input", {}).get("stdin")
    if not isinstance(stdin, dict) or payload_len(stdin) == 0:
        return "empty"
    if stdin.get("encoding") == "utf-8":
        return "text"
    return "binary_or_non_utf8"


def semantic_behavior_tags(
    fields: dict[str, Any],
    stdout_text: str,
    stderr_text: str,
) -> list[str]:
    text = " ".join(
        [
            fields["task_id"],
            fields["normalized_test"],
            fields["argv_text"],
            stdout_text[:500],
            stderr_text[:500],
        ]
    ).lower()
    argv = [str(arg).lower() for arg in fields["argv"]]
    tags: set[str] = set()
    if fields["help_or_version"]:
        tags.add("help_version")
    if fields["exit_code"] not in (0, None) or fields["stderr_len"] > 0:
        tags.add("diagnostic_or_error")
    if any(flag in argv for flag in FORMAT_FLAGS):
        tags.add("format_selection")
    if fields["has_stdin"]:
        tags.add("stdin_processing")
    if "argc" in fields["task_id"]:
        if "build" in text:
            tags.add("build_or_generation")
        if "comp" in text:
            tags.add("completion")
        if "run" in text:
            tags.add("script_dispatch")
    if "tokei" in fields["task_id"]:
        tags.add("file_counting")
        if "exclude" in text or "ignore" in text or "filter" in text:
            tags.add("filtering")
        if "sort" in text:
            tags.add("sorting")
    if "revive" in fields["task_id"]:
        tags.add("lint_rule")
        if "config" in text:
            tags.add("config_resolution")
    if "dutree" in fields["task_id"]:
        tags.add("tree_rendering")
        if "size" in text or "byte" in text or "aggr" in text or "-a" in argv:
            tags.add("size_formatting")
        if "color" in text or "ls_colors" in text:
            tags.add("color_output")
        if "depth" in text or "-d" in argv:
            tags.add("depth_limit")
    if "atlas" in fields["task_id"]:
        tags.add("schema_or_config")
        if "env" in text or "config" in text:
            tags.add("config_resolution")
    if any(word in text for word in ["missing", "nonexistent", "not found", "no such file"]):
        tags.add("path_error")
    if any(word in text for word in ["invalid", "reject", "conflict", "parse", "argparse"]):
        tags.add("argparse_validation")
    if not tags:
        tags.add("general_cli_behavior")
    return sorted(tags)


def build_classification_v2(
    fields: dict[str, Any],
    record: dict[str, Any],
    stdout_text: str,
    stderr_text: str,
) -> dict[str, Any]:
    primary_stream = "none"
    if fields["stdout_len"] and fields["stderr_len"]:
        primary_stream = "both"
    elif fields["stdout_len"]:
        primary_stream = "stdout"
    elif fields["stderr_len"]:
        primary_stream = "stderr"

    diagnostic = fields["exit_code"] not in (0, None) or fields["stderr_len"] > 0
    stdout_format = text_format(
        stdout_text,
        fields["stdout_encoding"],
        help_or_version=fields["help_or_version"],
        diagnostic=diagnostic,
    )
    stderr_format = text_format(
        stderr_text,
        fields["stderr_encoding"],
        help_or_version=fields["help_or_version"],
        diagnostic=diagnostic,
    )
    file_fixture = file_fixture_kind(record)
    uncovered = fields["uncovered_path_args"]
    uncovered_path_kind = classify_uncovered_path_kind(
        uncovered,
        exit_code=fields["exit_code"],
        stdout_text=stdout_text,
        stderr_text=stderr_text,
    )
    path_dependency = "none"
    if any(looks_like_path_arg(arg) for arg in fields["argv"]):
        path_dependency = "all_paths_snapshot" if not uncovered else "uncovered_paths"
    input_kinds = ["argv"]
    if fields["has_stdin"]:
        input_kinds.append("stdin")
    if file_fixture != "none":
        input_kinds.append("files")
    if path_dependency == "uncovered_paths":
        input_kinds.append("workspace_implicit")

    return {
        "version": "v2",
        "outcome": classify_outcome(fields),
        "io_shape": {
            "primary_stream": primary_stream,
            "stdout_format": stdout_format,
            "stderr_format": stderr_format,
            "answer_shape": answer_shape(primary_stream, stdout_format, stderr_format),
            "comparison_mode": comparison_mode(primary_stream, stdout_format, stderr_format),
            "stdout_len": fields["stdout_len"],
            "stderr_len": fields["stderr_len"],
        },
        "input_dependency": {
            "kinds": input_kinds,
            "stdin": stdin_kind(record),
            "file_fixture": file_fixture,
            "path_dependency": path_dependency,
            "uncovered_path_kind": uncovered_path_kind,
            "uncovered_path_args": uncovered,
            "requires_hidden_path_content": uncovered_path_kind == "true_hidden_dependency",
            "self_contained": uncovered_path_kind != "true_hidden_dependency",
        },
        "semantic_behavior": semantic_behavior_tags(fields, stdout_text, stderr_text),
        "usability": {
            "hard_usable": fields["shape_clean"],
            "hard_reject_reasons": fields["clean_reject_reasons"],
            "analysis_priority": "high_value" if fields["high_value_shape"] else "standard",
            "question_type": fields["question_type"],
        },
    }


def build_question_labels(
    record: dict[str, Any],
    *,
    task_id: str,
    normalized_test: str = "",
    canonical_test: str | None = None,
) -> dict[str, Any]:
    """Return reusable analysability labels for one materialized I/O record."""
    inp = record.get("input", {})
    expected = record.get("expected", {})
    argv = inp.get("argv", [])
    stdout = expected.get("stdout", {})
    stderr = expected.get("stderr", {})
    stdout_text = payload_text(stdout)
    stderr_text = payload_text(stderr)
    output_len = payload_len(stdout) + payload_len(stderr)
    fields: dict[str, Any] = {
        "task_id": task_id,
        "normalized_test": normalized_test,
        "canonical_test": canonical_test or "",
        "mapped_active_test": bool(canonical_test),
        "argv": argv,
        "argv_text": json.dumps(argv, ensure_ascii=False),
        "exit_code": expected.get("exit_code"),
        "stdout_len": payload_len(stdout),
        "stderr_len": payload_len(stderr),
        "output_len": output_len,
        "stdout_encoding": payload_encoding(stdout),
        "stderr_encoding": payload_encoding(stderr),
        "input_json_len": len(json.dumps(inp, ensure_ascii=False, sort_keys=True)),
        "expected_json_len": len(json.dumps(expected, ensure_ascii=False, sort_keys=True)),
        "has_files": bool(inp.get("files_before")),
        "has_stdin": stdin_nonempty(record),
        "runner_internal": bool(argv and argv[0] in INTERNAL_ARGV0),
        "truncated_snapshot": has_truncated_snapshot(record),
        "file_state_changed": file_state_changed(record),
        "runtime_exec_error": bool(record.get("runtime", {}).get("exec_error")),
        "uncovered_path_args": uncovered_path_args(record),
    }
    fields["help_or_version"] = is_help_or_version(
        argv,
        normalized_test,
        stdout_text,
        stderr_text,
    )
    fields["clean_reject_reasons"] = clean_reject_reasons(fields)
    fields["shape_clean"] = not fields["clean_reject_reasons"]
    fields["question_type"] = classify_question(fields)
    fields["preferred_shape"] = (
        fields["shape_clean"] and fields["question_type"] != "empty_success"
    )
    fields["high_value_shape"] = (
        fields["shape_clean"]
        and fields["question_type"] not in {"empty_success", "help_or_version"}
        and not fields["uncovered_path_args"]
    )
    fields["analysis_priority"] = "high_value" if fields["high_value_shape"] else "standard"
    fields["self_containment_risk"] = bool(fields["uncovered_path_args"])
    fields["classification_v2"] = build_classification_v2(
        fields,
        record,
        stdout_text,
        stderr_text,
    )
    return fields
