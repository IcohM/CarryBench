"""Trusted ``sitecustomize`` line tracer used by coverage-only runs.

The evaluator mounts this file as ``/pb_coverage_support/sitecustomize.py`` and
injects that directory into ``PYTHONPATH`` through an evaluator-owned wrapper.
This preserves the original Stage1 executable: a Python shebang runs directly,
while a shell launcher can start the real Python module in its normal way.
"""

from __future__ import annotations

import atexit
import ast
import dis
import hashlib
import json
import os
import sys
import threading
import types
from pathlib import Path
from typing import Any

SOURCE_MANIFEST = "/pb_coverage_support/python_files.json"
SOURCE_MANIFEST_SCHEMA = "pb-testability-python-source-manifest-v1"
MAX_SOURCE_FILES = 20_000
MAX_PATH_BYTES = 4_096
MAX_REPORT_BYTES = 8 * 1024 * 1024


def _output_path() -> Path:
    root = os.environ.get("PB_COVERAGE_OUTPUT_ROOT")
    if root != "/pb_coverage":
        raise RuntimeError("trusted coverage output root is missing")
    destination = Path(root) / "raw" / f"trace-{os.getpid()}.json"
    destination.parent.mkdir(parents=True, mode=0o777, exist_ok=True)
    destination.parent.chmod(0o777)
    return destination


def _normalise_relative(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_PATH_BYTES:
        raise RuntimeError("Python source manifest path is invalid")
    path = Path(value)
    if path.is_absolute() or "\\" in value or ".." in path.parts:
        raise RuntimeError("Python source manifest path is not relative")
    normalised = path.as_posix()
    if normalised in {"", "."} or normalised != value:
        raise RuntimeError("Python source manifest path is not normalized")
    return normalised


def _load_source_manifest() -> tuple[str, ...]:
    try:
        raw = json.loads(Path(SOURCE_MANIFEST).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Python source manifest is unreadable") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != SOURCE_MANIFEST_SCHEMA:
        raise RuntimeError("Python source manifest schema is invalid")
    values = raw.get("files")
    if not isinstance(values, list) or not values or len(values) > MAX_SOURCE_FILES:
        raise RuntimeError("Python source manifest file list is invalid")
    result = tuple(_normalise_relative(item) for item in values)
    if len(set(result)) != len(result):
        raise RuntimeError("Python source manifest contains duplicates")
    return result


def _container_path(relative: str) -> str:
    # The trusted executor mounts the original executable under this alias so
    # the instrumented wrapper can preserve the Stage1 interpreter/shebang.
    if relative == "executable":
        return "/workspace/.pb_original_executable"
    return f"/workspace/{relative}"


def _eligible(filename: str) -> set[int]:
    """Return executable source lines without importing ``trace``.

    ``trace`` imports the stdlib ``tokenize`` module at import time.  A
    perfectly valid Stage1 project may itself provide ``tokenize.py`` (as the
    Statix case does); preloading the stdlib module would then make the
    candidate's local import resolve to the wrong module.  Bytecode line
    starts provide the same statement-level eligibility boundary while AST
    metadata excludes docstrings without importing ``tokenize``.
    """

    def visit(
        code: types.CodeType,
        result: set[int],
        string_lines: set[int],
    ) -> None:
        result.update(
            int(line)
            for _offset, line in dis.findlinestarts(code)
            if (
                isinstance(line, int)
                and line > 0
                and line not in string_lines
            )
        )
        for constant in code.co_consts:
            if isinstance(constant, types.CodeType):
                visit(constant, result, string_lines)

    try:
        source = Path(filename).read_bytes()
        code = compile(source, filename, "exec", dont_inherit=True)
        tree = ast.parse(source, filename=filename)
    except (OSError, SyntaxError, TypeError, UnicodeError, ValueError):
        return set()
    string_lines: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(
            node,
            (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
        ):
            continue
        body = getattr(node, "body", ())
        if not body or not isinstance(body[0], ast.Expr):
            continue
        value = body[0].value
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            continue
        start = getattr(value, "lineno", None)
        end = getattr(value, "end_lineno", start)
        # Preserve the former trace collector's treatment of a module string
        # following a shebang/encoding comment and of one-line function suites.
        if isinstance(node, ast.Module):
            if start != 1:
                continue
        elif isinstance(start, int) and start <= node.lineno:
            continue
        if (
            isinstance(start, int)
            and isinstance(end, int)
            and start > 0
            and end >= start
        ):
            string_lines.update(range(start, end + 1))
    values: set[int] = set()
    visit(code, values, string_lines)
    return values


def _write_report(hits: set[tuple[str, int]], manifest: tuple[str, ...]) -> None:
    files: dict[str, dict[str, list[int]]] = {
        relative: {
            "eligible_lines": sorted(_eligible(_container_path(relative))),
            "covered_lines": [],
        }
        for relative in manifest
    }
    for filename, line in hits:
        if not isinstance(filename, str) or not filename.startswith("/workspace/"):
            continue
        if not isinstance(line, int) or line < 1:
            continue
        key = filename.removeprefix("/workspace/")
        if key == ".pb_original_executable":
            key = "executable"
        if key not in files:
            continue
        entry = files[key]
        entry["covered_lines"].append(line)
    for key, entry in files.items():
        hit = set(entry["covered_lines"])
        entry["covered_lines"] = sorted(hit & set(entry["eligible_lines"]))
    payload: dict[str, Any] = {
        "format": "pb-python-trace-v1",
        "source_manifest_sha256": hashlib.sha256(
            json.dumps(
                list(manifest),
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest(),
        "files": files,
    }
    rendered = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(rendered) > MAX_REPORT_BYTES:
        raise RuntimeError("Python trace report exceeds the trusted size bound")
    destination = _output_path()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(destination, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        destination.chmod(0o444)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def _install() -> None:
    if os.environ.get("PB_COVERAGE_OUTPUT_ROOT") != "/pb_coverage":
        return
    manifest = _load_source_manifest()
    hits: set[tuple[str, int]] = set()

    def record(frame: Any, event: str, _argument: Any) -> Any:
        if event == "line":
            filename = frame.f_code.co_filename
            if isinstance(filename, str) and filename.startswith("/workspace/"):
                hits.add((filename, int(frame.f_lineno)))
        return record

    def publish() -> None:
        sys.settrace(None)
        threading.settrace(None)
        _write_report(hits, manifest)

    atexit.register(publish)
    threading.settrace(record)
    sys.settrace(record)


_install()
