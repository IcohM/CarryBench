"""Evaluator-owned Python line tracer loaded through PYTHONPATH."""

from __future__ import annotations

import atexit
import json
import os
import sys
from pathlib import Path


_root_raw = os.environ.get("PB_REUSE_WORKSPACE", "")
_output_raw = os.environ.get("PB_REUSE_TRACE_DIR", "")
_root = Path(_root_raw).resolve() if _root_raw else None
_output = Path(_output_raw) if _output_raw else None
_lines: dict[str, set[int]] = {}


def _trace(frame, event, arg):  # type: ignore[no-untyped-def]
    if event != "line" or _root is None:
        return _trace
    try:
        path = Path(frame.f_code.co_filename).resolve()
        relative = path.relative_to(_root).as_posix()
    except (OSError, ValueError):
        return _trace
    _lines.setdefault(relative, set()).add(int(frame.f_lineno))
    return _trace


def _flush() -> None:
    if _output is None:
        return
    _output.mkdir(parents=True, exist_ok=True)
    target = _output / f"python-lines-{os.getpid()}.json"
    merged = {path: set(lines) for path, lines in _lines.items()}
    try:
        previous = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        previous = {}
    if isinstance(previous, dict):
        for path, lines in previous.items():
            if isinstance(path, str) and isinstance(lines, list):
                merged.setdefault(path, set()).update(int(line) for line in lines)
    target.write_text(
        json.dumps({path: sorted(lines) for path, lines in sorted(merged.items())}) + "\n",
        encoding="utf-8",
    )


if _root is not None and _output is not None:
    sys.settrace(_trace)
    atexit.register(_flush)
