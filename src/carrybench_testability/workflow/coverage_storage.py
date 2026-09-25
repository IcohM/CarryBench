"""Small filesystem primitives for the coverage-only workflow.

This module is intentionally independent of the deprecated golden-observer
pipeline.  Importing the current CLI must not load task banks, private
variants, golden generation, or exact-result replay just to resolve an
experiment path or write JSON.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_ROOT = PROJECT_ROOT / "configs"
RUN_ROOT = PROJECT_ROOT / "runs"
REPORT_ROOT = PROJECT_ROOT / "reports"
LOG_ROOT = PROJECT_ROOT / "logs"
SAFE_EXPERIMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically replace one file without exposing a partial artifact."""

    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def atomic_write_json(path: Path, value: Mapping[str, Any]) -> None:
    rendered = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    atomic_write_bytes(path, rendered.encode("utf-8"))


def load_json_object(path: Path | str) -> dict[str, Any]:
    source = Path(path).expanduser().resolve()
    try:
        value = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load JSON object {source}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {source}")
    return value


def validate_experiment_id(value: str) -> str:
    if not isinstance(value, str) or not SAFE_EXPERIMENT_ID.fullmatch(value):
        raise ValueError(
            "experiment id must start with an alphanumeric character and contain "
            "only alphanumerics, '.', '_' or '-'"
        )
    return value


def experiment_paths(experiment_id: str) -> dict[str, Path]:
    identifier = validate_experiment_id(experiment_id)
    return {
        "config": (CONFIG_ROOT / f"{identifier}.json").resolve(),
        "run": (RUN_ROOT / identifier).resolve(),
        "report": (REPORT_ROOT / identifier).resolve(),
        "log": (LOG_ROOT / identifier).resolve(),
    }


__all__ = [
    "CONFIG_ROOT",
    "LOG_ROOT",
    "PROJECT_ROOT",
    "REPORT_ROOT",
    "RUN_ROOT",
    "atomic_write_bytes",
    "atomic_write_json",
    "experiment_paths",
    "load_json_object",
    "sha256_file",
    "utc_now",
    "validate_experiment_id",
]
