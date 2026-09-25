"""Atomic full-E2E budget accounting for bounded calibration campaigns."""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator, Mapping

import fcntl


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _write(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(dict(value), handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _load(path: Path | str) -> tuple[Path, dict[str, Any]]:
    source = Path(path).expanduser().resolve(strict=True)
    value = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("E2E budget ledger must contain a JSON object")
    limit = value.get("full_e2e_limit")
    entries = value.get("entries")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < 1
        or not isinstance(entries, list)
    ):
        raise ValueError("invalid E2E budget ledger")
    return source, value


@contextmanager
def _locked_ledger(path: Path | str) -> Iterator[tuple[Path, dict[str, Any]]]:
    source = Path(path).expanduser().resolve(strict=True)
    lock_path = source.with_name(f".{source.name}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            yield _load(source)
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def reserve_full_e2e(
    ledger_path: Path | str,
    *,
    experiment_id: str,
    task_id: str,
    attempt: int,
    model_profile: str,
    resolved_model: str,
    endpoint: str,
) -> str:
    with _locked_ledger(ledger_path) as (source, ledger):
        key = f"{experiment_id}:{task_id}:a{attempt:03d}"
        for entry in ledger["entries"]:
            if isinstance(entry, Mapping) and entry.get("reservation_id") == key:
                if entry.get("status") in {
                    "reserved",
                    "running",
                    "completed",
                    "failed",
                }:
                    return key
        registered = len(
            [
                entry
                for entry in ledger["entries"]
                if isinstance(entry, Mapping)
                and entry.get("counted_as_full_e2e") is True
            ]
        )
        if registered >= int(ledger["full_e2e_limit"]):
            raise RuntimeError("full Stage2 E2E budget is exhausted")
        ledger["entries"].append(
            {
                "reservation_id": key,
                "experiment_id": experiment_id,
                "task_id": task_id,
                "attempt": attempt,
                "model_profile": model_profile,
                "resolved_model": resolved_model,
                "endpoint": endpoint,
                "counted_as_full_e2e": True,
                "status": "reserved",
                "reserved_at": _now(),
            }
        )
        ledger["full_e2e_registered"] = registered + 1
        completed = sum(
            1
            for entry in ledger["entries"]
            if isinstance(entry, Mapping)
            and entry.get("counted_as_full_e2e") is True
            and entry.get("status") == "completed"
        )
        ledger["full_e2e_completed"] = completed
        ledger["full_e2e_remaining"] = (
            int(ledger["full_e2e_limit"]) - registered - 1
        )
        _write(source, ledger)
        return key


def update_full_e2e(
    ledger_path: Path | str,
    reservation_id: str,
    *,
    status: str,
    detail: Mapping[str, Any] | None = None,
) -> None:
    if status not in {"running", "completed", "failed"}:
        raise ValueError("unsupported E2E reservation status")
    with _locked_ledger(ledger_path) as (source, ledger):
        found = False
        for entry in ledger["entries"]:
            if (
                isinstance(entry, dict)
                and entry.get("reservation_id") == reservation_id
            ):
                entry["status"] = status
                entry[f"{status}_at"] = _now()
                if detail:
                    entry["detail"] = dict(detail)
                found = True
                break
        if not found:
            raise ValueError(f"unknown E2E reservation: {reservation_id}")
        registered = sum(
            1
            for entry in ledger["entries"]
            if isinstance(entry, Mapping)
            and entry.get("counted_as_full_e2e") is True
        )
        completed = sum(
            1
            for entry in ledger["entries"]
            if isinstance(entry, Mapping)
            and entry.get("counted_as_full_e2e") is True
            and entry.get("status") == "completed"
        )
        ledger["full_e2e_registered"] = registered
        ledger["full_e2e_completed"] = completed
        ledger["full_e2e_remaining"] = int(ledger["full_e2e_limit"]) - registered
        _write(source, ledger)


def release_unstarted_full_e2e(
    ledger_path: Path | str,
    reservation_id: str,
    *,
    reason: str,
) -> None:
    """Remove a pre-model preflight failure from the full-E2E count."""

    if not reason:
        raise ValueError("preflight release reason must be non-empty")
    with _locked_ledger(ledger_path) as (source, ledger):
        found = False
        for entry in ledger["entries"]:
            if (
                isinstance(entry, dict)
                and entry.get("reservation_id") == reservation_id
            ):
                if entry.get("status") not in {
                    "reserved",
                    "running",
                    "failed",
                    "preflight_failed",
                }:
                    raise ValueError(
                        "only an unstarted reservation can be released"
                    )
                entry["status"] = "preflight_failed"
                entry["counted_as_full_e2e"] = False
                entry["preflight_failed_at"] = _now()
                entry["preflight_reason"] = reason
                found = True
                break
        if not found:
            raise ValueError(f"unknown E2E reservation: {reservation_id}")
        registered = sum(
            1
            for entry in ledger["entries"]
            if isinstance(entry, Mapping)
            and entry.get("counted_as_full_e2e") is True
        )
        completed = sum(
            1
            for entry in ledger["entries"]
            if isinstance(entry, Mapping)
            and entry.get("counted_as_full_e2e") is True
            and entry.get("status") == "completed"
        )
        ledger["full_e2e_registered"] = registered
        ledger["full_e2e_completed"] = completed
        ledger["full_e2e_remaining"] = int(ledger["full_e2e_limit"]) - registered
        _write(source, ledger)


__all__ = [
    "release_unstarted_full_e2e",
    "reserve_full_e2e",
    "update_full_e2e",
]
