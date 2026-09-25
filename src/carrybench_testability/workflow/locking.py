from __future__ import annotations

import fcntl
import json
import os
import socket
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping


LOCK_SCHEMA = "pb-testability-experiment-lock-v1"
_MAX_OWNER_BYTES = 16 * 1024


class ExperimentLockedError(RuntimeError):
    """Raised when another process already owns an experiment lock."""


@dataclass(frozen=True)
class ExperimentLock:
    experiment_id: str
    path: Path
    owner: Mapping[str, Any]


def _workflow_run_root(*, legacy: bool) -> Path:
    if legacy:
        # The retired observer pipeline still owns its historical path globals.
        # Keep that import lazy so coverage-only commands never load prepare.py.
        from . import prepare

        return Path(prepare.RUN_ROOT)
    from . import coverage_storage

    return Path(coverage_storage.RUN_ROOT)


def _validate_experiment_id(value: object, *, legacy: bool) -> str:
    if not isinstance(value, str):
        raise ValueError("experiment_id in config must be a string")
    if legacy:
        from .prepare import validate_experiment_id

        return validate_experiment_id(value)
    from .coverage_storage import validate_experiment_id

    return validate_experiment_id(value)


def _config_value(
    config: Mapping[str, Any] | Path | str,
) -> Mapping[str, Any]:
    if isinstance(config, Mapping):
        return config
    path = Path(config).expanduser().resolve(strict=True)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load experiment config {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {path}")
    return value


def _is_legacy_config(value: Mapping[str, Any]) -> bool:
    protocol = value.get("protocol_version")
    return (
        value.get("protocol_mode") == "official"
        or value.get("schema_version") == "pb-testability-config-v6"
        or (
            isinstance(protocol, str)
            and protocol.startswith("pb-testability-official-v")
        )
    )


def _config_identity(
    config: Mapping[str, Any] | Path | str,
) -> tuple[str, bool]:
    value = _config_value(config)
    legacy = _is_legacy_config(value)
    return _validate_experiment_id(value.get("experiment_id"), legacy=legacy), legacy


def experiment_id_from_config(config: Mapping[str, Any] | Path | str) -> str:
    identifier, _legacy = _config_identity(config)
    return identifier


def experiment_lock_path(
    experiment_id: str,
    *,
    run_root: Path | str | None = None,
    legacy: bool = False,
) -> Path:
    identifier = _validate_experiment_id(experiment_id, legacy=legacy)
    root = (
        _workflow_run_root(legacy=legacy)
        if run_root is None
        else Path(run_root).expanduser()
    ).resolve()
    return root / ".locks" / f"{identifier}.lock"


def _prepare_lock_directory(path: Path) -> None:
    lock_dir = path.parent
    lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = lock_dir.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise RuntimeError(f"experiment lock directory is not a real directory: {lock_dir}")
    os.chmod(lock_dir, 0o700)


def _open_lock_file(path: Path) -> int:
    flags = os.O_CREAT | os.O_RDWR
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise RuntimeError(f"cannot open experiment lock {path}: {exc}") from exc
    os.fchmod(descriptor, 0o600)
    return descriptor


def _read_owner(descriptor: int) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    raw = os.read(descriptor, _MAX_OWNER_BYTES)
    if not raw:
        return "owner metadata unavailable"
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "owner metadata unreadable"
    if not isinstance(value, dict):
        return "owner metadata unreadable"
    return ", ".join(
        f"{key}={value[key]}"
        for key in ("pid", "host", "acquired_at")
        if key in value
    ) or "owner metadata unavailable"


@contextmanager
def experiment_lock(
    experiment_id: str,
    *,
    run_root: Path | str | None = None,
    legacy: bool = False,
) -> Iterator[ExperimentLock]:
    identifier = _validate_experiment_id(experiment_id, legacy=legacy)
    path = experiment_lock_path(
        identifier, run_root=run_root, legacy=legacy
    )
    _prepare_lock_directory(path)
    descriptor = _open_lock_file(path)
    acquired = False
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            owner = _read_owner(descriptor)
            raise ExperimentLockedError(
                f"experiment {identifier!r} is already running ({owner}); lock={path}"
            ) from exc
        acquired = True
        owner: dict[str, Any] = {
            "schema": LOCK_SCHEMA,
            "experiment_id": identifier,
            "pid": os.getpid(),
            "host": socket.gethostname(),
            "acquired_at": datetime.now(timezone.utc).isoformat(),
        }
        rendered = (json.dumps(owner, sort_keys=True) + "\n").encode("utf-8")
        os.ftruncate(descriptor, 0)
        os.lseek(descriptor, 0, os.SEEK_SET)
        os.write(descriptor, rendered)
        os.fsync(descriptor)
        yield ExperimentLock(experiment_id=identifier, path=path, owner=owner)
    finally:
        if acquired:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


@contextmanager
def experiment_lock_for_config(
    config: Mapping[str, Any] | Path | str,
    *,
    run_root: Path | str | None = None,
) -> Iterator[ExperimentLock]:
    identifier, legacy = _config_identity(config)
    with experiment_lock(
        identifier, run_root=run_root, legacy=legacy
    ) as acquired:
        yield acquired


__all__ = [
    "ExperimentLock",
    "ExperimentLockedError",
    "LOCK_SCHEMA",
    "experiment_id_from_config",
    "experiment_lock",
    "experiment_lock_for_config",
    "experiment_lock_path",
]
