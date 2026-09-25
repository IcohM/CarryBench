"""Protocol-owned resource discovery and crash recovery.

Only resources carrying the testability protocol labels or a strict
owner-incarnation directory name are eligible for removal.  This lets the next
admitted attempt recover after ``SIGKILL`` without treating arbitrary files in
``/tmp`` or arbitrary Docker objects as benchmark-owned state.
"""

from __future__ import annotations

import json
import fcntl
import os
import re
import shutil
import stat
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Pattern


AUTHORING_TEMP_SCHEMA = "pb-testability-authoring-temp-v1"
PREPARE_TEMP_SCHEMA = "pb-testability-prepare-temp-v1"
MANAGED_TEMP_MARKER = ".pb-testability-owner.json"
MANAGED_DOCKER_PROTOCOLS = frozenset(
    {
        "pb-testability-attempt-runtime-v1",
        "pb-testability-attempt-runtime-v2",
        "pb-testability-attempt-runtime-v3",
        "pb-testability-attempt-runtime-v4",
        "pb-testability-stage1-identity-v1",
    }
)
OWNER_TOKEN_PATTERN = r"[1-9][0-9]*-(?:[0-9]+|unknown)"
OWNER_TOKEN_RE = re.compile(rf"^({OWNER_TOKEN_PATTERN})$")
MAX_TEMP_PARENT_ENTRIES = 100_000
MAX_MANAGED_DOCKER_RESOURCES = 4_096
DOCKER_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$")
PROJECT_RUNTIME_PARENT = Path(__file__).resolve().parents[1] / ".runtime"
DOCKER_REAPER_LOCK = PROJECT_RUNTIME_PARENT / "docker-reaper.lock"


class ResourceCleanupError(RuntimeError):
    """A protocol-owned resource could not be classified or removed safely."""


def owner_token() -> str:
    """Identify this exact host process incarnation, not merely its PID."""

    try:
        fields = Path(f"/proc/{os.getpid()}/stat").read_text(
            encoding="utf-8"
        ).split()
        start_ticks = fields[21]
    except (OSError, IndexError):
        start_ticks = "unknown"
    return f"{os.getpid()}-{start_ticks}"


def owner_is_live(token: str) -> bool:
    """Return true for the same live PID incarnation or an unprovable token."""

    matched = OWNER_TOKEN_RE.fullmatch(token)
    if matched is None:
        return True
    pid, start_ticks = token.split("-", 1)
    if start_ticks == "unknown":
        return True
    try:
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").split()
        return fields[21] == start_ticks
    except (OSError, IndexError):
        return False


def _atomic_marker(path: Path, value: Mapping[str, Any]) -> None:
    descriptor, raw = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(raw)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def mark_managed_temp_directory(path: Path, *, schema: str, owner: str) -> None:
    """Write the private ownership marker for an already-created directory."""

    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
    ):
        raise ResourceCleanupError("managed temporary root is not an owned directory")
    path.chmod(0o700)
    _atomic_marker(
        path / MANAGED_TEMP_MARKER,
        {
            "schema_version": schema,
            "owner": owner,
            "directory_name": path.name,
        },
    )


def create_managed_temp_directory(
    parent: Path,
    *,
    prefix: str,
    suffix: str,
    schema: str,
    owner: str | None = None,
) -> tuple[Path, str]:
    """Create a private temp root whose name remains attributable before marking.

    The owner incarnation is embedded in the name first.  Consequently, a kill
    between ``mkdir`` and the marker rename is still recoverable by a later
    reaper holding the global attempt/experiment lock.
    """

    current_owner = owner or owner_token()
    if OWNER_TOKEN_RE.fullmatch(current_owner) is None:
        raise ResourceCleanupError("invalid managed temporary owner token")
    parent.mkdir(parents=True, exist_ok=True)
    parent_info = parent.lstat()
    if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise ResourceCleanupError("managed temporary parent is not a real directory")
    for _ in range(8):
        name = f"{prefix}{current_owner}-{uuid.uuid4().hex}{suffix}"
        path = parent / name
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            continue
        try:
            mark_managed_temp_directory(path, schema=schema, owner=current_owner)
        except BaseException:
            remove_owned_directory(path)
            raise
        return path, current_owner
    raise ResourceCleanupError("could not allocate a unique managed temporary root")


def remove_owned_directory(path: Path) -> None:
    """Remove a real, host-owned tree, restoring owner traversal as needed."""

    try:
        root_info = path.lstat()
    except FileNotFoundError:
        return
    if (
        stat.S_ISLNK(root_info.st_mode)
        or not stat.S_ISDIR(root_info.st_mode)
        or root_info.st_uid != os.getuid()
    ):
        raise ResourceCleanupError("refusing to remove a non-owned temporary root")
    path.chmod(stat.S_IMODE(root_info.st_mode) | 0o700)

    # Prepared bundles are intentionally read-only.  rmtree needs owner write
    # access on their directories, but it never needs to follow a symlink.
    walk_errors: list[OSError] = []
    for current, directory_names, _file_names in os.walk(
        path,
        topdown=True,
        followlinks=False,
        onerror=walk_errors.append,
    ):
        current_path = Path(current)
        current_info = current_path.lstat()
        if not stat.S_ISDIR(current_info.st_mode) or current_info.st_uid != os.getuid():
            raise ResourceCleanupError(
                "managed temporary tree contains a non-owned directory"
            )
        current_path.chmod(stat.S_IMODE(current_info.st_mode) | 0o700)
        for name in list(directory_names):
            child = current_path / name
            child_info = child.lstat()
            if stat.S_ISLNK(child_info.st_mode):
                directory_names.remove(name)
            elif (
                not stat.S_ISDIR(child_info.st_mode)
                or child_info.st_uid != os.getuid()
            ):
                raise ResourceCleanupError(
                    "managed temporary tree contains an unsafe directory"
                )
            else:
                child.chmod(stat.S_IMODE(child_info.st_mode) | 0o700)
    if walk_errors:
        raise ResourceCleanupError("managed temporary tree could not be traversed")
    shutil.rmtree(path)
    if path.exists():
        raise ResourceCleanupError("managed temporary root remains after cleanup")


def release_managed_temp_marker(path: Path) -> None:
    """Remove the marker immediately before atomically publishing a temp tree."""

    (path / MANAGED_TEMP_MARKER).unlink(missing_ok=True)


def reap_managed_temp_directories(
    parent: Path,
    *,
    name_pattern: Pattern[str],
    schema: str,
    legacy_pattern: Pattern[str] | None = None,
    legacy_is_exclusive: bool = False,
    owner_live: Callable[[str], bool] = owner_is_live,
) -> dict[str, Any]:
    """Remove dead protocol temp roots and optionally exclusive legacy roots.

    ``legacy_is_exclusive`` is valid only when the caller already holds the
    experiment lock for this private task directory.  Legacy names predate
    owner markers, so they must never be reaped from a shared namespace.
    """

    receipt: dict[str, Any] = {
        "seen": 0,
        "removed": [],
        "ignored": [],
        "errors": [],
    }
    try:
        parent_info = parent.lstat()
    except FileNotFoundError:
        receipt["status"] = "completed"
        return receipt
    if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise ResourceCleanupError("managed temporary parent is not a real directory")

    try:
        with os.scandir(parent) as entries:
            for index, entry in enumerate(entries, start=1):
                if index > MAX_TEMP_PARENT_ENTRIES:
                    receipt["errors"].append("temporary parent entry limit exceeded")
                    break
                name = entry.name
                matched = name_pattern.fullmatch(name)
                legacy = legacy_pattern.fullmatch(name) if legacy_pattern else None
                if matched is None and legacy is None:
                    continue
                receipt["seen"] += 1
                path = parent / name
                try:
                    info = path.lstat()
                    if (
                        stat.S_ISLNK(info.st_mode)
                        or not stat.S_ISDIR(info.st_mode)
                        or info.st_uid != os.getuid()
                    ):
                        raise ResourceCleanupError("unsafe managed temporary root")

                    if legacy is not None:
                        if not legacy_is_exclusive:
                            receipt["ignored"].append(name)
                            continue
                    else:
                        owner = str(matched.group("owner"))
                        if owner_live(owner):
                            receipt["ignored"].append(name)
                            continue
                        marker = path / MANAGED_TEMP_MARKER
                        try:
                            marker_info = marker.lstat()
                        except FileNotFoundError:
                            marker_info = None
                        if marker_info is not None:
                            if (
                                stat.S_ISLNK(marker_info.st_mode)
                                or not stat.S_ISREG(marker_info.st_mode)
                                or marker_info.st_uid != os.getuid()
                            ):
                                raise ResourceCleanupError(
                                    "unsafe managed temporary marker"
                                )
                            value = json.loads(marker.read_text(encoding="utf-8"))
                            if value != {
                                "schema_version": schema,
                                "owner": owner,
                                "directory_name": name,
                            }:
                                raise ResourceCleanupError(
                                    "invalid managed temporary marker"
                                )
                    remove_owned_directory(path)
                except (
                    OSError,
                    UnicodeDecodeError,
                    json.JSONDecodeError,
                    ResourceCleanupError,
                ) as exc:
                    receipt["errors"].append(f"{name}: {type(exc).__name__}: {exc}")
                else:
                    receipt["removed"].append(name)
    except OSError as exc:
        receipt["errors"].append(f"could not list temporary parent: {exc}")
    receipt["status"] = "completed" if not receipt["errors"] else "incomplete"
    return receipt


@contextmanager
def _docker_reaper_lock() -> Iterator[None]:
    """Serialize list/inspect/remove decisions across independent attempts."""

    parent = DOCKER_REAPER_LOCK.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    parent_info = parent.lstat()
    if (
        stat.S_ISLNK(parent_info.st_mode)
        or not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.getuid()
    ):
        raise ResourceCleanupError("Docker reaper lock parent is not owned")
    parent.chmod(0o700)
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(DOCKER_REAPER_LOCK, flags, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ResourceCleanupError("Docker reaper lock is not an owned file")
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def reap_managed_docker_resources(
    *,
    run_docker: Callable[..., Any],
    current_owner: str,
    managed_protocols: Iterable[str],
    owner_live: Callable[[str], bool] = owner_is_live,
) -> dict[str, Any]:
    """Remove only testability-labelled Docker objects whose owner is dead.

    The complete list/inspect/remove transaction is serialized.  Locking only
    individual Docker CLI calls lets two attempts classify the same object at
    different times and turn an otherwise harmless race into an infrastructure
    failure.
    """

    with _docker_reaper_lock():
        return _reap_managed_docker_resources(
            run_docker=run_docker,
            current_owner=current_owner,
            managed_protocols=managed_protocols,
            owner_live=owner_live,
        )


def _reap_managed_docker_resources(
    *,
    run_docker: Callable[..., Any],
    current_owner: str,
    managed_protocols: Iterable[str],
    owner_live: Callable[[str], bool] = owner_is_live,
) -> dict[str, Any]:
    """Implementation for the serialized reaper transaction."""

    protocols = frozenset(str(value) for value in managed_protocols)
    receipt: dict[str, Any] = {
        "containers_seen": 0,
        "containers_removed": [],
        "volumes_seen": 0,
        "volumes_removed": [],
        "errors": [],
    }
    listings = (
        (
            "container",
            ["ps", "-aq", "--filter", "label=pb.testability.managed=true"],
        ),
        (
            "volume",
            ["volume", "ls", "-q", "--filter", "label=pb.testability.managed=true"],
        ),
    )

    def _resource_missing(result: Any) -> bool:
        """Treat a concurrent removal as an already-satisfied cleanup."""

        fragments: list[str] = []
        for field in ("stdout", "stderr"):
            value = getattr(result, field, "")
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace")
            fragments.append(str(value or ""))
        rendered = " ".join(fragments).lower()
        return any(
            marker in rendered
            for marker in (
                "no such object",
                "no such container",
                "no such volume",
                "not found",
                "does not exist",
            )
        )

    for kind, command in listings:
        completed = run_docker(command, timeout=20)
        if completed.returncode:
            receipt["errors"].append(f"could not list managed {kind}s")
            continue
        stdout = completed.stdout
        if isinstance(stdout, bytes):
            rendered = stdout.decode("utf-8", errors="replace")
        else:
            rendered = str(stdout or "")
        identifiers = [line.strip() for line in rendered.splitlines() if line.strip()]
        if len(identifiers) > MAX_MANAGED_DOCKER_RESOURCES:
            receipt["errors"].append(f"managed {kind} listing limit exceeded")
            identifiers = identifiers[:MAX_MANAGED_DOCKER_RESOURCES]
        receipt[f"{kind}s_seen"] = len(identifiers)
        for identifier in identifiers:
            if DOCKER_IDENTIFIER_RE.fullmatch(identifier) is None:
                receipt["errors"].append(f"invalid managed {kind} identifier")
                continue
            inspect = (
                ["inspect", "--format", "{{json .Config.Labels}}", identifier]
                if kind == "container"
                else ["volume", "inspect", "--format", "{{json .Labels}}", identifier]
            )
            inspected = run_docker(inspect, timeout=20)
            if inspected.returncode:
                if _resource_missing(inspected):
                    continue
                receipt["errors"].append(f"could not inspect managed {kind}")
                continue
            raw_labels = inspected.stdout
            try:
                if isinstance(raw_labels, bytes):
                    raw_labels = raw_labels.decode("utf-8", errors="strict")
                labels = json.loads(str(raw_labels))
            except (UnicodeDecodeError, json.JSONDecodeError):
                receipt["errors"].append(f"could not inspect managed {kind}")
                continue
            if not isinstance(labels, dict) or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in labels.items()
            ):
                receipt["errors"].append(f"could not inspect managed {kind}")
                continue
            if (
                labels.get("pb.testability.managed") != "true"
                or labels.get("pb.testability.protocol") not in protocols
            ):
                continue
            owner = labels.get("pb.testability.owner", "")
            if owner == current_owner or owner_live(owner):
                continue
            remove = (
                ["rm", "-f", identifier]
                if kind == "container"
                else ["volume", "rm", "-f", identifier]
            )
            removed = run_docker(remove, timeout=30)
            if removed.returncode:
                if _resource_missing(removed):
                    continue
                receipt["errors"].append(f"could not remove orphaned {kind}")
            else:
                receipt[f"{kind}s_removed"].append(identifier)
    receipt["status"] = "completed" if not receipt["errors"] else "incomplete"
    return receipt


__all__ = [
    "AUTHORING_TEMP_SCHEMA",
    "MANAGED_DOCKER_PROTOCOLS",
    "MANAGED_TEMP_MARKER",
    "OWNER_TOKEN_PATTERN",
    "PREPARE_TEMP_SCHEMA",
    "ResourceCleanupError",
    "create_managed_temp_directory",
    "mark_managed_temp_directory",
    "owner_is_live",
    "owner_token",
    "reap_managed_docker_resources",
    "reap_managed_temp_directories",
    "release_managed_temp_marker",
    "remove_owned_directory",
]
