"""Trusted native C/C++ source-coverage build and collection.

The public entry point is :func:`prepare_c_coverage_build`, a context manager
which keeps the canonical Stage1 tree read-only, creates one bounded temporary
copy, and removes that copy on every exit path.  A dispatcher may execute its
sealed Stage2 harness while the context is open, mounting
``build.workspace`` read-only and ``build.raw_profile_dir`` at
``/pb_coverage``.

This module never runs a model. The shared workflow owns Stage2 authoring and
the sealed executor, and calls this module only for trusted build/finalize work.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .attempt_runtime import PROJECT_RUNTIME_PARENT
from .coverage_adapters import build_coverage_artifact, parse_gcov_json


C_NATIVE_BUILD_SCHEMA = "pb-testability-c-native-build-v1"
C_NATIVE_FINALIZE_SCHEMA = "pb-testability-c-native-finalize-v2"
RAW_PROFILE_CONTAINER_PATH = "/pb_coverage"
_PINNED_IMAGE_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SOURCE_SUFFIXES = frozenset(
    {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"}
)
_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "build",
        "cmake-build-debug",
        "cmake-build-release",
        "dist",
        "fixture",
        "fixtures",
        "node_modules",
        "out",
        "target",
        "test",
        "testdata",
        "tests",
        "third_party",
        "vendor",
    }
)
_EXCLUDED_FILES = frozenset({"executable"})
_COMPILER_TO_REAL = {
    "gcc": "/usr/bin/gcc",
    "g++": "/usr/bin/g++",
    "cc": "/usr/bin/cc",
    "c++": "/usr/bin/c++",
}

JsonObject = dict[str, Any]
RunCommand = Callable[
    [Sequence[str], float],
    subprocess.CompletedProcess[bytes],
]


class CNativeCoverageError(RuntimeError):
    """A stable, non-scoreable native C collection failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class CResourceLimits:
    max_source_files: int = 50_000
    max_source_bytes: int = 512 * 1024 * 1024
    max_single_file_bytes: int = 64 * 1024 * 1024
    max_gcno_files: int = 20_000
    max_profile_files: int = 20_000
    max_native_json_bytes: int = 128 * 1024 * 1024
    cpus: float = 1.0
    memory: str = "1g"
    pids_limit: int = 128
    tmpfs_size: str = "256m"

    def validate(self) -> None:
        integer_fields = (
            self.max_source_files,
            self.max_source_bytes,
            self.max_single_file_bytes,
            self.max_gcno_files,
            self.max_profile_files,
            self.max_native_json_bytes,
            self.pids_limit,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
            for value in integer_fields
        ):
            raise ValueError("C coverage integer limits must be positive")
        if not isinstance(self.cpus, (int, float)) or self.cpus <= 0:
            raise ValueError("C coverage CPU limit must be positive")
        if not isinstance(self.memory, str) or not self.memory:
            raise ValueError("C coverage memory limit is required")
        if not isinstance(self.tmpfs_size, str) or not self.tmpfs_size:
            raise ValueError("C coverage tmpfs limit is required")


@dataclass(frozen=True, slots=True)
class CSourceEntry:
    relative_path: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> JsonObject:
        return {
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True)
class CNativeCoverageBuild:
    """One live, temporary instrumented C/C++ build."""

    temporary_root: Path
    workspace: Path
    instrumented_executable: Path
    gcno_files: tuple[Path, ...]
    raw_profile_dir: Path
    source_manifest: tuple[CSourceEntry, ...]
    source_manifest_sha256: str
    source_tree_sha256: str
    image_id: str
    candidate_env: Mapping[str, str]
    build_receipt: Mapping[str, Any]
    docker_executable: str
    limits: CResourceLimits
    run_command: RunCommand

    def to_dict(self) -> JsonObject:
        return {
            "schema_version": C_NATIVE_BUILD_SCHEMA,
            "temporary_root": str(self.temporary_root),
            "workspace": str(self.workspace),
            "instrumented_executable": str(self.instrumented_executable),
            "gcno_files": [
                path.relative_to(self.workspace).as_posix()
                for path in self.gcno_files
            ],
            "raw_profile_dir": str(self.raw_profile_dir),
            "source_manifest": [entry.to_dict() for entry in self.source_manifest],
            "source_manifest_sha256": self.source_manifest_sha256,
            "source_tree_sha256": self.source_tree_sha256,
            "image_id": self.image_id,
            "candidate_env": dict(self.candidate_env),
            "build_receipt": dict(self.build_receipt),
        }


@dataclass
class _CopyState:
    file_count: int = 0
    total_bytes: int = 0
    all_files: list[CSourceEntry] | None = None
    source_files: list[CSourceEntry] | None = None

    def __post_init__(self) -> None:
        if self.all_files is None:
            self.all_files = []
        if self.source_files is None:
            self.source_files = []


def _default_run_command(
    argv: Sequence[str],
    timeout_seconds: float,
) -> subprocess.CompletedProcess[bytes]:
    """Run a bounded command without retaining attacker-sized build output."""

    return subprocess.run(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=timeout_seconds,
        check=False,
    )


def _safe_mount_source(path: Path) -> str:
    value = str(path.resolve())
    if any(character in value for character in (",", "\n", "\r", "\x00")):
        raise CNativeCoverageError(
            "invalid_mount_path",
            "temporary coverage path cannot be represented as a Docker mount",
        )
    return value


def _mount(path: Path, destination: str, *, readonly: bool) -> str:
    suffix = ",readonly" if readonly else ""
    return (
        f"type=bind,src={_safe_mount_source(path)},"
        f"dst={destination}{suffix}"
    )


def _sha256_file(path: Path, maximum_bytes: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > maximum_bytes:
                raise CNativeCoverageError(
                    "source_file_too_large",
                    "Stage1 contains a source file above the configured bound",
                )
            digest.update(chunk)
    return digest.hexdigest(), total


def _manifest_sha256(entries: Iterable[CSourceEntry]) -> str:
    payload = json.dumps(
        [entry.to_dict() for entry in sorted(entries, key=lambda item: item.relative_path)],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _same_identity(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) == (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )


def _excluded(relative: PurePosixPath, *, is_directory: bool) -> bool:
    name = relative.name
    if is_directory:
        return name in _EXCLUDED_DIRS or name.startswith("cmake-build-")
    return (
        (len(relative.parts) == 1 and name in _EXCLUDED_FILES)
        or name.startswith("core.")
        or name.endswith((".gcda", ".gcno", ".gcov"))
    )


def _copy_regular_file(
    source_fd: int,
    name: str,
    destination: Path,
    relative: PurePosixPath,
    info: os.stat_result,
    state: _CopyState,
    limits: CResourceLimits,
) -> None:
    if info.st_size > limits.max_single_file_bytes:
        raise CNativeCoverageError(
            "source_file_too_large",
            "Stage1 contains a file above the configured per-file bound",
        )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=source_fd)
    except OSError as exc:
        raise CNativeCoverageError(
            "source_unreadable",
            f"cannot read canonical Stage1 file {relative.as_posix()}",
        ) from exc
    digest = hashlib.sha256()
    total = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not _same_identity(info, opened):
            raise CNativeCoverageError(
                "source_identity_race",
                f"Stage1 file changed before copy: {relative.as_posix()}",
            )
        with destination.open("xb") as output:
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limits.max_single_file_bytes:
                    raise CNativeCoverageError(
                        "source_file_too_large",
                        "Stage1 file grew beyond its configured bound",
                    )
                digest.update(chunk)
                output.write(chunk)
        after = os.fstat(descriptor)
        if total != info.st_size or not _same_identity(info, after):
            raise CNativeCoverageError(
                "source_identity_race",
                f"Stage1 file changed during copy: {relative.as_posix()}",
            )
    finally:
        os.close(descriptor)
    state.file_count += 1
    state.total_bytes += total
    if state.file_count > limits.max_source_files:
        raise CNativeCoverageError(
            "source_tree_too_large",
            "Stage1 contains too many files for native coverage",
        )
    if state.total_bytes > limits.max_source_bytes:
        raise CNativeCoverageError(
            "source_tree_too_large",
            "Stage1 source copy exceeds the configured byte bound",
        )
    mode = 0o755 if info.st_mode & 0o111 else 0o644
    destination.chmod(mode)
    entry = CSourceEntry(relative.as_posix(), digest.hexdigest(), total)
    assert state.all_files is not None
    state.all_files.append(entry)
    if destination.suffix.lower() in _SOURCE_SUFFIXES:
        assert state.source_files is not None
        state.source_files.append(entry)


def _copy_safe_symlink(
    source_fd: int,
    name: str,
    destination: Path,
    relative: PurePosixPath,
    state: _CopyState,
    limits: CResourceLimits,
) -> None:
    try:
        target = os.readlink(name, dir_fd=source_fd)
    except OSError as exc:
        raise CNativeCoverageError(
            "source_identity_race",
            f"cannot read Stage1 symlink {relative.as_posix()}",
        ) from exc
    encoded = target.encode("utf-8", errors="surrogateescape")
    if not encoded or len(encoded) > 4096 or "\x00" in target:
        raise CNativeCoverageError(
            "source_symlink_unsupported",
            f"Stage1 symlink has an invalid target: {relative.as_posix()}",
        )
    target_path = PurePosixPath(target)
    if target_path.is_absolute():
        raise CNativeCoverageError(
            "source_symlink_escape",
            f"Stage1 symlink escapes the workspace: {relative.as_posix()}",
        )
    normalized = list(relative.parent.parts)
    for part in target_path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not normalized:
                raise CNativeCoverageError(
                    "source_symlink_escape",
                    f"Stage1 symlink escapes the workspace: {relative.as_posix()}",
                )
            normalized.pop()
        else:
            normalized.append(part)
    resolved = PurePosixPath(*normalized)
    if (
        relative.suffix.lower() in _SOURCE_SUFFIXES
        or resolved.suffix.lower() in _SOURCE_SUFFIXES
    ):
        raise CNativeCoverageError(
            "source_symlink_unsupported",
            f"native C coverage does not admit source symlink {relative.as_posix()}",
        )
    state.file_count += 1
    state.total_bytes += len(encoded)
    if state.file_count > limits.max_source_files:
        raise CNativeCoverageError(
            "source_tree_too_large",
            "Stage1 contains too many files for native coverage",
        )
    if state.total_bytes > limits.max_source_bytes:
        raise CNativeCoverageError(
            "source_tree_too_large",
            "Stage1 source copy exceeds the configured byte bound",
        )
    destination.symlink_to(target)
    digest = hashlib.sha256(b"symlink\x00" + encoded).hexdigest()
    assert state.all_files is not None
    state.all_files.append(
        CSourceEntry(relative.as_posix(), digest, len(encoded))
    )


def _copy_directory(
    source_fd: int,
    destination: Path,
    prefix: PurePosixPath,
    state: _CopyState,
    limits: CResourceLimits,
) -> None:
    before = os.fstat(source_fd)
    try:
        names = sorted(os.listdir(source_fd))
    except OSError as exc:
        raise CNativeCoverageError(
            "source_unreadable",
            f"cannot enumerate canonical Stage1 directory {prefix.as_posix()}",
        ) from exc
    for name in names:
        relative = prefix / name
        try:
            info = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
        except OSError as exc:
            raise CNativeCoverageError(
                "source_identity_race",
                f"cannot stat canonical Stage1 path {relative.as_posix()}",
            ) from exc
        if stat.S_ISDIR(info.st_mode):
            if _excluded(relative, is_directory=True):
                continue
            flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                child_fd = os.open(name, flags, dir_fd=source_fd)
            except OSError as exc:
                raise CNativeCoverageError(
                    "source_unreadable",
                    f"cannot open canonical Stage1 directory {relative.as_posix()}",
                ) from exc
            child_destination = destination / name
            child_destination.mkdir(mode=0o755)
            try:
                _copy_directory(
                    child_fd,
                    child_destination,
                    relative,
                    state,
                    limits,
                )
            finally:
                os.close(child_fd)
            continue
        if _excluded(relative, is_directory=False):
            continue
        if stat.S_ISLNK(info.st_mode):
            _copy_safe_symlink(
                source_fd,
                name,
                destination / name,
                relative,
                state,
                limits,
            )
            continue
        if not stat.S_ISREG(info.st_mode):
            raise CNativeCoverageError(
                "source_special_file",
                f"native C coverage does not admit special path {relative.as_posix()}",
            )
        _copy_regular_file(
            source_fd,
            name,
            destination / name,
            relative,
            info,
            state,
            limits,
        )
    after = os.fstat(source_fd)
    if not _same_identity(before, after):
        raise CNativeCoverageError(
            "source_identity_race",
            f"Stage1 directory changed during copy: {prefix.as_posix()}",
        )


def _materialize_stage1(
    canonical_workspace: Path,
    destination: Path,
    limits: CResourceLimits,
) -> tuple[tuple[CSourceEntry, ...], str, str]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        root_fd = os.open(canonical_workspace, flags)
    except OSError as exc:
        raise CNativeCoverageError(
            "invalid_stage1",
            "canonical Stage1 workspace cannot be opened read-only",
        ) from exc
    destination.mkdir(mode=0o700)
    state = _CopyState()
    try:
        _copy_directory(
            root_fd,
            destination,
            PurePosixPath("."),
            state,
            limits,
        )
    finally:
        os.close(root_fd)
    compile_script = destination / "compile.sh"
    if (
        not compile_script.is_file()
        or compile_script.is_symlink()
        or not os.access(compile_script, os.X_OK)
    ):
        raise CNativeCoverageError(
            "compile_script_unavailable",
            "Stage1 must provide an executable regular compile.sh",
        )
    assert state.source_files is not None
    assert state.all_files is not None
    sources = tuple(sorted(state.source_files, key=lambda item: item.relative_path))
    if not sources:
        raise CNativeCoverageError(
            "c_source_unavailable",
            "Stage1 contains no admitted C/C++ production source",
        )
    return sources, _manifest_sha256(sources), _manifest_sha256(state.all_files)


def c_compiler_facade(tool: str) -> str:
    """Return a fixed compiler facade that appends trusted coverage flags."""

    if tool not in _COMPILER_TO_REAL:
        raise ValueError(f"unsupported C compiler facade: {tool}")
    real = _COMPILER_TO_REAL[tool]
    return "\n".join(
        (
            "#!/bin/sh",
            "set -eu",
            f"real={real}",
            f"tool={tool}",
            'test -x "$real"',
            'test -n "${PB_COVERAGE_FACADE_LOG:-}"',
            'umask 077',
            'log="${PB_COVERAGE_FACADE_LOG}/${tool}.$$"',
            '{ printf "%s\\n" "$tool"; printf "%s\\n" "$@"; } > "$log"',
            'exec "$real" "$@" --coverage -O0 -g -fprofile-abs-path',
            "",
        )
    )


def _write_facades(directory: Path) -> None:
    directory.mkdir(mode=0o755)
    for tool in _COMPILER_TO_REAL:
        path = directory / tool
        path.write_text(c_compiler_facade(tool), encoding="ascii")
        path.chmod(0o555)


def _validate_source_copy(
    workspace: Path,
    source_manifest: Sequence[CSourceEntry],
    limits: CResourceLimits,
) -> None:
    for entry in source_manifest:
        path = workspace / PurePosixPath(entry.relative_path)
        if path.is_symlink() or not path.is_file():
            raise CNativeCoverageError(
                "build_modified_source",
                f"build removed or replaced production source {entry.relative_path}",
            )
        digest, size = _sha256_file(path, limits.max_single_file_bytes)
        if digest != entry.sha256 or size != entry.size_bytes:
            raise CNativeCoverageError(
                "build_modified_source",
                f"build modified production source {entry.relative_path}",
            )


def _regular_files(
    root: Path,
    suffix: str,
    maximum: int,
    code: str,
) -> tuple[Path, ...]:
    result: list[Path] = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not (Path(directory) / name).is_symlink()
        )
        for name in sorted(filenames):
            if not name.endswith(suffix):
                continue
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                raise CNativeCoverageError(
                    code,
                    f"native coverage artifact is not a regular file: {path.name}",
                )
            result.append(path)
            if len(result) > maximum:
                raise CNativeCoverageError(
                    code,
                    "native coverage artifact count exceeds its configured bound",
                )
    return tuple(result)


def _validate_facade_logs(log_directory: Path) -> tuple[str, ...]:
    tools: set[str] = set()
    for path in sorted(log_directory.iterdir()):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise CNativeCoverageError(
                "compiler_facade_invalid",
                "compiler facade emitted an invalid audit log",
            )
        first_line = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if not first_line or first_line[0] not in _COMPILER_TO_REAL:
            raise CNativeCoverageError(
                "compiler_facade_invalid",
                "compiler facade audit log has an invalid tool identity",
            )
        tools.add(first_line[0])
    if not tools:
        raise CNativeCoverageError(
            "compiler_facade_bypassed",
            "compile.sh did not invoke gcc/g++/cc/c++ through the trusted facade",
        )
    return tuple(sorted(tools))


def _force_remove_container(
    docker_executable: str,
    container_name: str,
    run_command: RunCommand,
) -> None:
    try:
        run_command(
            (docker_executable, "rm", "-f", container_name),
            30.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_container(
    argv: Sequence[str],
    *,
    docker_executable: str,
    container_name: str,
    timeout_seconds: float,
    run_command: RunCommand,
    failure_code: str,
    failure_message: str,
) -> None:
    try:
        completed = run_command(tuple(argv), timeout_seconds)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CNativeCoverageError(failure_code, failure_message) from exc
    finally:
        _force_remove_container(docker_executable, container_name, run_command)
    if completed.returncode != 0:
        raise CNativeCoverageError(failure_code, failure_message)


def _build_command(
    *,
    docker_executable: str,
    container_name: str,
    image_id: str,
    workspace: Path,
    facade_directory: Path,
    build_control: Path,
    raw_profile_dir: Path,
    limits: CResourceLimits,
) -> list[str]:
    owner = workspace.stat()
    return [
        docker_executable,
        "run",
        "--rm",
        "--name",
        container_name,
        f"--user={owner.st_uid}:{owner.st_gid}",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        f"--pids-limit={limits.pids_limit}",
        f"--memory={limits.memory}",
        f"--memory-swap={limits.memory}",
        f"--cpus={limits.cpus}",
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,size={limits.tmpfs_size}",
        "--mount",
        _mount(workspace, "/work", readonly=False),
        "--mount",
        _mount(facade_directory, "/pb_tools", readonly=True),
        "--mount",
        _mount(build_control, "/pb_build", readonly=False),
        "--mount",
        _mount(raw_profile_dir, RAW_PROFILE_CONTAINER_PATH, readonly=False),
        "--env",
        (
            "PATH=/pb_tools:/usr/local/go/bin:/usr/local/cargo/bin:"
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ),
        "--env",
        "HOME=/tmp",
        "--env",
        "TMPDIR=/tmp",
        "--env",
        "MAKEFLAGS=-j1",
        "--env",
        "CMAKE_BUILD_PARALLEL_LEVEL=1",
        "--env",
        "PB_COVERAGE_FACADE_LOG=/pb_build/facade-log",
        "--workdir",
        "/work",
        "--entrypoint",
        "/work/compile.sh",
        image_id,
    ]


@contextmanager
def prepare_c_coverage_build(
    stage1_workspace: Path | str,
    image_id: str,
    *,
    docker_executable: str = "docker",
    scratch_parent: Path | str | None = None,
    timeout_seconds: float = 300.0,
    limits: CResourceLimits | None = None,
    run_command: RunCommand | None = None,
) -> Iterator[CNativeCoverageBuild]:
    """Prepare one instrumented C/C++ build and always destroy its copy."""

    if not isinstance(image_id, str) or not _PINNED_IMAGE_RE.fullmatch(image_id):
        raise CNativeCoverageError(
            "unpinned_task_image",
            "native C coverage requires a canonical pinned task image ID",
        )
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    resolved_limits = limits or CResourceLimits()
    resolved_limits.validate()
    runner = run_command or _default_run_command
    try:
        canonical = Path(stage1_workspace).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CNativeCoverageError(
            "invalid_stage1",
            "canonical Stage1 workspace is unavailable",
        ) from exc
    if not canonical.is_dir():
        raise CNativeCoverageError(
            "invalid_stage1",
            "canonical Stage1 workspace must be a directory",
        )
    parent_path = (
        Path(scratch_parent).expanduser().resolve()
        if scratch_parent is not None
        else PROJECT_RUNTIME_PARENT / "c-native"
    )
    created_parent = False
    try:
        parent_path.mkdir(parents=True, exist_ok=False, mode=0o700)
        created_parent = True
    except FileExistsError:
        if not parent_path.is_dir():
            raise CNativeCoverageError(
                "invalid_scratch_parent",
                "native C coverage scratch parent is not a directory",
            )
    if created_parent:
        parent_path.chmod(0o700)
    temporary: tempfile.TemporaryDirectory[str] | None = None
    try:
        temporary = tempfile.TemporaryDirectory(
            prefix="pbts-c-coverage-",
            dir=str(parent_path),
        )
        root = Path(temporary.name)
        workspace = root / "workspace"
        source_manifest, manifest_sha256, tree_sha256 = _materialize_stage1(
            canonical,
            workspace,
            resolved_limits,
        )
        facade_directory = root / "compiler-facade"
        _write_facades(facade_directory)
        build_control = root / "build-control"
        facade_logs = build_control / "facade-log"
        facade_logs.mkdir(parents=True, mode=0o700)
        raw_profile_dir = root / "raw-profiles"
        raw_profile_dir.mkdir(mode=0o777)
        raw_profile_dir.chmod(0o777)
        container_name = f"pbts-c-build-{uuid.uuid4().hex}"
        command = _build_command(
            docker_executable=docker_executable,
            container_name=container_name,
            image_id=image_id,
            workspace=workspace,
            facade_directory=facade_directory,
            build_control=build_control,
            raw_profile_dir=raw_profile_dir,
            limits=resolved_limits,
        )
        _run_container(
            command,
            docker_executable=docker_executable,
            container_name=container_name,
            timeout_seconds=timeout_seconds,
            run_command=runner,
            failure_code="build_failed",
            failure_message=(
                "instrumented C build failed in the pinned task image"
            ),
        )
        compilers = _validate_facade_logs(facade_logs)
        executable = workspace / "executable"
        if (
            executable.is_symlink()
            or not executable.is_file()
            or not os.access(executable, os.X_OK)
            or executable.stat().st_size <= 0
        ):
            raise CNativeCoverageError(
                "instrumented_executable_missing",
                "instrumented build did not create a regular executable",
            )
        gcno_files = _regular_files(
            workspace,
            ".gcno",
            resolved_limits.max_gcno_files,
            "gcno_invalid",
        )
        if not gcno_files:
            raise CNativeCoverageError(
                "gcno_missing",
                "instrumented build produced no gcno coverage notes",
            )
        _validate_source_copy(workspace, source_manifest, resolved_limits)
        executable.chmod(0o555)
        for path in gcno_files:
            path.chmod(0o444)
        executable_sha256, executable_bytes = _sha256_file(
            executable,
            resolved_limits.max_single_file_bytes,
        )
        receipt: JsonObject = {
            "schema_version": C_NATIVE_BUILD_SCHEMA,
            "image_id": image_id,
            "source_manifest_sha256": manifest_sha256,
            "source_tree_sha256": tree_sha256,
            "instrumented_executable_sha256": executable_sha256,
            "instrumented_executable_bytes": executable_bytes,
            "compiler_facades": list(compilers),
            "gcno_count": len(gcno_files),
            "network": "none",
            "rootfs": "read_only",
            "resource_limits": {
                "cpus": resolved_limits.cpus,
                "memory": resolved_limits.memory,
                "pids_limit": resolved_limits.pids_limit,
                "tmpfs_size": resolved_limits.tmpfs_size,
            },
        }
        yield CNativeCoverageBuild(
            temporary_root=root,
            workspace=workspace,
            instrumented_executable=executable,
            gcno_files=gcno_files,
            raw_profile_dir=raw_profile_dir,
            source_manifest=source_manifest,
            source_manifest_sha256=manifest_sha256,
            source_tree_sha256=tree_sha256,
            image_id=image_id,
            candidate_env={
                "PB_COVERAGE_OUTPUT_ROOT": RAW_PROFILE_CONTAINER_PATH,
                "GCOV_PREFIX": RAW_PROFILE_CONTAINER_PATH,
                "GCOV_PREFIX_STRIP": "1",
            },
            build_receipt=receipt,
            docker_executable=docker_executable,
            limits=resolved_limits,
            run_command=runner,
        )
    finally:
        if temporary is not None:
            temporary.cleanup()
        if created_parent:
            try:
                parent_path.rmdir()
            except OSError:
                pass


def _relative_artifacts(
    paths: Sequence[Path],
    root: Path,
) -> dict[PurePosixPath, Path]:
    result: dict[PurePosixPath, Path] = {}
    for path in paths:
        try:
            relative = PurePosixPath(path.relative_to(root).as_posix())
        except ValueError as exc:
            raise CNativeCoverageError(
                "profile_path_escape",
                "coverage artifact escaped its trusted temporary root",
            ) from exc
        result[relative.with_suffix("")] = path
    return result


def pair_gcno_gcda(
    gcno_files: Sequence[Path],
    gcda_files: Sequence[Path],
    *,
    workspace: Path,
    raw_profile_dir: Path,
) -> dict[Path, Path | None]:
    """Pair counters with notes by the exact GCOV_PREFIX_STRIP=1 path."""

    gcno = _relative_artifacts(gcno_files, workspace)
    gcda = _relative_artifacts(gcda_files, raw_profile_dir)
    used: set[PurePosixPath] = set()
    result: dict[Path, Path | None] = {}
    for note_key, note_path in sorted(gcno.items(), key=lambda item: item[0].as_posix()):
        data_path = gcda.get(note_key)
        if data_path is None:
            result[note_path] = None
            continue
        used.add(note_key)
        result[note_path] = data_path
    unused = sorted(key.as_posix() for key in set(gcda) - used)
    if unused:
        raise CNativeCoverageError(
            "gcda_unmatched",
            f"raw profile has no exact gcno mapping: {unused[0]}",
        )
    return result


def _canonical_source_path(
    value: Any,
    allowed: set[str],
) -> str | None:
    if not isinstance(value, str) or not value:
        raise CNativeCoverageError(
            "gcov_source_mapping_invalid",
            "gcov report contains an invalid source path",
        )
    path = PurePosixPath(value.replace("\\", "/"))
    if path.is_absolute():
        try:
            path = path.relative_to("/work")
        except ValueError:
            return None
    if any(part in ("", ".", "..") for part in path.parts):
        raise CNativeCoverageError(
            "gcov_source_mapping_invalid",
            "gcov report contains a non-normalized source path",
        )
    relative = path.as_posix()
    if relative not in allowed:
        raise CNativeCoverageError(
            "gcov_source_not_admitted",
            f"gcov source is absent from the canonical manifest: {relative}",
        )
    return relative


def _integer_count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def merge_gcov_reports(
    reports: Sequence[Mapping[str, Any]],
    source_manifest: Sequence[CSourceEntry],
    *,
    allow_branch_topology_variance: bool = False,
) -> JsonObject:
    """Merge per-gcno reports with exact canonical source mapping.

    Reusability scoring is line-based and may explicitly allow duplicate
    gcno units to disagree about branch topology for one source line. In that
    mode the line execution count remains authoritative and ambiguous branch
    metadata is discarded. The default remains strict for testability.
    """

    allowed = {entry.relative_path for entry in source_manifest}
    line_state: dict[str, dict[int, JsonObject]] = {}
    function_state: dict[str, dict[tuple[Any, ...], JsonObject]] = {}
    ignored_external_sources: set[str] = set()
    ambiguous_branch_lines: set[tuple[str, int]] = set()
    for report in reports:
        files = report.get("files")
        if not isinstance(files, list):
            raise CNativeCoverageError(
                "gcov_json_invalid",
                "gcov JSON report has no files array",
            )
        for raw_file in files:
            if not isinstance(raw_file, Mapping):
                raise CNativeCoverageError(
                    "gcov_json_invalid",
                    "gcov JSON files array contains a non-object",
                )
            raw_source = raw_file.get("file")
            relative = _canonical_source_path(raw_source, allowed)
            if relative is None:
                assert isinstance(raw_source, str)
                ignored_external_sources.add(raw_source)
                continue
            lines = line_state.setdefault(relative, {})
            raw_lines = raw_file.get("lines", [])
            if not isinstance(raw_lines, list):
                raise CNativeCoverageError(
                    "gcov_json_invalid",
                    "gcov JSON line data must be an array",
                )
            for raw_line in raw_lines:
                if not isinstance(raw_line, Mapping):
                    continue
                number = raw_line.get("line_number")
                if not isinstance(number, int) or isinstance(number, bool) or number < 1:
                    continue
                count = _integer_count(raw_line.get("count"))
                branches = raw_line.get("branches")
                raw_branches = branches if isinstance(branches, list) else []
                canonical_branches = [
                    {
                        "count": _integer_count(branch.get("count")),
                        "fallthrough": branch.get("fallthrough") is True,
                        "throw": branch.get("throw") is True,
                    }
                    for branch in raw_branches
                    if isinstance(branch, Mapping)
                ]
                current = lines.get(number)
                if current is None:
                    lines[number] = {
                        "line_number": number,
                        "count": count,
                        "branches": canonical_branches,
                    }
                else:
                    current["count"] = max(int(current["count"]), count)
                    existing = current["branches"]
                    assert isinstance(existing, list)
                    if existing and canonical_branches and len(existing) != len(
                        canonical_branches
                    ):
                        if not allow_branch_topology_variance:
                            raise CNativeCoverageError(
                                "gcov_branch_identity_ambiguous",
                                "duplicate source line has incompatible branch topology",
                            )
                        ambiguous_branch_lines.add((relative, number))
                        current["branches"] = []
                        continue
                    if (relative, number) in ambiguous_branch_lines:
                        continue
                    if not existing:
                        current["branches"] = canonical_branches
                    else:
                        for index, branch in enumerate(canonical_branches):
                            existing[index]["count"] = max(
                                _integer_count(existing[index].get("count")),
                                _integer_count(branch.get("count")),
                            )
            functions = function_state.setdefault(relative, {})
            raw_functions = raw_file.get("functions", [])
            if not isinstance(raw_functions, list):
                raise CNativeCoverageError(
                    "gcov_json_invalid",
                    "gcov JSON function data must be an array",
                )
            for raw_function in raw_functions:
                if not isinstance(raw_function, Mapping):
                    continue
                key = (
                    raw_function.get("name"),
                    raw_function.get("start_line"),
                    raw_function.get("end_line"),
                    raw_function.get("start_column"),
                    raw_function.get("end_column"),
                )
                execution_count = _integer_count(
                    raw_function.get("execution_count")
                )
                current_function = functions.get(key)
                if current_function is None:
                    functions[key] = {
                        "name": str(raw_function.get("name", "")),
                        "start_line": raw_function.get("start_line"),
                        "end_line": raw_function.get("end_line"),
                        "start_column": raw_function.get("start_column"),
                        "end_column": raw_function.get("end_column"),
                        "execution_count": execution_count,
                    }
                else:
                    current_function["execution_count"] = max(
                        _integer_count(current_function.get("execution_count")),
                        execution_count,
                    )
    merged_files: list[JsonObject] = []
    for relative in sorted(line_state):
        functions = function_state.get(relative, {})
        merged_files.append(
            {
                "file": relative,
                "lines": [
                    line_state[relative][number]
                    for number in sorted(line_state[relative])
                ],
                "functions": [
                    functions[key]
                    for key in sorted(
                        functions,
                        key=lambda value: tuple(str(item) for item in value),
                    )
                ],
            }
        )
    if not merged_files:
        raise CNativeCoverageError(
            "gcov_json_empty",
            "gcov reports contain no admitted production source",
        )
    ignored_payload = json.dumps(
        sorted(ignored_external_sources),
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return {
        "format_version": "pb-testability-gcov-merged-v2",
        "ignored_external_source_count": len(ignored_external_sources),
        "ignored_external_source_sha256": hashlib.sha256(
            ignored_payload
        ).hexdigest(),
        "files": merged_files,
    }


def _read_gzip_json(path: Path, maximum_bytes: int) -> Mapping[str, Any]:
    try:
        with gzip.open(path, "rb") as handle:
            data = handle.read(maximum_bytes + 1)
    except (OSError, EOFError) as exc:
        raise CNativeCoverageError(
            "gcov_json_invalid",
            "gcov JSON output is not a valid bounded gzip stream",
        ) from exc
    if len(data) > maximum_bytes:
        raise CNativeCoverageError(
            "gcov_json_too_large",
            "gcov JSON output exceeds the configured bound",
        )
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CNativeCoverageError(
            "gcov_json_invalid",
            "gcov JSON output is malformed",
        ) from exc
    if not isinstance(value, Mapping):
        raise CNativeCoverageError(
            "gcov_json_invalid",
            "gcov JSON output must be an object",
        )
    return value


def _finalize_command(
    *,
    build: CNativeCoverageBuild,
    container_name: str,
    unit_directory: Path,
) -> list[str]:
    limits = build.limits
    owner = unit_directory.stat()
    return [
        build.docker_executable,
        "run",
        "--rm",
        "--name",
        container_name,
        f"--user={owner.st_uid}:{owner.st_gid}",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        f"--pids-limit={min(limits.pids_limit, 32)}",
        f"--memory={limits.memory}",
        f"--memory-swap={limits.memory}",
        f"--cpus={min(float(limits.cpus), 0.5)}",
        "--mount",
        _mount(build.workspace, "/work", readonly=True),
        "--mount",
        _mount(unit_directory, "/pb_finalize", readonly=False),
        "--workdir",
        "/pb_finalize",
        "--entrypoint",
        "gcov",
        build.image_id,
        "--json-format",
        "--branch-probabilities",
        "--branch-counts",
        "/pb_finalize/unit.gcno",
    ]


def finalize_c_coverage(
    build: CNativeCoverageBuild,
    *,
    workload_sha256: str,
    timeout_seconds: float = 60.0,
) -> JsonObject:
    """Finalize every gcno, merge native JSON, and emit one canonical artifact."""

    if not isinstance(workload_sha256, str) or not re.fullmatch(
        r"[0-9a-f]{64}", workload_sha256
    ):
        raise ValueError("workload_sha256 must be a lowercase SHA-256")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if not build.temporary_root.is_dir():
        raise CNativeCoverageError(
            "build_expired",
            "C coverage build context is no longer live",
        )
    _validate_source_copy(build.workspace, build.source_manifest, build.limits)
    gcda_files = _regular_files(
        build.raw_profile_dir,
        ".gcda",
        build.limits.max_profile_files,
        "gcda_invalid",
    )
    pairs = pair_gcno_gcda(
        build.gcno_files,
        gcda_files,
        workspace=build.workspace,
        raw_profile_dir=build.raw_profile_dir,
    )
    reports: list[Mapping[str, Any]] = []
    finalize_root = build.temporary_root / "finalize"
    finalize_root.mkdir(mode=0o700)
    for index, note_path in enumerate(build.gcno_files):
        unit = finalize_root / f"unit-{index:05d}"
        unit.mkdir(mode=0o700)
        shutil.copyfile(note_path, unit / "unit.gcno")
        data_path = pairs.get(note_path)
        if data_path is not None:
            shutil.copyfile(data_path, unit / "unit.gcda")
        container_name = f"pbts-c-gcov-{uuid.uuid4().hex}"
        command = _finalize_command(
            build=build,
            container_name=container_name,
            unit_directory=unit,
        )
        _run_container(
            command,
            docker_executable=build.docker_executable,
            container_name=container_name,
            timeout_seconds=timeout_seconds,
            run_command=build.run_command,
            failure_code="gcov_finalize_failed",
            failure_message="gcov failed to finalize one coverage notes file",
        )
        outputs = _regular_files(
            unit,
            ".gcov.json.gz",
            8,
            "gcov_json_invalid",
        )
        if not outputs:
            raise CNativeCoverageError(
                "gcov_json_missing",
                "gcov produced no JSON output for one coverage notes file",
            )
        reports.extend(
            _read_gzip_json(path, build.limits.max_native_json_bytes)
            for path in outputs
        )
    merged = merge_gcov_reports(reports, build.source_manifest)
    merged_sha256 = hashlib.sha256(
        json.dumps(
            merged,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    dimensions = parse_gcov_json(
        merged,
        include_files=[entry.relative_path for entry in build.source_manifest],
    )
    denominator_source_files = sorted(
        {
            str(item.get("file"))
            for item in merged.get("files", [])
            if isinstance(item, Mapping) and isinstance(item.get("file"), str)
        }
    )
    artifact = build_coverage_artifact(
        language="c",
        dimensions=dimensions,
        workload_sha256=workload_sha256,
        source_scope={
            "kind": "instrumented_build_target_production_source",
            "selection_rule": "gcov_files_from_instrumented_compile_target",
            "source_manifest_sha256": build.source_manifest_sha256,
            "ignored_external_source_count": int(
                merged.get("ignored_external_source_count", 0)
            ),
            "ignored_external_source_sha256": merged.get(
                "ignored_external_source_sha256"
            ),
            "eligible_source_files": [
                entry.relative_path for entry in build.source_manifest
            ],
            "denominator_source_files": denominator_source_files,
        },
        metadata={
            "collector_schema_version": C_NATIVE_FINALIZE_SCHEMA,
            "build_schema_version": C_NATIVE_BUILD_SCHEMA,
            "image_id": build.image_id,
            "source_tree_sha256": build.source_tree_sha256,
            "gcno_count": len(build.gcno_files),
            "gcda_count": len(gcda_files),
            "native_report_count": len(reports),
            "merged_gcov_sha256": merged_sha256,
            "ignored_external_source_count": int(
                merged.get("ignored_external_source_count", 0)
            ),
            "ignored_external_source_sha256": merged.get(
                "ignored_external_source_sha256"
            ),
            "compiler_facades": list(
                build.build_receipt.get("compiler_facades", [])
            ),
            "gcov_prefix": RAW_PROFILE_CONTAINER_PATH,
            "gcov_prefix_strip": 1,
        },
    )
    return artifact


__all__ = [
    "C_NATIVE_BUILD_SCHEMA",
    "C_NATIVE_FINALIZE_SCHEMA",
    "RAW_PROFILE_CONTAINER_PATH",
    "CNativeCoverageBuild",
    "CNativeCoverageError",
    "CResourceLimits",
    "CSourceEntry",
    "c_compiler_facade",
    "finalize_c_coverage",
    "merge_gcov_reports",
    "pair_gcno_gcda",
    "prepare_c_coverage_build",
]
