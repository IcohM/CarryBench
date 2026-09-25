"""Trusted native Rust source-coverage build and collection.

The canonical Stage1 workspace is never modified. A bounded temporary copy is
compiled through an evaluator-owned rustc facade, the shared sealed harness
executes the resulting binary, and a pinned rustc-matched tools image converts
private ``.profraw`` files into the common coverage artifact.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .attempt_runtime import PROJECT_RUNTIME_PARENT
from .coverage_adapters import (
    CoverageParseError,
    build_coverage_artifact,
    parse_llvm_cov_json,
)
from .coverage_protocol import canonical_json_sha256


RUST_NATIVE_BUILD_SCHEMA = "pb-testability-rust-native-build-v1"
RUST_NATIVE_FINALIZE_SCHEMA = "pb-testability-rust-native-finalize-v1"
RUST_LANGUAGE = "rust"
RUST_ADAPTER = "rust-llvm-cov-json-v1"
RUST_SOURCE_PREFIX = PurePosixPath("/pb_stage1")
RAW_PROFILE_CONTAINER_PATH = "/pb_coverage"

_PINNED_IMAGE_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PROFILE_NAME_RE = re.compile(r"^rust-[A-Za-z0-9_.-]+\.profraw$")
_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        "target",
    }
)
_NON_PRODUCTION_DIRS = frozenset({"benches", "examples", "tests"})
_EXCLUDED_FILES = frozenset({"executable"})

RunCommand = Callable[
    [Sequence[str], float],
    subprocess.CompletedProcess[bytes],
]


class RustNativeCoverageError(RuntimeError):
    """A stable, non-scoreable native Rust collection failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class RustCoverageLimits:
    max_members: int = 100_000
    max_total_bytes: int = 512 * 1024 * 1024
    max_file_bytes: int = 128 * 1024 * 1024
    max_depth: int = 128
    max_source_files: int = 50_000
    build_timeout_seconds: float = 600.0
    finalize_timeout_seconds: float = 120.0
    cpus: float = 1.0
    memory: str = "3g"
    pids_limit: int = 192
    tmpfs_size: str = "512m"
    max_profraw_files: int = 512
    max_profraw_file_bytes: int = 32 * 1024 * 1024
    max_profraw_total_bytes: int = 128 * 1024 * 1024
    max_profdata_bytes: int = 128 * 1024 * 1024
    max_native_json_bytes: int = 128 * 1024 * 1024

    def validate(self) -> None:
        integer_values = (
            self.max_members,
            self.max_total_bytes,
            self.max_file_bytes,
            self.max_depth,
            self.max_source_files,
            self.pids_limit,
            self.max_profraw_files,
            self.max_profraw_file_bytes,
            self.max_profraw_total_bytes,
            self.max_profdata_bytes,
            self.max_native_json_bytes,
        )
        if any(isinstance(value, bool) or value < 1 for value in integer_values):
            raise ValueError("Rust coverage integer limits must be positive")
        if (
            self.build_timeout_seconds <= 0
            or self.finalize_timeout_seconds <= 0
            or self.cpus <= 0
        ):
            raise ValueError("Rust coverage runtime limits must be positive")


@dataclass(frozen=True, slots=True)
class RustSourceEntry:
    relative_path: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class RustCoverageBuild:
    temporary_root: Path
    workspace: Path
    instrumented_executable: Path
    instrumented_executable_sha256: str
    source_manifest: tuple[RustSourceEntry, ...]
    source_manifest_sha256: str
    source_tree_sha256: str
    task_image_id: str
    tools_image_id: str
    tool_probe: Mapping[str, Any]
    build_receipt: Mapping[str, Any]
    docker_executable: str
    limits: RustCoverageLimits
    run_command: RunCommand

    @property
    def trusted_candidate_env(self) -> dict[str, str]:
        return {
            "PB_COVERAGE_OUTPUT_ROOT": RAW_PROFILE_CONTAINER_PATH,
            "LLVM_PROFILE_FILE": (
                f"{RAW_PROFILE_CONTAINER_PATH}/rust-%m-%p.profraw"
            ),
        }


def _default_run_command(
    argv: Sequence[str],
    timeout_seconds: float,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        list(argv),
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_seconds,
        check=False,
    )


def _sha256_file(path: Path, maximum_bytes: int) -> tuple[str, int]:
    try:
        info = path.lstat()
    except OSError as exc:
        raise RustNativeCoverageError(
            "file_unavailable",
            "native Rust input is unavailable",
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RustNativeCoverageError(
            "file_not_regular",
            "native Rust input is not a regular file",
        )
    if info.st_size > maximum_bytes:
        raise RustNativeCoverageError(
            "file_oversized",
            "native Rust input exceeds its byte bound",
        )
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                size += len(block)
                if size > maximum_bytes:
                    raise RustNativeCoverageError(
                        "file_oversized",
                        "native Rust input exceeds its byte bound",
                    )
                digest.update(block)
    except OSError as exc:
        raise RustNativeCoverageError(
            "file_unreadable",
            "native Rust input is unreadable",
        ) from exc
    after = path.lstat()
    if (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise RustNativeCoverageError(
            "source_identity_race",
            "native Rust input changed while it was read",
        )
    return digest.hexdigest(), size


def _manifest_sha256(entries: Sequence[RustSourceEntry]) -> str:
    return canonical_json_sha256(
        [
            {
                "relative_path": entry.relative_path,
                "sha256": entry.sha256,
                "size_bytes": entry.size_bytes,
            }
            for entry in entries
        ]
    )


def _production_rust_path(relative: PurePosixPath) -> bool:
    return (
        relative.suffix == ".rs"
        and relative.name != "build.rs"
        and not any(part in _NON_PRODUCTION_DIRS for part in relative.parts)
    )


def _copy_stage1(
    source: Path,
    destination: Path,
    limits: RustCoverageLimits,
) -> tuple[tuple[RustSourceEntry, ...], str]:
    """Make a bounded, symlink-free temporary build copy."""

    destination.mkdir(mode=0o700)
    members = 0
    total_bytes = 0
    all_hashes: list[dict[str, Any]] = []
    sources: list[RustSourceEntry] = []
    for directory, dirnames, filenames in os.walk(
        source,
        topdown=True,
        followlinks=False,
    ):
        current = Path(directory)
        relative_dir = current.relative_to(source)
        depth = len(relative_dir.parts)
        if depth > limits.max_depth:
            raise RustNativeCoverageError(
                "stage1_depth_exceeded",
                "Rust Stage1 exceeds the copy depth bound",
            )
        admitted_dirs: list[str] = []
        for name in sorted(dirnames):
            path = current / name
            info = path.lstat()
            if name in _EXCLUDED_DIRS:
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RustNativeCoverageError(
                    "unsafe_stage1_entry",
                    "Rust Stage1 contains a symlink or special directory entry",
                )
            members += 1
            if members > limits.max_members:
                raise RustNativeCoverageError(
                    "stage1_member_limit",
                    "Rust Stage1 exceeds the copy member bound",
                )
            admitted_dirs.append(name)
            target = destination / relative_dir / name
            target.mkdir(mode=stat.S_IMODE(info.st_mode) or 0o700)
        dirnames[:] = admitted_dirs
        for name in sorted(filenames):
            if name in _EXCLUDED_FILES or name.endswith(
                (".profraw", ".profdata")
            ):
                continue
            path = current / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise RustNativeCoverageError(
                    "unsafe_stage1_entry",
                    "Rust Stage1 contains a symlink or special file",
                )
            members += 1
            if members > limits.max_members:
                raise RustNativeCoverageError(
                    "stage1_member_limit",
                    "Rust Stage1 exceeds the copy member bound",
                )
            digest, size = _sha256_file(path, limits.max_file_bytes)
            total_bytes += size
            if total_bytes > limits.max_total_bytes:
                raise RustNativeCoverageError(
                    "stage1_byte_limit",
                    "Rust Stage1 exceeds the copy byte bound",
                )
            relative = relative_dir / name
            relative_text = PurePosixPath(relative.as_posix()).as_posix()
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with path.open("rb") as source_handle, target.open(
                    "xb"
                ) as target_handle:
                    shutil.copyfileobj(
                        source_handle,
                        target_handle,
                        length=1024 * 1024,
                    )
            except OSError as exc:
                raise RustNativeCoverageError(
                    "stage1_copy_failed",
                    "Rust Stage1 could not be copied into the build sandbox",
                ) from exc
            target.chmod(stat.S_IMODE(info.st_mode) or 0o600)
            all_hashes.append(
                {
                    "relative_path": relative_text,
                    "sha256": digest,
                    "size_bytes": size,
                }
            )
            pure_relative = PurePosixPath(relative_text)
            if _production_rust_path(pure_relative):
                sources.append(
                    RustSourceEntry(
                        relative_path=relative_text,
                        sha256=digest,
                        size_bytes=size,
                    )
                )
                if len(sources) > limits.max_source_files:
                    raise RustNativeCoverageError(
                        "source_file_limit",
                        "Rust Stage1 exceeds the production source-file bound",
                    )
    compile_script = destination / "compile.sh"
    if (
        compile_script.is_symlink()
        or not compile_script.is_file()
        or not os.access(compile_script, os.X_OK)
    ):
        raise RustNativeCoverageError(
            "compile_script_unavailable",
            "Rust Stage1 must provide an executable regular compile.sh",
        )
    if not sources:
        raise RustNativeCoverageError(
            "rust_source_unavailable",
            "Rust Stage1 contains no admitted production .rs source",
        )
    sources.sort(key=lambda entry: entry.relative_path)
    return tuple(sources), canonical_json_sha256(all_hashes)


def rustc_facade() -> str:
    """Return the fixed shell facade used for Cargo and direct-rustc builds."""

    return """#!/bin/sh
set -eu
real=${PB_REAL_RUSTC:-}
test -x "$real"
test -n "${PB_COVERAGE_FACADE_LOG:-}"
compile=0
instrumented=0
for arg in "$@"; do
    case "$arg" in
        --crate-name|--crate-name=*|*.rs) compile=1 ;;
        *instrument-coverage*) instrumented=1 ;;
    esac
done
if [ "$compile" -eq 0 ]; then
    : > "${PB_COVERAGE_FACADE_LOG}/query.$$"
    exec "$real" "$@"
fi
if [ "$instrumented" -ne 0 ]; then
    echo "compile invocation already controls instrument-coverage" >&2
    exit 86
fi
: > "${PB_COVERAGE_FACADE_LOG}/compile.$$"
exec "$real" "$@" \
    -C instrument-coverage \
    --remap-path-prefix=/workspace=/pb_stage1
"""


def _write_facade(directory: Path) -> None:
    directory.mkdir(mode=0o755)
    path = directory / "rustc"
    path.write_text(rustc_facade(), encoding="ascii")
    path.chmod(0o555)


def _safe_mount(path: Path, destination: str, *, readonly: bool) -> str:
    value = str(path)
    if (
        not path.is_absolute()
        or any(character in value for character in (",", "\n", "\r", "\x00"))
    ):
        raise RustNativeCoverageError(
            "unsafe_mount",
            "Rust coverage bind source is unsafe",
        )
    option = f"type=bind,src={value},dst={destination}"
    return f"{option},readonly" if readonly else option


def _remove_container(
    docker_executable: str,
    name: str,
    run_command: RunCommand,
) -> None:
    try:
        run_command((docker_executable, "rm", "-f", name), 30.0)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_checked(
    argv: Sequence[str],
    *,
    timeout_seconds: float,
    docker_executable: str,
    container_name: str,
    run_command: RunCommand,
    code: str,
    message: str,
) -> subprocess.CompletedProcess[bytes]:
    try:
        completed = run_command(tuple(argv), timeout_seconds)
    except (OSError, subprocess.TimeoutExpired) as exc:
        _remove_container(docker_executable, container_name, run_command)
        raise RustNativeCoverageError(code, message) from exc
    finally:
        _remove_container(docker_executable, container_name, run_command)
    if completed.returncode != 0:
        detail_bytes = completed.stderr[-4096:] + completed.stdout[-4096:]
        detail = detail_bytes.decode("utf-8", errors="replace")
        raise RustNativeCoverageError(
            code,
            f"{message}: container exit {completed.returncode}: {detail}",
        )
    return completed


def _validate_tool_probe(
    tool_probe: Mapping[str, Any],
    *,
    task_image_id: str,
) -> tuple[str, str, str]:
    details = tool_probe.get("details")
    if not isinstance(details, Mapping):
        details = tool_probe
    if (
        details.get("status") != "available"
        or details.get("task_image_id") != task_image_id
        or details.get("adapter") != RUST_ADAPTER
    ):
        raise RustNativeCoverageError(
            "tool_probe_invalid",
            "Rust tool probe does not match the current task image",
        )
    tools_image_id = details.get("tools_image_id")
    tools = details.get("tools")
    if (
        not isinstance(tools_image_id, str)
        or not _PINNED_IMAGE_RE.fullmatch(tools_image_id)
        or not isinstance(tools, Mapping)
    ):
        raise RustNativeCoverageError(
            "tool_probe_invalid",
            "Rust tool probe lacks a pinned tools image",
        )
    profdata = tools.get("llvm_profdata")
    cov = tools.get("llvm_cov")
    if not isinstance(profdata, Mapping) or not isinstance(cov, Mapping):
        raise RustNativeCoverageError(
            "tool_probe_invalid",
            "Rust tool probe lacks LLVM tool identities",
        )
    profdata_path = profdata.get("path")
    cov_path = cov.get("path")
    if not isinstance(profdata_path, str) or not isinstance(cov_path, str):
        raise RustNativeCoverageError(
            "tool_probe_invalid",
            "Rust tool probe lacks LLVM tool paths",
        )
    return tools_image_id, profdata_path, cov_path


def _validate_source_copy(
    workspace: Path,
    manifest: Sequence[RustSourceEntry],
    limits: RustCoverageLimits,
) -> None:
    for entry in manifest:
        path = workspace / PurePosixPath(entry.relative_path)
        digest, size = _sha256_file(path, limits.max_file_bytes)
        if digest != entry.sha256 or size != entry.size_bytes:
            raise RustNativeCoverageError(
                "build_modified_source",
                f"Rust build modified production source {entry.relative_path}",
            )


def _build_command(
    *,
    docker_executable: str,
    container_name: str,
    task_image_id: str,
    workspace: Path,
    facade: Path,
    control: Path,
    limits: RustCoverageLimits,
    real_rustc: str,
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
        _safe_mount(workspace, "/workspace", readonly=False),
        "--mount",
        _safe_mount(facade, "/pb_tools", readonly=True),
        "--mount",
        _safe_mount(control, "/pb_build", readonly=False),
        "--env",
        (
            "PATH=/pb_tools:/usr/local/cargo/bin:/usr/local/sbin:"
            "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ),
        "--env",
        "RUSTC=/pb_tools/rustc",
        "--env",
        f"PB_REAL_RUSTC={real_rustc}",
        "--env",
        "RUSTUP_HOME=/usr/local/rustup",
        "--env",
        "CARGO_HOME=/usr/local/cargo",
        "--env",
        "CARGO_NET_OFFLINE=true",
        "--env",
        "CARGO_INCREMENTAL=0",
        "--env",
        "CARGO_BUILD_JOBS=1",
        "--env",
        "HOME=/tmp",
        "--env",
        "TMPDIR=/tmp",
        "--env",
        "PB_COVERAGE_FACADE_LOG=/pb_build/facade-log",
        "--workdir",
        "/workspace",
        "--entrypoint",
        "/workspace/compile.sh",
        task_image_id,
    ]


@contextmanager
def prepare_rust_coverage_build(
    stage1_workspace: Path | str,
    task_image_id: str,
    *,
    tool_probe: Mapping[str, Any],
    docker_executable: str = "docker",
    scratch_parent: Path | str | None = None,
    limits: RustCoverageLimits | None = None,
    run_command: RunCommand | None = None,
) -> Iterator[RustCoverageBuild]:
    """Create one temporary instrumented Rust executable."""

    if not _PINNED_IMAGE_RE.fullmatch(task_image_id):
        raise RustNativeCoverageError(
            "unpinned_task_image",
            "native Rust coverage requires a pinned task image",
        )
    resolved_limits = limits or RustCoverageLimits()
    resolved_limits.validate()
    tools_image_id, _, _ = _validate_tool_probe(
        tool_probe,
        task_image_id=task_image_id,
    )
    details = tool_probe.get("details", tool_probe)
    task_compiler = (
        details.get("task_compiler")
        if isinstance(details, Mapping)
        else None
    )
    real_rustc = (
        task_compiler.get("rustc_path")
        if isinstance(task_compiler, Mapping)
        else None
    )
    if (
        not isinstance(real_rustc, str)
        or not PurePosixPath(real_rustc).is_absolute()
        or ".." in PurePosixPath(real_rustc).parts
    ):
        raise RustNativeCoverageError(
            "tool_probe_invalid",
            "Rust tool probe lacks the task image's rustc path",
        )
    runner = run_command or _default_run_command
    canonical = Path(stage1_workspace).expanduser().resolve(strict=True)
    if not canonical.is_dir():
        raise RustNativeCoverageError(
            "invalid_stage1",
            "canonical Rust Stage1 must be a directory",
        )
    parent = Path(
        scratch_parent or PROJECT_RUNTIME_PARENT / "rust-native"
    ).expanduser().resolve()
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = tempfile.TemporaryDirectory(
        prefix="pbts-rust-coverage-",
        dir=str(parent),
    )
    try:
        root = Path(temporary.name)
        workspace = root / "workspace"
        source_manifest, source_tree_sha256 = _copy_stage1(
            canonical,
            workspace,
            resolved_limits,
        )
        source_manifest_sha256 = _manifest_sha256(source_manifest)
        facade = root / "rustc-facade"
        _write_facade(facade)
        control = root / "build-control"
        logs = control / "facade-log"
        logs.mkdir(parents=True, mode=0o700)
        container_name = f"pbts-rust-build-{uuid.uuid4().hex}"
        completed = _run_checked(
            _build_command(
                docker_executable=docker_executable,
                container_name=container_name,
                task_image_id=task_image_id,
                workspace=workspace,
                facade=facade,
                control=control,
                limits=resolved_limits,
                real_rustc=real_rustc,
            ),
            timeout_seconds=resolved_limits.build_timeout_seconds,
            docker_executable=docker_executable,
            container_name=container_name,
            run_command=runner,
            code="build_failed",
            message="instrumented Rust build failed in the pinned task image",
        )
        compile_logs = tuple(sorted(logs.glob("compile.*")))
        if not compile_logs:
            raise RustNativeCoverageError(
                "compiler_facade_bypassed",
                "compile.sh did not compile through the trusted rustc facade",
            )
        if any(path.is_symlink() or not path.is_file() for path in compile_logs):
            raise RustNativeCoverageError(
                "compiler_facade_invalid",
                "rustc facade emitted an invalid audit log",
            )
        executable = workspace / "executable"
        if (
            executable.is_symlink()
            or not executable.is_file()
            or not os.access(executable, os.X_OK)
            or executable.stat().st_size <= 0
        ):
            raise RustNativeCoverageError(
                "instrumented_executable_missing",
                "instrumented Rust build did not create a regular executable",
            )
        _validate_source_copy(workspace, source_manifest, resolved_limits)
        executable_sha256, executable_bytes = _sha256_file(
            executable,
            resolved_limits.max_file_bytes,
        )
        executable.chmod(0o555)
        receipt = {
            "schema_version": RUST_NATIVE_BUILD_SCHEMA,
            "task_image_id": task_image_id,
            "tools_image_id": tools_image_id,
            "source_manifest_sha256": source_manifest_sha256,
            "source_tree_sha256": source_tree_sha256,
            "source_file_count": len(source_manifest),
            "instrumented_executable_sha256": executable_sha256,
            "instrumented_executable_bytes": executable_bytes,
            "rustc_compile_invocations": len(compile_logs),
            "compile_stdout_sha256": hashlib.sha256(
                completed.stdout
            ).hexdigest(),
            "compile_stderr_sha256": hashlib.sha256(
                completed.stderr
            ).hexdigest(),
            "network": "none",
            "rootfs": "read_only",
            "resource_limits": {
                "cpus": resolved_limits.cpus,
                "memory": resolved_limits.memory,
                "pids_limit": resolved_limits.pids_limit,
                "tmpfs_size": resolved_limits.tmpfs_size,
                "cargo_build_jobs": 1,
            },
        }
        yield RustCoverageBuild(
            temporary_root=root,
            workspace=workspace,
            instrumented_executable=executable,
            instrumented_executable_sha256=executable_sha256,
            source_manifest=source_manifest,
            source_manifest_sha256=source_manifest_sha256,
            source_tree_sha256=source_tree_sha256,
            task_image_id=task_image_id,
            tools_image_id=tools_image_id,
            tool_probe=dict(tool_probe),
            build_receipt=receipt,
            docker_executable=docker_executable,
            limits=resolved_limits,
            run_command=runner,
        )
    finally:
        temporary.cleanup()
        if scratch_parent is None:
            try:
                parent.rmdir()
            except OSError:
                pass


def _snapshot_profiles(
    source: Path,
    destination: Path,
    limits: RustCoverageLimits,
) -> dict[str, Any]:
    if source.is_symlink() or not source.is_dir():
        raise RustNativeCoverageError(
            "profraw_root_invalid",
            "Rust raw-profile root is unavailable",
        )
    destination.mkdir(mode=0o700)
    files: list[dict[str, Any]] = []
    total = 0
    for path in sorted(source.iterdir(), key=lambda item: item.name):
        if not path.name.endswith(".profraw"):
            continue
        if not _PROFILE_NAME_RE.fullmatch(path.name):
            raise RustNativeCoverageError(
                "profraw_name_invalid",
                "Rust raw profile has an unsafe filename",
            )
        digest, size = _sha256_file(path, limits.max_profraw_file_bytes)
        total += size
        if total > limits.max_profraw_total_bytes:
            raise RustNativeCoverageError(
                "profraw_total_oversized",
                "Rust raw profiles exceed the total byte bound",
            )
        if len(files) >= limits.max_profraw_files:
            raise RustNativeCoverageError(
                "profraw_count_exceeded",
                "Rust raw profiles exceed the file-count bound",
            )
        target = destination / path.name
        shutil.copyfile(path, target)
        target.chmod(0o444)
        files.append(
            {
                "name": path.name,
                "sha256": digest,
                "size_bytes": size,
            }
        )
    if not files:
        raise RustNativeCoverageError(
            "profraw_missing",
            "instrumented Rust candidate produced no raw profile",
        )
    return {
        "file_count": len(files),
        "total_bytes": total,
        "files_sha256": canonical_json_sha256(files),
    }


def _tool_container_base(
    *,
    build: RustCoverageBuild,
    name: str,
    profiles: Path,
    output: Path,
) -> list[str]:
    owner = output.stat()
    return [
        build.docker_executable,
        "run",
        "--rm",
        "--name",
        name,
        f"--user={owner.st_uid}:{owner.st_gid}",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        f"--pids-limit={build.limits.pids_limit}",
        f"--memory={build.limits.memory}",
        f"--memory-swap={build.limits.memory}",
        f"--cpus={build.limits.cpus}",
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,size={build.limits.tmpfs_size}",
        "--mount",
        _safe_mount(profiles, "/profiles", readonly=True),
        "--mount",
        _safe_mount(output, "/out", readonly=False),
        "--mount",
        _safe_mount(
            build.instrumented_executable,
            "/binary/executable",
            readonly=True,
        ),
        "--mount",
        _safe_mount(build.workspace, "/work", readonly=True),
    ]


def _normalise_llvm_report(
    value: Mapping[str, Any],
    source_manifest: Sequence[RustSourceEntry],
) -> tuple[dict[str, Any], tuple[str, ...], int]:
    allowed = {entry.relative_path for entry in source_manifest}
    data = value.get("data")
    if not isinstance(data, list):
        raise RustNativeCoverageError(
            "llvm_json_invalid",
            "llvm-cov export JSON has no data array",
        )
    canonical_data: list[dict[str, Any]] = []
    denominator: set[str] = set()
    ignored = 0
    for raw_data in data:
        if not isinstance(raw_data, Mapping):
            raise RustNativeCoverageError(
                "llvm_json_invalid",
                "llvm-cov export data contains a non-object",
            )
        raw_files = raw_data.get("files")
        if not isinstance(raw_files, list):
            raise RustNativeCoverageError(
                "llvm_json_invalid",
                "llvm-cov export data has no files array",
            )
        files: list[dict[str, Any]] = []
        for raw_file in raw_files:
            if not isinstance(raw_file, Mapping):
                raise RustNativeCoverageError(
                    "llvm_json_invalid",
                    "llvm-cov export files contain a non-object",
                )
            filename = raw_file.get("filename")
            if not isinstance(filename, str) or not filename:
                raise RustNativeCoverageError(
                    "llvm_source_path_invalid",
                    "llvm-cov reported an invalid source filename",
                )
            path = PurePosixPath(filename)
            try:
                relative = path.relative_to(RUST_SOURCE_PREFIX)
            except ValueError:
                ignored += 1
                continue
            if (
                relative.is_absolute()
                or any(part in {"", ".", ".."} for part in relative.parts)
            ):
                raise RustNativeCoverageError(
                    "llvm_source_path_invalid",
                    "llvm-cov reported a non-canonical Stage1 source path",
                )
            canonical = relative.as_posix()
            if canonical not in allowed:
                raise RustNativeCoverageError(
                    "llvm_source_not_admitted",
                    f"llvm-cov source is absent from the frozen manifest: {canonical}",
                )
            item = dict(raw_file)
            item["filename"] = canonical
            files.append(item)
            denominator.add(canonical)
        item_data = dict(raw_data)
        item_data["files"] = files
        canonical_data.append(item_data)
    if not denominator:
        raise RustNativeCoverageError(
            "llvm_denominator_empty",
            "llvm-cov export contains no admitted production Rust source",
        )
    return (
        {**dict(value), "data": canonical_data},
        tuple(sorted(denominator)),
        ignored,
    )


def finalize_rust_coverage(
    *,
    build: RustCoverageBuild,
    raw_profile_dir: Path | str,
    workload_sha256: str,
) -> dict[str, Any]:
    """Merge bounded raw profiles and return the common coverage artifact."""

    if not _SHA256_RE.fullmatch(workload_sha256):
        raise RustNativeCoverageError(
            "workload_sha256_invalid",
            "Rust coverage workload hash is invalid",
        )
    tools_image_id, profdata_tool, cov_tool = _validate_tool_probe(
        build.tool_probe,
        task_image_id=build.task_image_id,
    )
    if tools_image_id != build.tools_image_id:
        raise RustNativeCoverageError(
            "tools_image_changed",
            "Rust coverage tools image changed after preparation",
        )
    executable_sha256, _ = _sha256_file(
        build.instrumented_executable,
        build.limits.max_file_bytes,
    )
    if executable_sha256 != build.instrumented_executable_sha256:
        raise RustNativeCoverageError(
            "instrumented_executable_changed",
            "instrumented Rust executable changed before finalization",
        )
    finalize_root = build.temporary_root / f"finalize-{uuid.uuid4().hex}"
    profiles = finalize_root / "profiles"
    output = finalize_root / "output"
    finalize_root.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    try:
        profile_receipt = _snapshot_profiles(
            Path(raw_profile_dir).expanduser().absolute(),
            profiles,
            build.limits,
        )
        profile_names = [
            f"/profiles/{path.name}"
            for path in sorted(profiles.iterdir(), key=lambda item: item.name)
        ]
        merge_name = f"pbts-rust-merge-{uuid.uuid4().hex}"
        merge_command = [
            *_tool_container_base(
                build=build,
                name=merge_name,
                profiles=profiles,
                output=output,
            ),
            "--entrypoint",
            profdata_tool,
            tools_image_id,
            "merge",
            "-sparse",
            *profile_names,
            "-o",
            "/out/coverage.profdata",
        ]
        _run_checked(
            merge_command,
            timeout_seconds=build.limits.finalize_timeout_seconds,
            docker_executable=build.docker_executable,
            container_name=merge_name,
            run_command=build.run_command,
            code="profdata_merge_failed",
            message="llvm-profdata failed to merge Rust raw profiles",
        )
        profdata = output / "coverage.profdata"
        profdata_sha256, profdata_size = _sha256_file(
            profdata,
            build.limits.max_profdata_bytes,
        )
        export_name = f"pbts-rust-export-{uuid.uuid4().hex}"
        export_command = [
            *_tool_container_base(
                build=build,
                name=export_name,
                profiles=profiles,
                output=output,
            ),
            "--entrypoint",
            cov_tool,
            tools_image_id,
            "export",
            "--format=text",
            "--instr-profile=/out/coverage.profdata",
            "/binary/executable",
        ]
        exported = _run_checked(
            export_command,
            timeout_seconds=build.limits.finalize_timeout_seconds,
            docker_executable=build.docker_executable,
            container_name=export_name,
            run_command=build.run_command,
            code="llvm_cov_export_failed",
            message="llvm-cov failed to export Rust coverage JSON",
        )
        if len(exported.stdout) > build.limits.max_native_json_bytes:
            raise RustNativeCoverageError(
                "llvm_json_oversized",
                "llvm-cov export JSON exceeds the byte bound",
            )
        try:
            raw_report = json.loads(exported.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RustNativeCoverageError(
                "llvm_json_invalid",
                "llvm-cov export did not produce valid UTF-8 JSON",
            ) from exc
        if not isinstance(raw_report, Mapping):
            raise RustNativeCoverageError(
                "llvm_json_invalid",
                "llvm-cov export root is not an object",
            )
        report, denominator_files, ignored_files = _normalise_llvm_report(
            raw_report,
            build.source_manifest,
        )
        try:
            dimensions = parse_llvm_cov_json(
                report,
                include_files=denominator_files,
            )
        except CoverageParseError as exc:
            raise RustNativeCoverageError(
                "llvm_json_invalid",
                f"llvm-cov JSON cannot be normalized: {exc}",
            ) from exc
        tools = build.tool_probe.get("details", build.tool_probe)
        if not isinstance(tools, Mapping):
            raise RustNativeCoverageError(
                "tool_probe_invalid",
                "Rust tool probe metadata is unavailable",
            )
        tool_details = tools.get("tools")
        llvm_cov = (
            tool_details.get("llvm_cov")
            if isinstance(tool_details, Mapping)
            else None
        )
        tool_version = (
            str(llvm_cov.get("version"))
            if isinstance(llvm_cov, Mapping)
            else None
        )
        native_json_sha256 = hashlib.sha256(exported.stdout).hexdigest()
        return build_coverage_artifact(
            language=RUST_LANGUAGE,
            adapter=RUST_ADAPTER,
            tool="llvm-cov",
            tool_version=tool_version,
            dimensions=dimensions,
            workload_sha256=workload_sha256,
            source_scope={
                "kind": "instrumented_build_target_production_source",
                "selection_rule": (
                    "llvm_coverage_files_intersect_frozen_rust_manifest"
                ),
                "source_manifest_sha256": build.source_manifest_sha256,
                "eligible_source_files": [
                    entry.relative_path for entry in build.source_manifest
                ],
                "denominator_source_files": list(denominator_files),
                "ignored_external_source_count": ignored_files,
            },
            metadata={
                "collector_schema_version": RUST_NATIVE_FINALIZE_SCHEMA,
                "build_schema_version": RUST_NATIVE_BUILD_SCHEMA,
                "task_image_id": build.task_image_id,
                "tools_image_id": build.tools_image_id,
                "instrumented_artifact_sha256": (
                    build.instrumented_executable_sha256
                ),
                "build_receipt_sha256": canonical_json_sha256(
                    build.build_receipt
                ),
                "tool_probe_sha256": canonical_json_sha256(
                    build.tool_probe
                ),
                "profile_snapshot": profile_receipt,
                "profdata_sha256": profdata_sha256,
                "profdata_bytes": profdata_size,
                "native_report_sha256": native_json_sha256,
            },
        )
    finally:
        shutil.rmtree(finalize_root, ignore_errors=True)


__all__ = [
    "RAW_PROFILE_CONTAINER_PATH",
    "RUST_ADAPTER",
    "RUST_LANGUAGE",
    "RUST_NATIVE_BUILD_SCHEMA",
    "RUST_NATIVE_FINALIZE_SCHEMA",
    "RustCoverageBuild",
    "RustCoverageLimits",
    "RustNativeCoverageError",
    "RustSourceEntry",
    "finalize_rust_coverage",
    "prepare_rust_coverage_build",
    "rustc_facade",
]
