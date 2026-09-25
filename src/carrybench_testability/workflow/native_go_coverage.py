"""Trusted native Go coverage build and finalisation.

This module deliberately does not dispatch Stage2 or mutate the canonical
Stage1 workspace.  A caller keeps :func:`build_go_coverage_candidate` open
while an external executor runs the returned instrumented executable with the
returned trusted environment, then passes the resulting covdata directory to
:func:`finalize_go_coverage`.

Version 1 deliberately reports these shapes as unsupported instead of turning
them into zero coverage: Go older than 1.20; symlinked, special, or unreadable
Stage1 entries; a stripped binary whose coverage marker cannot be verified; no
unique main module; a compile script that ignores ``GOFLAGS``, mutates Go
sources, or does not emit ``/workspace/executable``; missing offline build
dependencies; and coverprofile paths that cannot map exactly to the frozen
production-source manifest.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .attempt_runtime import PROJECT_RUNTIME_PARENT
from .coverage_adapters import build_coverage_artifact, make_dimension
from .coverage_errors import CoverageCollectorFailure, CoverageToolUnavailable
from .coverage_protocol import canonical_json_sha256
from .stage1_reference import Stage1Reference, docker_executable_sha256


GO_BUILD_RECEIPT_SCHEMA = "pb-testability-go-coverage-build-v1"
GO_SOURCE_MANIFEST_SCHEMA = "pb-testability-go-source-manifest-v1"
GO_COLLECTOR_NAME = "go-coverdata-native-v1"
GO_ADAPTER = "go-coverdata-v1"
GO_LANGUAGE = "go"

_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GO_VERSION = re.compile(r"\bgo(?P<major>\d+)\.(?P<minor>\d+)(?:\.\d+)?\b")
_MODULE_PATH = re.compile(r"^[^\s,\x00]+$")
_COVMETA_NAME = re.compile(r"^covmeta\.[0-9a-f]{16,128}$")
_COVCOUNTER_NAME = re.compile(
    r"^covcounters\.[0-9a-f]{16,128}\.[0-9]+\.[0-9]+$"
)
_PROFILE_LINE = re.compile(
    r"^(?P<file>.+):"
    r"(?P<start_line>[0-9]+)\.(?P<start_col>[0-9]+),"
    r"(?P<end_line>[0-9]+)\.(?P<end_col>[0-9]+)"
    r"\s+(?P<statements>[0-9]+)\s+(?P<count>[0-9]+)$"
)
_COVERAGE_MARKER = (
    r"(?:runtime/coverage\.initHook|"
    r"[[:alnum:]_./-]+\.goCover_[[:alnum:]_]+_[MP])"
)

_SOURCE_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "testdata",
        "vendor",
    }
)


@dataclass(frozen=True, slots=True)
class GoCoverageLimits:
    """Fixed upper bounds for one native Go coverage lifecycle."""

    max_stage1_members: int = 100_000
    max_stage1_total_bytes: int = 512 * 1024 * 1024
    max_stage1_file_bytes: int = 128 * 1024 * 1024
    max_stage1_depth: int = 128
    build_timeout_seconds: float = 240.0
    finalize_timeout_seconds: float = 60.0
    container_cpus: float = 1.0
    container_memory: str = "2g"
    container_pids: int = 128
    go_parallelism: int = 2
    tmpfs_bytes: int = 512 * 1024 * 1024
    max_covdata_files: int = 512
    max_covdata_file_bytes: int = 16 * 1024 * 1024
    max_covdata_total_bytes: int = 64 * 1024 * 1024
    max_coverprofile_bytes: int = 32 * 1024 * 1024

    def __post_init__(self) -> None:
        integer_fields = (
            self.max_stage1_members,
            self.max_stage1_total_bytes,
            self.max_stage1_file_bytes,
            self.max_stage1_depth,
            self.container_pids,
            self.go_parallelism,
            self.tmpfs_bytes,
            self.max_covdata_files,
            self.max_covdata_file_bytes,
            self.max_covdata_total_bytes,
            self.max_coverprofile_bytes,
        )
        if any(isinstance(value, bool) or value < 1 for value in integer_fields):
            raise ValueError("Go coverage integer limits must be positive")
        if (
            self.build_timeout_seconds <= 0
            or self.finalize_timeout_seconds <= 0
            or self.container_cpus <= 0
        ):
            raise ValueError("Go coverage runtime limits must be positive")


@dataclass(frozen=True, slots=True)
class GoBinaryInfo:
    go_version: str
    main_path: str
    module_path: str | None
    build_settings: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class GoModule:
    path: str
    root: str


@dataclass(frozen=True, slots=True)
class GoCoverageBuild:
    """Evaluator-owned artifact consumed by the sealed candidate executor."""

    runtime_root: Path
    instrumented_executable: Path
    instrumented_executable_sha256: str
    task_image_id: str
    source_files: tuple[str, ...]
    source_manifest_sha256: str
    module_path: str | None
    module_root: str | None
    go_version: str
    build_receipt: Mapping[str, Any]

    language: str = GO_LANGUAGE
    adapter: str = GO_ADAPTER

    @property
    def trusted_candidate_env(self) -> dict[str, str]:
        return {
            "PB_COVERAGE_OUTPUT_ROOT": "/pb_coverage",
            "GOCOVERDIR": "/pb_coverage",
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_bind_source(path: Path) -> str:
    value = str(path)
    if (
        not path.is_absolute()
        or any(character in value for character in (",", "\n", "\r", "\x00"))
    ):
        raise CoverageCollectorFailure("Docker bind source is unsafe")
    return value


def _validate_image_id(task_image_id: str) -> str:
    if not isinstance(task_image_id, str) or not _IMAGE_ID.fullmatch(
        task_image_id
    ):
        raise CoverageToolUnavailable(
            "Go coverage requires a pinned sha256 task image ID"
        )
    return task_image_id


def _force_remove_tree(root: Path) -> None:
    if not root.exists():
        return
    for directory, dirnames, filenames in os.walk(
        root, topdown=False, followlinks=False
    ):
        parent = Path(directory)
        for name in filenames:
            path = parent / name
            try:
                if not path.is_symlink():
                    path.chmod(0o600)
            except OSError:
                pass
        for name in dirnames:
            path = parent / name
            try:
                if not path.is_symlink():
                    path.chmod(0o700)
            except OSError:
                pass
        try:
            parent.chmod(0o700)
        except OSError:
            pass
    shutil.rmtree(root, ignore_errors=True)


def _bounded_copy_regular(
    source: Path,
    destination: Path,
    *,
    maximum_bytes: int,
) -> int:
    source_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    source_fd = os.open(source, source_flags)
    try:
        before = os.fstat(source_fd)
        if not stat.S_ISREG(before.st_mode):
            raise CoverageToolUnavailable(
                "Go build copy encountered a non-regular file"
            )
        if before.st_size > maximum_bytes:
            raise CoverageToolUnavailable(
                "Go build copy encountered an oversized file"
            )
        destination_fd = os.open(
            destination,
            os.O_CREAT
            | os.O_EXCL
            | os.O_WRONLY
            | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        copied = 0
        try:
            while True:
                chunk = os.read(source_fd, min(1024 * 1024, maximum_bytes + 1))
                if not chunk:
                    break
                copied += len(chunk)
                if copied > maximum_bytes:
                    raise CoverageToolUnavailable(
                        "Go build copy exceeded its file size bound"
                    )
                view = memoryview(chunk)
                while view:
                    written = os.write(destination_fd, view)
                    view = view[written:]
            os.fsync(destination_fd)
        finally:
            os.close(destination_fd)
        after = os.fstat(source_fd)
        if (
            before.st_size,
            before.st_mtime_ns,
            before.st_mode,
        ) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_mode,
        ):
            raise CoverageToolUnavailable(
                "canonical Stage1 changed during Go build materialisation"
            )
        destination.chmod(stat.S_IMODE(before.st_mode) | 0o600)
        return copied
    finally:
        os.close(source_fd)


def _bounded_copy_stage1(
    source: Path,
    destination: Path,
    *,
    limits: GoCoverageLimits,
) -> dict[str, int]:
    """Copy one admitted Stage1 without following links or copying executable."""

    members = 0
    total_bytes = 0
    for directory, dirnames, filenames in os.walk(
        source, topdown=True, followlinks=False
    ):
        relative_dir = Path(directory).relative_to(source)
        if len(relative_dir.parts) > limits.max_stage1_depth:
            raise CoverageToolUnavailable("Go Stage1 exceeds the copy depth bound")
        target_dir = destination / relative_dir
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        safe_directories: list[str] = []
        for name in sorted(dirnames):
            path = Path(directory) / name
            info = path.lstat()
            members += 1
            if members > limits.max_stage1_members:
                raise CoverageToolUnavailable(
                    "Go Stage1 exceeds the copy member bound"
                )
            if stat.S_ISLNK(info.st_mode):
                raise CoverageToolUnavailable(
                    "native Go coverage v1 does not admit Stage1 symlinks"
                )
            if not stat.S_ISDIR(info.st_mode):
                raise CoverageToolUnavailable(
                    "Go build copy encountered an unsafe directory entry"
                )
            safe_directories.append(name)
        dirnames[:] = safe_directories
        for name in sorted(filenames):
            if relative_dir == Path(".") and name == "executable":
                continue
            path = Path(directory) / name
            info = path.lstat()
            members += 1
            if members > limits.max_stage1_members:
                raise CoverageToolUnavailable(
                    "Go Stage1 exceeds the copy member bound"
                )
            if stat.S_ISLNK(info.st_mode):
                raise CoverageToolUnavailable(
                    "native Go coverage v1 does not admit Stage1 symlinks"
                )
            if not stat.S_ISREG(info.st_mode):
                raise CoverageToolUnavailable(
                    "Go build copy encountered a non-regular file"
                )
            copied = _bounded_copy_regular(
                path,
                target_dir / name,
                maximum_bytes=limits.max_stage1_file_bytes,
            )
            total_bytes += copied
            if total_bytes > limits.max_stage1_total_bytes:
                raise CoverageToolUnavailable(
                    "Go Stage1 exceeds the copy byte bound"
                )
    return {"members": members, "bytes": total_bytes}


def _go_source_hashes(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for directory, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False
    ):
        dirnames[:] = sorted(
            name for name in dirnames if name not in _SOURCE_EXCLUDED_DIRS
        )
        for name in sorted(filenames):
            if not name.endswith(".go"):
                continue
            path = Path(directory) / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise CoverageToolUnavailable(
                    "Go source manifest encountered an unsafe source entry"
                )
            relative = path.relative_to(root).as_posix()
            try:
                result[relative] = _sha256_file(path)
            except OSError as exc:
                raise CoverageToolUnavailable(
                    "Go source manifest contains an unreadable source"
                ) from exc
    return result


def _parse_module_file(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CoverageToolUnavailable("Go module file is unreadable") from exc
    if len(text.encode("utf-8")) > 1024 * 1024:
        raise CoverageToolUnavailable("Go module file is oversized")
    for line in text.splitlines():
        try:
            tokens = shlex.split(line, comments=True, posix=True)
        except ValueError as exc:
            raise CoverageToolUnavailable("Go module directive is malformed") from exc
        if not tokens:
            continue
        if tokens[0] != "module":
            continue
        if (
            len(tokens) != 2
            or not _MODULE_PATH.fullmatch(tokens[1])
            or tokens[1] in {".", ".."}
        ):
            raise CoverageToolUnavailable("Go module path is unsupported")
        return tokens[1]
    raise CoverageToolUnavailable("go.mod lacks one module directive")


def _discover_modules(workspace: Path) -> tuple[GoModule, ...]:
    modules: list[GoModule] = []
    for directory, dirnames, filenames in os.walk(
        workspace, topdown=True, followlinks=False
    ):
        dirnames[:] = sorted(
            name for name in dirnames if name not in _SOURCE_EXCLUDED_DIRS
        )
        if "go.mod" not in filenames:
            continue
        path = Path(directory) / "go.mod"
        root = path.parent.relative_to(workspace).as_posix()
        modules.append(
            GoModule(
                path=_parse_module_file(path),
                root="." if root == "." else root,
            )
        )
    return tuple(sorted(modules, key=lambda item: (item.root, item.path)))


def _select_module(
    binary: GoBinaryInfo, modules: tuple[GoModule, ...]
) -> GoModule | None:
    if binary.module_path is not None:
        exact = [item for item in modules if item.path == binary.module_path]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise CoverageToolUnavailable(
                "Go main module maps to multiple workspace roots"
            )
    prefix = [
        item
        for item in modules
        if binary.main_path == item.path
        or binary.main_path.startswith(f"{item.path}/")
    ]
    if len(prefix) == 1:
        return prefix[0]
    if len(prefix) > 1:
        prefix.sort(key=lambda item: len(item.path), reverse=True)
        if len(prefix[0].path) > len(prefix[1].path):
            return prefix[0]
        raise CoverageToolUnavailable("Go main package maps ambiguously to modules")
    if len(modules) == 1:
        return modules[0]
    if modules:
        raise CoverageToolUnavailable(
            "cannot identify one main module for native Go coverage"
        )
    return None


def _module_source_files(
    source_hashes: Mapping[str, str],
    *,
    selected_module: GoModule | None,
    all_modules: tuple[GoModule, ...],
) -> tuple[str, ...]:
    selected_root = (
        PurePosixPath()
        if selected_module is None or selected_module.root == "."
        else PurePosixPath(selected_module.root)
    )
    other_roots = {
        PurePosixPath(item.root)
        for item in all_modules
        if selected_module is not None and item != selected_module
    }
    selected: list[str] = []
    for relative in sorted(source_hashes):
        path = PurePosixPath(relative)
        if path.name.endswith("_test.go"):
            continue
        if selected_module is not None:
            try:
                module_relative = path.relative_to(selected_root)
            except ValueError:
                continue
            if any(
                path == root or root in path.parents
                for root in other_roots
                if str(root) != "."
            ):
                continue
            if any(part in _SOURCE_EXCLUDED_DIRS for part in module_relative.parts):
                continue
        elif any(part in _SOURCE_EXCLUDED_DIRS for part in path.parts):
            continue
        selected.append(relative)
    if not selected:
        raise CoverageToolUnavailable(
            "Go main module has no admissible production source"
        )
    return tuple(selected)


def _coverage_package_pattern(
    binary: GoBinaryInfo, selected_module: GoModule | None
) -> str | None:
    """Return a coverpkg pattern compatible with the canonical build shape.

    ``go build main.go`` records the package as ``command-line-arguments``.
    A module-qualified pattern then matches nothing and Go silently emits an
    uninstrumented binary.  The local ``./...`` pattern is the documented
    equivalent for that shape and still scopes instrumentation to the copied
    module workspace.
    """

    if selected_module is None:
        return None
    if binary.main_path == "command-line-arguments":
        return "./..."
    return f"{selected_module.path}/..."


def _container_base(
    *,
    name: str,
    task_image_id: str,
    limits: GoCoverageLimits,
) -> list[str]:
    return [
        "run",
        "--rm",
        "--name",
        name,
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--cpus",
        str(limits.container_cpus),
        "--memory",
        limits.container_memory,
        "--memory-swap",
        limits.container_memory,
        "--pids-limit",
        str(limits.container_pids),
        "--label",
        "pb.testability.managed=true",
        "--label",
        "pb.testability.protocol=coverage-only",
        "--label",
        "pb.testability.role=go-coverage",
        task_image_id,
    ]


def _remove_container(
    docker_executable: str, name: str
) -> None:
    subprocess.run(
        [docker_executable, "rm", "-f", name],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=20,
        check=False,
    )


def _run_docker(
    args: list[str],
    *,
    docker_executable: str,
    name: str,
    timeout: float,
    error: str,
    stdout: int | None = subprocess.PIPE,
) -> subprocess.CompletedProcess[bytes]:
    try:
        completed = subprocess.run(
            [docker_executable, *args],
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        _remove_container(docker_executable, name)
        raise CoverageCollectorFailure(f"{error}: timeout") from exc
    if completed.returncode != 0:
        _remove_container(docker_executable, name)
        detail = completed.stderr[-8192:].decode("utf-8", errors="replace")
        raise CoverageCollectorFailure(
            f"{error}: container exit {completed.returncode}: {detail}"
        )
    return completed


def _parse_binary_info(output: bytes) -> GoBinaryInfo:
    try:
        text = output.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CoverageToolUnavailable("Go build info is not UTF-8") from exc
    version_match = _GO_VERSION.search(text)
    if version_match is None:
        raise CoverageToolUnavailable("candidate has no Go build version")
    version = version_match.group(0)
    if (int(version_match.group("major")), int(version_match.group("minor"))) < (
        1,
        20,
    ):
        raise CoverageToolUnavailable("Go native covdata requires Go 1.20+")
    main_path: str | None = None
    module_path: str | None = None
    settings: list[tuple[str, str]] = []
    for line in text.splitlines()[1:]:
        fields = line.strip().split("\t")
        if len(fields) >= 2 and fields[0] == "path":
            main_path = fields[1]
        elif len(fields) >= 2 and fields[0] == "mod":
            module_path = fields[1]
        elif len(fields) >= 3 and fields[0] == "build":
            settings.append((fields[1], fields[2]))
        elif len(fields) >= 2 and fields[0] == "build" and "=" in fields[1]:
            key, value = fields[1].split("=", 1)
            settings.append((key, value))
    if not main_path or not _MODULE_PATH.fullmatch(main_path):
        raise CoverageToolUnavailable("candidate has no supported Go main path")
    if module_path is not None and not _MODULE_PATH.fullmatch(module_path):
        raise CoverageToolUnavailable("candidate has an unsupported Go module path")
    return GoBinaryInfo(
        go_version=version,
        main_path=main_path,
        module_path=module_path,
        build_settings=tuple(settings),
    )


def _inspect_go_binary(
    binary: Path,
    *,
    task_image_id: str,
    docker_executable: str,
    limits: GoCoverageLimits,
) -> GoBinaryInfo:
    name = f"pbts-go-info-{uuid.uuid4().hex}"
    args = _container_base(
        name=name, task_image_id=task_image_id, limits=limits
    )
    image_index = args.index(task_image_id)
    args[image_index:image_index] = [
        "--mount",
        f"type=bind,src={_safe_bind_source(binary)},dst=/candidate,readonly",
        "--entrypoint",
        "go",
    ]
    args.extend(["version", "-m", "/candidate"])
    try:
        completed = _run_docker(
            args,
            docker_executable=docker_executable,
            name=name,
            timeout=30,
            error="Go binary inspection failed",
        )
    except CoverageCollectorFailure as exc:
        raise CoverageToolUnavailable(str(exc)) from exc
    return _parse_binary_info(completed.stdout)


def _run_build_container(
    workspace: Path,
    *,
    task_image_id: str,
    goflags: str,
    docker_executable: str,
    limits: GoCoverageLimits,
) -> None:
    name = f"pbts-go-build-{uuid.uuid4().hex}"
    args = _container_base(
        name=name, task_image_id=task_image_id, limits=limits
    )
    image_index = args.index(task_image_id)
    args[image_index:image_index] = [
        "--mount",
        f"type=bind,src={_safe_bind_source(workspace)},dst=/workspace",
        "--tmpfs",
        f"/tmp:rw,exec,nosuid,nodev,size={limits.tmpfs_bytes}",
        "--workdir",
        "/workspace",
        "--env",
        "HOME=/tmp",
        "--env",
        "TMPDIR=/tmp",
        "--env",
        "GOCACHE=/tmp/pb-gocache",
        "--env",
        "GOENV=off",
        "--env",
        "GOTOOLCHAIN=local",
        "--env",
        f"GOMAXPROCS={limits.go_parallelism}",
        "--env",
        f"GOFLAGS={goflags}",
        "--entrypoint",
        "/bin/sh",
    ]
    args.extend(
        [
            "-c",
            (
                "set +e; "
                "/bin/bash /workspace/compile.sh "
                ">/tmp/pb-build.stdout 2>/tmp/pb-build.stderr; "
                "rc=$?; "
                "tail -c 32768 /tmp/pb-build.stdout 2>/dev/null; "
                "tail -c 32768 /tmp/pb-build.stderr 2>/dev/null >&2; "
                'exit "$rc"'
            ),
        ]
    )
    _run_docker(
        args,
        docker_executable=docker_executable,
        name=name,
        timeout=limits.build_timeout_seconds,
        error="instrumented Go build failed",
    )


def _verify_instrumented_marker(
    binary: Path,
    *,
    task_image_id: str,
    docker_executable: str,
    limits: GoCoverageLimits,
) -> None:
    name = f"pbts-go-marker-{uuid.uuid4().hex}"
    args = _container_base(
        name=name, task_image_id=task_image_id, limits=limits
    )
    image_index = args.index(task_image_id)
    args[image_index:image_index] = [
        "--mount",
        f"type=bind,src={_safe_bind_source(binary)},dst=/candidate,readonly",
        "--entrypoint",
        "/bin/sh",
    ]
    args.extend(
        [
            "-c",
            f"go tool nm /candidate | grep -Eq '{_COVERAGE_MARKER}'",
        ]
    )
    try:
        _run_docker(
            args,
            docker_executable=docker_executable,
            name=name,
            timeout=30,
            error="Go coverage marker verification failed",
            stdout=subprocess.DEVNULL,
        )
    except CoverageCollectorFailure as exc:
        raise CoverageToolUnavailable(
            "compile.sh did not produce a verifiably instrumented Go executable"
        ) from exc


def _binary_compatibility(
    canonical: GoBinaryInfo, instrumented: GoBinaryInfo
) -> None:
    if (
        canonical.main_path != instrumented.main_path
        or canonical.module_path != instrumented.module_path
    ):
        raise CoverageToolUnavailable(
            "instrumented Go build changed the main package identity"
        )
    selected_settings = {
        "GOARCH",
        "GOOS",
        "-buildmode",
        "-compiler",
    }
    canonical_settings = {
        key: value
        for key, value in canonical.build_settings
        if key in selected_settings
    }
    instrumented_settings = {
        key: value
        for key, value in instrumented.build_settings
        if key in selected_settings
    }
    if canonical_settings != instrumented_settings:
        raise CoverageToolUnavailable(
            "instrumented Go build changed platform/compiler settings"
        )


def _source_manifest_sha256(
    hashes: Mapping[str, str],
    *,
    source_files: tuple[str, ...],
    module: GoModule | None,
) -> str:
    return canonical_json_sha256(
        {
            "schema_version": GO_SOURCE_MANIFEST_SCHEMA,
            "module_path": module.path if module else None,
            "module_root": module.root if module else None,
            "files": {
                relative: hashes[relative]
                for relative in source_files
            },
        }
    )


@contextmanager
def build_go_coverage_candidate(
    *,
    canonical_stage1_path: Path | str,
    task_image_id: str,
    expected_stage1_identity: Mapping[str, Any] | None = None,
    runtime_parent: Path | str | None = None,
    docker_executable: str = "docker",
    limits: GoCoverageLimits = GoCoverageLimits(),
) -> Iterator[GoCoverageBuild]:
    """Build a temporary, verified Go coverage executable.

    The yielded path remains valid only inside the context.  No write is ever
    made below ``canonical_stage1_path``.
    """

    image_id = _validate_image_id(task_image_id)
    parent = Path(runtime_parent or PROJECT_RUNTIME_PARENT / "go-native")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent.chmod(0o700)
    root = Path(tempfile.mkdtemp(prefix="pbts-go-", dir=parent))
    workspace = root / "workspace"
    workspace.mkdir(mode=0o700)
    reference: Stage1Reference | None = None
    try:
        reference = Stage1Reference(
            canonical_stage1_path,
            executable_sha256_provider=lambda: docker_executable_sha256(
                canonical_stage1_path,
                image_id,
                docker_executable=docker_executable,
            ),
        )
        identity = reference.identity.to_dict()
        if (
            expected_stage1_identity is not None
            and dict(expected_stage1_identity) != identity
        ):
            raise CoverageCollectorFailure(
                "Stage1 identity differs from the prepared coverage identity"
            )
        canonical_binary = reference.canonical_path / "executable"
        canonical_info = _inspect_go_binary(
            canonical_binary,
            task_image_id=image_id,
            docker_executable=docker_executable,
            limits=limits,
        )
        copied = _bounded_copy_stage1(
            reference.canonical_path, workspace, limits=limits
        )
        if not reference.verify_identity(full_tree=True):
            raise CoverageCollectorFailure(
                "canonical Stage1 changed during Go build materialisation"
            )
        compile_script = workspace / "compile.sh"
        if (
            not compile_script.is_file()
            or compile_script.is_symlink()
        ):
            raise CoverageToolUnavailable(
                "native Go coverage requires a regular compile.sh"
            )
        source_hashes = _go_source_hashes(workspace)
        modules = _discover_modules(workspace)
        selected_module = _select_module(canonical_info, modules)
        source_files = _module_source_files(
            source_hashes,
            selected_module=selected_module,
            all_modules=modules,
        )
        source_manifest_sha256 = _source_manifest_sha256(
            source_hashes,
            source_files=source_files,
            module=selected_module,
        )
        goflags = (
            f"-p={limits.go_parallelism} -cover -covermode=count"
        )
        coverpkg = _coverage_package_pattern(canonical_info, selected_module)
        if coverpkg is not None:
            goflags += f" -coverpkg={coverpkg}"
        _run_build_container(
            workspace,
            task_image_id=image_id,
            goflags=goflags,
            docker_executable=docker_executable,
            limits=limits,
        )
        if _go_source_hashes(workspace) != source_hashes:
            raise CoverageToolUnavailable(
                "compile.sh changed Go production source during rebuild"
            )
        instrumented = workspace / "executable"
        try:
            info = instrumented.lstat()
        except OSError as exc:
            raise CoverageToolUnavailable(
                "compile.sh did not create an executable"
            ) from exc
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or not stat.S_IMODE(info.st_mode) & 0o111
        ):
            raise CoverageToolUnavailable(
                "compile.sh did not create a regular executable"
            )
        instrumented_sha256 = _sha256_file(instrumented)
        if instrumented_sha256 == identity["executable_sha256"]:
            raise CoverageToolUnavailable(
                "compile.sh ignored coverage instrumentation flags"
            )
        instrumented_info = _inspect_go_binary(
            instrumented,
            task_image_id=image_id,
            docker_executable=docker_executable,
            limits=limits,
        )
        _binary_compatibility(canonical_info, instrumented_info)
        _verify_instrumented_marker(
            instrumented,
            task_image_id=image_id,
            docker_executable=docker_executable,
            limits=limits,
        )
        if not reference.verify_identity(full_tree=True):
            raise CoverageCollectorFailure(
                "canonical Stage1 changed during instrumented Go build"
            )
        receipt: dict[str, Any] = {
            "schema_version": GO_BUILD_RECEIPT_SCHEMA,
            "task_image_id": image_id,
            "stage1_tree_sha256": identity["tree_sha256"],
            "canonical_executable_sha256": identity["executable_sha256"],
            "instrumented_executable_sha256": instrumented_sha256,
            "go_version": instrumented_info.go_version,
            "main_path": instrumented_info.main_path,
            "module_path": selected_module.path if selected_module else None,
            "module_root": selected_module.root if selected_module else None,
            "goflags": goflags,
            "copy": copied,
            "source_file_count": len(source_files),
            "source_manifest_sha256": source_manifest_sha256,
            "validation": {
                "canonical_stage1_read_only": True,
                "new_executable": True,
                "coverage_marker": True,
                "main_package_identity_preserved": True,
                "go_sources_unchanged": True,
            },
        }
        yield GoCoverageBuild(
            runtime_root=root,
            instrumented_executable=instrumented,
            instrumented_executable_sha256=instrumented_sha256,
            task_image_id=image_id,
            source_files=source_files,
            source_manifest_sha256=source_manifest_sha256,
            module_path=selected_module.path if selected_module else None,
            module_root=selected_module.root if selected_module else None,
            go_version=instrumented_info.go_version,
            build_receipt=receipt,
        )
    finally:
        if reference is not None:
            reference.close()
        _force_remove_tree(root)
        if runtime_parent is None:
            try:
                parent.rmdir()
            except OSError:
                pass


def _safe_relative_path(value: str) -> str:
    if not value or "\\" in value or "\x00" in value:
        raise CoverageCollectorFailure("Go profile path is unsafe")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise CoverageCollectorFailure("Go profile path is unsafe")
    if path.as_posix() != value:
        raise CoverageCollectorFailure("Go profile path is not canonical")
    return path.as_posix()


def normalize_go_profile_path(
    profile_path: str,
    *,
    module_path: str | None,
    module_root: str | None,
    source_files: tuple[str, ...] | list[str],
) -> str:
    """Map one native Go profile filename to one exact Stage1 source path."""

    allowed = frozenset(_safe_relative_path(str(item)) for item in source_files)
    if not isinstance(profile_path, str):
        raise CoverageCollectorFailure("Go profile path is not text")
    if profile_path.startswith("/workspace/"):
        candidate = _safe_relative_path(profile_path[len("/workspace/") :])
    elif module_path is not None and profile_path.startswith(f"{module_path}/"):
        remainder = _safe_relative_path(profile_path[len(module_path) + 1 :])
        root = "" if module_root in {None, "."} else _safe_relative_path(module_root)
        candidate = (
            PurePosixPath(root, remainder).as_posix() if root else remainder
        )
    elif profile_path.startswith("command-line-arguments/"):
        remainder = _safe_relative_path(
            profile_path[len("command-line-arguments/") :]
        )
        candidates = [remainder]
        if module_root not in {None, "."}:
            candidates.append(
                PurePosixPath(_safe_relative_path(module_root), remainder).as_posix()
            )
        matching = sorted(set(candidates) & allowed)
        if len(matching) != 1:
            raise CoverageCollectorFailure(
                "Go command-line source path cannot be mapped exactly"
            )
        candidate = matching[0]
    else:
        candidate = _safe_relative_path(profile_path)
    if candidate not in allowed:
        raise CoverageCollectorFailure(
            f"Go profile source is outside the frozen production scope: {profile_path}"
        )
    return candidate


def _parse_coverprofile(
    text: str,
    *,
    build: GoCoverageBuild,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "mode: count":
        raise CoverageCollectorFailure(
            "Go coverprofile must use the frozen count mode"
        )
    blocks: dict[tuple[str, int, int, int, int], tuple[int, bool]] = {}
    profile_files: set[str] = set()
    for raw_line in lines[1:]:
        line = raw_line.strip()
        if not line:
            continue
        match = _PROFILE_LINE.fullmatch(line)
        if match is None:
            raise CoverageCollectorFailure("Go coverprofile contains a malformed line")
        source = normalize_go_profile_path(
            match.group("file"),
            module_path=build.module_path,
            module_root=build.module_root,
            source_files=build.source_files,
        )
        numeric = {
            key: int(match.group(key))
            for key in (
                "start_line",
                "start_col",
                "end_line",
                "end_col",
                "statements",
                "count",
            )
        }
        if (
            numeric["start_line"] < 1
            or numeric["start_col"] < 1
            or numeric["end_line"] < numeric["start_line"]
            or numeric["end_col"] < 1
            or numeric["statements"] > 2**63 - 1
            or numeric["count"] > 2**63 - 1
            or (
                numeric["end_line"] == numeric["start_line"]
                and (
                    numeric["end_col"] < numeric["start_col"]
                    or (
                        numeric["end_col"] == numeric["start_col"]
                        and numeric["statements"] > 0
                    )
                )
            )
        ):
            raise CoverageCollectorFailure(
                "Go coverprofile contains invalid coordinates or counts"
            )
        if numeric["statements"] == 0:
            continue
        key = (
            source,
            numeric["start_line"],
            numeric["start_col"],
            numeric["end_line"],
            numeric["end_col"],
        )
        existing = blocks.get(key)
        covered = numeric["count"] > 0
        if existing is not None and existing[0] != numeric["statements"]:
            raise CoverageCollectorFailure(
                "Go coverprofile repeats a block with a conflicting statement count"
            )
        blocks[key] = (
            numeric["statements"],
            covered or (existing[1] if existing else False),
        )
        profile_files.add(source)
    total = sum(statements for statements, _covered in blocks.values())
    covered = sum(
        statements
        for statements, is_covered in blocks.values()
        if is_covered
    )
    if total < 1:
        raise CoverageCollectorFailure("Go coverprofile has no production statements")
    return {"statement": make_dimension(covered, total)}, tuple(
        sorted(profile_files)
    )


def _snapshot_covdata(
    source: Path,
    destination: Path,
    *,
    limits: GoCoverageLimits,
) -> dict[str, Any]:
    info = source.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise CoverageCollectorFailure("Go covdata root must be a real directory")
    destination.mkdir(mode=0o700)
    entries = sorted(source.iterdir(), key=lambda item: item.name)
    if len(entries) > limits.max_covdata_files:
        raise CoverageCollectorFailure("Go covdata exceeds the file-count bound")
    total_bytes = 0
    meta = 0
    counters = 0
    hashes: dict[str, str] = {}
    for path in entries:
        item = path.lstat()
        if (
            stat.S_ISLNK(item.st_mode)
            or not stat.S_ISREG(item.st_mode)
            or not (
                _COVMETA_NAME.fullmatch(path.name)
                or _COVCOUNTER_NAME.fullmatch(path.name)
            )
        ):
            raise CoverageCollectorFailure(
                "Go covdata contains an unsafe or unexpected entry"
            )
        copied = _bounded_copy_regular(
            path,
            destination / path.name,
            maximum_bytes=limits.max_covdata_file_bytes,
        )
        total_bytes += copied
        if total_bytes > limits.max_covdata_total_bytes:
            raise CoverageCollectorFailure("Go covdata exceeds the byte bound")
        hashes[path.name] = _sha256_file(destination / path.name)
        if _COVMETA_NAME.fullmatch(path.name):
            meta += 1
        else:
            counters += 1
    if meta != 1 or counters < 1:
        raise CoverageCollectorFailure(
            "Go covdata requires exactly one metadata file and at least one counter"
        )
    return {
        "file_count": len(entries),
        "counter_file_count": counters,
        "total_bytes": total_bytes,
        "tree_sha256": canonical_json_sha256(hashes),
    }


def _run_finalize_container(
    snapshot: Path,
    report_dir: Path,
    *,
    build: GoCoverageBuild,
    docker_executable: str,
    limits: GoCoverageLimits,
) -> None:
    name = f"pbts-go-finalize-{uuid.uuid4().hex}"
    args = _container_base(
        name=name,
        task_image_id=build.task_image_id,
        limits=limits,
    )
    image_index = args.index(build.task_image_id)
    args[image_index:image_index] = [
        "--mount",
        f"type=bind,src={_safe_bind_source(snapshot)},dst=/pb_covdata,readonly",
        "--mount",
        f"type=bind,src={_safe_bind_source(report_dir)},dst=/pb_report",
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,size={min(limits.tmpfs_bytes, 64 * 1024 * 1024)}",
        "--entrypoint",
        "go",
    ]
    args.extend(
        [
            "tool",
            "covdata",
            "textfmt",
            "-i=/pb_covdata",
            "-o=/pb_report/coverage.out",
        ]
    )
    _run_docker(
        args,
        docker_executable=docker_executable,
        name=name,
        timeout=limits.finalize_timeout_seconds,
        error="Go covdata finalisation failed",
    )


def finalize_go_coverage(
    *,
    build: GoCoverageBuild,
    raw_covdata_dir: Path | str,
    workload_sha256: str,
    docker_executable: str = "docker",
    limits: GoCoverageLimits = GoCoverageLimits(),
) -> dict[str, Any]:
    """Freeze native covdata and return one normalized coverage artifact."""

    if (
        not isinstance(workload_sha256, str)
        or not _SHA256.fullmatch(workload_sha256)
    ):
        raise CoverageCollectorFailure("workload_sha256 is invalid")
    if (
        not build.runtime_root.is_dir()
        or not build.instrumented_executable.is_file()
        or _sha256_file(build.instrumented_executable)
        != build.instrumented_executable_sha256
    ):
        raise CoverageCollectorFailure("Go coverage build artifact is unavailable")
    source = Path(raw_covdata_dir).expanduser().absolute()
    if not source.exists():
        raise CoverageCollectorFailure("Go covdata root is unavailable")
    finalize_root = build.runtime_root / f"finalize-{uuid.uuid4().hex}"
    snapshot = finalize_root / "covdata"
    report_dir = finalize_root / "report"
    finalize_root.mkdir(mode=0o700)
    report_dir.mkdir(mode=0o700)
    try:
        snapshot_receipt = _snapshot_covdata(
            source, snapshot, limits=limits
        )
        _run_finalize_container(
            snapshot,
            report_dir,
            build=build,
            docker_executable=docker_executable,
            limits=limits,
        )
        report = report_dir / "coverage.out"
        try:
            info = report.lstat()
        except OSError as exc:
            raise CoverageCollectorFailure(
                "Go finalizer did not create a coverprofile"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise CoverageCollectorFailure(
                "Go finalizer did not create a regular coverprofile"
            )
        if info.st_size > limits.max_coverprofile_bytes:
            raise CoverageCollectorFailure("Go coverprofile exceeds the byte bound")
        try:
            text = report.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CoverageCollectorFailure("Go coverprofile is unreadable") from exc
        dimensions, profile_files = _parse_coverprofile(text, build=build)
        return build_coverage_artifact(
            language=GO_LANGUAGE,
            adapter=GO_ADAPTER,
            tool="go tool covdata",
            tool_version=build.go_version,
            dimensions=dimensions,
            workload_sha256=workload_sha256,
            source_scope={
                "kind": "instrumented_build_target_production_source",
                "selection_rule": "go_coverpkg_blocks_linked_into_build_target",
                "source_manifest_sha256": build.source_manifest_sha256,
                "eligible_source_files": list(build.source_files),
                "denominator_source_files": list(profile_files),
            },
            metadata={
                "collector": GO_COLLECTOR_NAME,
                "task_image_id": build.task_image_id,
                "instrumented_artifact_sha256": (
                    build.instrumented_executable_sha256
                ),
                "build_receipt_sha256": canonical_json_sha256(
                    build.build_receipt
                ),
                "covdata_snapshot": snapshot_receipt,
                "native_report_sha256": hashlib.sha256(
                    text.encode("utf-8")
                ).hexdigest(),
            },
        )
    finally:
        _force_remove_tree(finalize_root)


__all__ = [
    "GO_ADAPTER",
    "GO_BUILD_RECEIPT_SCHEMA",
    "GO_COLLECTOR_NAME",
    "GO_LANGUAGE",
    "GO_SOURCE_MANIFEST_SCHEMA",
    "GoCoverageBuild",
    "GoCoverageLimits",
    "build_go_coverage_candidate",
    "finalize_go_coverage",
    "normalize_go_profile_path",
]
