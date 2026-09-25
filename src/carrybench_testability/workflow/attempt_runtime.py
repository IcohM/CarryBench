"""Attempt-scoped Docker runtime for metered, source-blind Stage2 testing."""

from __future__ import annotations

import array
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from .execution_meter import (
    FAILURE_ATTRIBUTION_POLICY,
    FIXED_CANDIDATE_ENV,
    FORWARDED_ENV_NAMES,
    MAX_PACKET_BYTES,
    READY_SCHEMA_VERSION,
    WORKSPACE_LEASE_POSTFLIGHT,
    WORKSPACE_LEASE_PREFLIGHT,
    verify_ledger_seal,
)
from .coverage_runtime_policy import (
    execution_limits,
    executor_security,
    harness_execution_limits,
    stage2_limits,
)
from .resource_cleanup import (
    MANAGED_DOCKER_PROTOCOLS,
    owner_is_live as _owner_is_live,
    owner_token as _owner_token,
    reap_managed_docker_resources,
)
from .resource_pool import AttemptResourcePool, GLOBAL_RESOURCE_POOL
from .stage1_reference import Stage1Reference
from .submission_store import SubmissionStore


RUNTIME_SCHEMA = "pb-testability-attempt-runtime-v4"
MANAGED_PROTOCOLS = MANAGED_DOCKER_PROTOCOLS
CLEANUP_SCHEMA = "pb-testability-cleanup-receipt-v2"
ORPHAN_CLEANUP_SCHEMA = "pb-testability-orphan-cleanup-v1"
RUNTIME_DIRECTORY_SCHEMA = "pb-testability-runtime-directory-v1"
EXECUTABLE_MATERIALIZATION_SCHEMA = (
    "pb-testability-candidate-executable-materialization-v1"
)
STAGE1_PERMISSION_VIEW_SCHEMA = "pb-testability-stage1-permission-view-v1"
RUNNER_FILESYSTEM_BOUNDARY_SCHEMA = "pb-testability-runner-filesystem-boundary-v1"
MANAGED_LABEL = "pb.testability.managed=true"
PROJECT_RUNTIME_PARENT = Path(__file__).resolve().parents[1] / ".runtime"
FIXTURE_ROOT = "/tmp/pb-probe"
RUNNER_LAUNCHER_PATH = "/workspace/.pb_harness_runner.py"
CONTAINER_USER = "1000:65532"
RUNNER_UID = 1000
RUNNER_GID = 1000
EXECUTOR_CONTROL_USER = "0:0"
CANDIDATE_UID = 65532
CANDIDATE_GID = 65532
EXECUTOR_CAPABILITIES = (
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "KILL",
    "SETGID",
    "SETPCAP",
    "SETUID",
)
DOCKER_INTEGRATION_STATUS = "integration_unverified"
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
RUNTIME_DIRECTORY_NAME = re.compile(r"^pbts-(?:runtime-)?[0-9a-f]{32}$")
MAX_PERMISSION_VIEW_MOUNTS = 1_024


class AttemptRuntimeError(RuntimeError):
    """The trusted execution runtime failed or violated its lifecycle."""


class HarnessExecutionError(AttemptRuntimeError):
    """A sealed/current agent harness failed under a valid sandbox."""


def _atomic_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _remove_runtime_directory(root: Path) -> None:
    """Remove an evaluator-owned runtime tree containing read-only harnesses."""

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
            except FileNotFoundError:
                pass
        for name in dirnames:
            path = parent / name
            try:
                if not path.is_symlink():
                    path.chmod(0o700)
            except FileNotFoundError:
                pass
        try:
            parent.chmod(0o700)
        except FileNotFoundError:
            pass
    shutil.rmtree(root)


def _container_path(value: str) -> str:
    if "," in value or "\n" in value or "\r" in value:
        raise AttemptRuntimeError("Docker bind source contains an unsupported character")
    return value


def _safe_relative(value: str, label: str) -> str:
    path = PurePosixPath(value)
    if (
        not isinstance(value, str)
        or not value
        or path.is_absolute()
        or path == PurePosixPath(".")
        or path.as_posix() != value
        or ".." in path.parts
        or "\\" in value
        or "\x00" in value
    ):
        raise AttemptRuntimeError(f"{label} must be a safe relative POSIX path")
    return value


def _decode_input(value: str, encoding: str) -> bytes:
    if encoding == "utf-8":
        return value.encode("utf-8")
    if encoding == "base64":
        try:
            return base64.b64decode(value, validate=True)
        except ValueError as exc:
            raise AttemptRuntimeError("stdin is not valid base64") from exc
    raise AttemptRuntimeError("stdin_encoding must be utf-8 or base64")


def _stream_value(data: bytes, *, truncated: bool) -> dict[str, Any]:
    try:
        value = data.decode("utf-8")
        encoding = "utf-8"
    except UnicodeDecodeError:
        value = base64.b64encode(data).decode("ascii")
        encoding = "base64"
    return {"encoding": encoding, "data": value, "truncated": truncated}


def _snapshot_changes(
    before: Mapping[str, Any], after: Mapping[str, Any]
) -> list[dict[str, Any]]:
    old = {str(item["path"]): item for item in before.get("entries", [])}
    new = {str(item["path"]): item for item in after.get("entries", [])}
    changes: list[dict[str, Any]] = []
    for path in sorted(set(old) | set(new)):
        if path not in old:
            changes.append({"path": path, "change": "created", "after": new[path]})
        elif path not in new:
            changes.append({"path": path, "change": "deleted", "before": old[path]})
        elif old[path] != new[path]:
            changes.append(
                {"path": path, "change": "modified", "before": old[path], "after": new[path]}
            )
    return changes


class _BoundedPipeReader:
    def __init__(self, descriptor: int, limit: int) -> None:
        self.descriptor = descriptor
        self.limit = limit
        self.data = bytearray()
        self.total = 0
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        try:
            while True:
                chunk = os.read(self.descriptor, 64 * 1024)
                if not chunk:
                    break
                self.total += len(chunk)
                if len(self.data) < self.limit:
                    self.data.extend(chunk[: self.limit - len(self.data)])
        finally:
            os.close(self.descriptor)

    def start(self) -> None:
        self.thread.start()

    def finish(self) -> tuple[bytes, bool]:
        self.thread.join(timeout=10)
        if self.thread.is_alive():
            raise AttemptRuntimeError("candidate output pipe did not close")
        return bytes(self.data), self.total > self.limit


class AttemptRuntime:
    """Own every transient and persistent execution artifact for one attempt."""

    def __init__(
        self,
        *,
        stage1_reference: Stage1Reference,
        stage1_id: str,
        task_image_id: str,
        runner_image_id: str | None = None,
        support_bundle: Path | str,
        support_files: tuple[str, ...] | list[str],
        result_file: str,
        candidate_limit: int,
        attempt_dir: Path | str,
        phase: str,
        harness_mode: str = "observer",
        instrumented_candidate: Path | str | None = None,
        instrumented_executable_sha256: str | None = None,
        coverage_output_dir: Path | str | None = None,
        coverage_support_dir: Path | str | None = None,
        trusted_candidate_env: Mapping[str, str] | None = None,
        docker_executable: str = "docker",
        resource_pool: AttemptResourcePool = GLOBAL_RESOURCE_POOL,
        harness_timeout_seconds: float | None = None,
        runtime_parent: Path | str | None = None,
    ) -> None:
        if phase not in {"authoring", "measurement", "replay"}:
            raise ValueError("phase must be authoring, measurement, or replay")
        if harness_mode not in {"observer", "coverage"}:
            raise ValueError("harness_mode must be observer or coverage")
        if not IMAGE_ID.fullmatch(task_image_id):
            raise ValueError("task_image_id must be an immutable Docker sha256 ID")
        if runner_image_id is not None and not IMAGE_ID.fullmatch(runner_image_id):
            raise ValueError("runner_image_id must be an immutable Docker sha256 ID")
        if isinstance(candidate_limit, bool) or not isinstance(candidate_limit, int) or candidate_limit < 1:
            raise ValueError("candidate_limit must be a positive integer")
        if not stage1_id:
            raise ValueError("stage1_id must be non-empty")
        if os.getuid() == CANDIDATE_UID:
            raise ValueError("host orchestrator UID conflicts with candidate sandbox UID")
        if os.getgid() == CANDIDATE_GID:
            raise ValueError("host orchestrator GID conflicts with candidate sandbox GID")
        self.stage1_reference = stage1_reference
        self.stage1_id = stage1_id
        self.task_image_id = task_image_id
        self.runner_image_id = runner_image_id or task_image_id
        self.support_bundle = Path(support_bundle).expanduser().resolve(strict=True)
        if not self.support_bundle.is_dir():
            raise ValueError("support_bundle must be a directory")
        self.support_files = tuple(_safe_relative(str(item), "support file") for item in support_files)
        self.result_file = _safe_relative(result_file, "result_file")
        self.candidate_limit = candidate_limit
        self._candidate_authorization_limit = candidate_limit
        self.attempt_dir = Path(attempt_dir).expanduser().absolute()
        # Docker bind sources must be daemon-visible, while AF_UNIX clients
        # also impose a short path limit.  Keep all ephemeral attempt roots in
        # one project-owned directory instead of nesting them below long run
        # and task identifiers.  Tests may supply an isolated parent.
        self._runtime_parent = (
            Path(runtime_parent).expanduser().absolute()
            if runtime_parent is not None
            else PROJECT_RUNTIME_PARENT
        )
        self.phase = phase
        self.harness_mode = harness_mode
        if phase == "replay":
            # Compatibility for the retired observer entrypoint.  Coverage
            # authoring/measurement never imports the observer protocol.
            from .protocol import replay_limits

            self._harness_execution_limits = replay_limits()
        else:
            self._harness_execution_limits = harness_execution_limits()
        instrumentation_values = (
            instrumented_candidate,
            instrumented_executable_sha256,
            coverage_output_dir,
            trusted_candidate_env,
        )
        if any(value is not None for value in instrumentation_values):
            if harness_mode != "coverage":
                raise ValueError(
                    "candidate instrumentation requires harness_mode=coverage"
                )
            if any(value is None for value in instrumentation_values):
                raise ValueError(
                    "candidate instrumentation requires executable, hash, output, and env"
                )
        elif coverage_support_dir is not None:
            raise ValueError(
                "coverage support requires an instrumented candidate"
            )
        self.instrumented_candidate: Path | None = None
        self.coverage_output_dir: Path | None = None
        self.coverage_support_dir: Path | None = None
        self.trusted_candidate_env = dict(trusted_candidate_env or {})
        self.candidate_executable_sha256 = (
            str(instrumented_executable_sha256)
            if instrumented_executable_sha256 is not None
            else self.stage1_reference.identity.executable_sha256
        )
        if instrumented_candidate is not None:
            candidate_input = Path(instrumented_candidate).expanduser().absolute()
            candidate_input_info = candidate_input.lstat()
            if stat.S_ISLNK(candidate_input_info.st_mode):
                raise ValueError("instrumented candidate must not be a symlink")
            candidate = candidate_input.resolve(strict=True)
            info = candidate.lstat()
            if (
                stat.S_ISLNK(info.st_mode)
                or not stat.S_ISREG(info.st_mode)
                or not (stat.S_IMODE(info.st_mode) & 0o111)
            ):
                raise ValueError("instrumented candidate must be an executable file")
            if candidate == self.stage1_reference.canonical_path or candidate.is_relative_to(
                self.stage1_reference.canonical_path
            ):
                raise ValueError("instrumented candidate must stay outside canonical Stage1")
            if (
                not re.fullmatch(r"[0-9a-f]{64}", self.candidate_executable_sha256)
                or _sha256_file(candidate) != self.candidate_executable_sha256
            ):
                raise ValueError("instrumented candidate hash mismatch")
            output_input = Path(coverage_output_dir).expanduser().absolute()
            output_input_info = output_input.lstat()
            if stat.S_ISLNK(output_input_info.st_mode):
                raise ValueError("coverage output must not be a symlink")
            output = output_input.resolve(strict=True)
            output_info = output.lstat()
            if stat.S_ISLNK(output_info.st_mode) or not stat.S_ISDIR(
                output_info.st_mode
            ):
                raise ValueError("coverage output must be a real directory")
            if any(output.iterdir()):
                raise ValueError("coverage output directory must start empty")
            if self.trusted_candidate_env.get("PB_COVERAGE_OUTPUT_ROOT") != "/pb_coverage":
                raise ValueError("trusted coverage output root is missing")
            self.instrumented_candidate = candidate
            self.coverage_output_dir = output
            if coverage_support_dir is not None:
                support_input = Path(coverage_support_dir).expanduser().absolute()
                support_input_info = support_input.lstat()
                if stat.S_ISLNK(support_input_info.st_mode):
                    raise ValueError("coverage support must not be a symlink")
                support = support_input.resolve(strict=True)
                support_info = support.lstat()
                if stat.S_ISLNK(support_info.st_mode) or not stat.S_ISDIR(
                    support_info.st_mode
                ):
                    raise ValueError("coverage support must be a real directory")
                self.coverage_support_dir = support
        self.docker_executable = docker_executable
        self.resource_pool = resource_pool
        self.harness_timeout_seconds = float(
            harness_timeout_seconds
            if harness_timeout_seconds is not None
            else self._harness_execution_limits["timeout_seconds"]
        )

        self._opaque_id = uuid.uuid4().hex
        self._owner = _owner_token()
        self._executor_name = f"pbts-exec-{self._opaque_id}"
        self._materializer_name = f"pbts-materialize-{self._opaque_id}"
        self._scratch_volume = f"pbts-scratch-{self._opaque_id}"
        self._runtime_root: Path | None = None
        self._socket_dir: Path | None = None
        self._control_dir: Path | None = None
        self._runtime_package: Path | None = None
        self._source_mask_root: Path | None = None
        self._executor_attempted = False
        self._executor_started = False
        self._executor_stopped = False
        self._executor_removed = True
        self._materializer_attempted = False
        self._materializer_removed = True
        self._materialized_candidate_path: Path | None = None
        self._candidate_executable_mount_source: Path | None = None
        self._original_candidate_executable_mount_source: Path | None = None
        self._candidate_workspace_mount_source: Path | None = None
        self._candidate_workspace_additional_mounts: list[tuple[Path, str]] = []
        self._stage1_permission_view_root: Path | None = None
        self._stage1_permission_view: dict[str, Any] = {
            "schema_version": STAGE1_PERMISSION_VIEW_SCHEMA,
            "mode": "pending",
            "source_root_mode_octal": None,
            "normalized_directory_count": 0,
            "additional_readonly_bind_mount_count": 0,
            "regular_file_bytes_copied": 0,
            "source_modified": False,
            "runtime_visibility": "executor_only",
            "cleanup": "synchronous_with_attempt_runtime_root",
        }
        self._candidate_executable_materialization: dict[str, Any] = {
            "schema_version": EXECUTABLE_MATERIALIZATION_SCHEMA,
            "mode": "pending",
            "source_mode_octal": None,
            "source_size_bytes": self.stage1_reference.identity.executable_size,
            "source_sha256": self.stage1_reference.identity.executable_sha256,
            "candidate_uid": CANDIDATE_UID,
            "candidate_gid": CANDIDATE_GID,
            "candidate_readable": None,
            "candidate_executable": None,
            "materialized": False,
            "materialized_mode_octal": None,
            "materialized_size_bytes": None,
            "materialized_sha256": None,
            "temporary_copy_visibility": "not_created",
            "runner_mount": False,
            "source_mount_readonly": True,
            "materializer": {
                "used": False,
                "single_file_source_mount": True,
                "network": "none",
                "rootfs": "read_only",
                "writable_mounts": 0,
                "cap_add": ["DAC_READ_SEARCH"],
                "no_new_privileges_at_source_read": True,
                "output_limit_bytes": self.stage1_reference.identity.executable_size,
            },
        }
        self._volume_created = False
        self._entered = False
        self._closed = False
        self._slot_context: Any = None
        self._runner_names: list[str] = []
        self._removed_runner_names: set[str] = set()
        self._cleanup_errors: list[str] = []
        self._ledger_seal: dict[str, Any] | None = None

        self.attempt_dir.mkdir(parents=True, exist_ok=True)
        self.ledger_path = self.attempt_dir / "ledgers" / f"{phase}.json"
        self.cleanup_receipt_path = self.attempt_dir / f"cleanup_{phase}.json"
        self.orphan_cleanup_path = self.attempt_dir / "orphan_cleanup.json"
        self.diagnostic_result_path = self.attempt_dir / "diagnostic" / self.result_file

    @property
    def _label_args(self) -> list[str]:
        return [
            "--label",
            MANAGED_LABEL,
            "--label",
            f"pb.testability.attempt={self._opaque_id}",
            "--label",
            f"pb.testability.owner={self._owner}",
            "--label",
            f"pb.testability.protocol={RUNTIME_SCHEMA}",
        ]

    def _run_docker(
        self,
        command: list[str],
        *,
        timeout: float = 60,
        input: bytes | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[bytes]:
        with self.resource_pool.docker_slot():
            completed = subprocess.run(
                [self.docker_executable, *command],
                input=input,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        if check and completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", errors="replace").strip()
            raise AttemptRuntimeError(
                f"Docker {' '.join(command[:2])} failed with {completed.returncode}: {detail}"
            )
        return completed

    def _prepare_runtime_package(self) -> None:
        assert self._runtime_root is not None
        destination = self._runtime_root / "runtime" / "carrybench_testability" / "workflow"
        assets = destination / "runtime_assets"
        assets.mkdir(parents=True)
        source = Path(__file__).resolve().parent
        for path in (
            source.parent / "__init__.py",
            source / "__init__.py",
            source / "execution_meter.py",
        ):
            target = (
                destination.parent / "__init__.py"
                if path == source.parent / "__init__.py"
                else destination / path.name
            )
            shutil.copy2(path, target)
        runtime_assets = source / "runtime_assets"
        for name in (
            "__init__.py",
            "candidate_launcher.py",
            "candidate_executor.py",
            "fixture_materializer.py",
            "harness_runner.py",
            "meter_client.py",
        ):
            shutil.copy2(runtime_assets / name, assets / name)
        self._runtime_package = self._runtime_root / "runtime"
        for directory in (
            self._runtime_package,
            *(
                path
                for path in self._runtime_package.rglob("*")
                if path.is_dir()
            ),
        ):
            # The bind mount is read-only in every container.  Keep host-owner
            # write permission only so synchronous cleanup can unlink the
            # transient package without weakening the container view.
            directory.chmod(0o755)
        for path in self._runtime_package.rglob("*"):
            if path.is_file():
                path.chmod(0o555 if path.name == "meter_client.py" else 0o444)
        mask_root = self._runtime_root / "source-masks"
        empty_directory = mask_root / "empty-directory"
        empty_file = mask_root / "empty-file"
        empty_directory.mkdir(parents=True, mode=0o755)
        empty_file.write_bytes(b"")
        empty_file.chmod(0o444)
        self._source_mask_root = mask_root

    @staticmethod
    def _candidate_mode_allows(info: os.stat_result, permission: int) -> bool:
        """Evaluate one access bit for the fixed numeric candidate identity."""

        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid == CANDIDATE_UID:
            bits = (mode >> 6) & 0o7
        elif info.st_gid == CANDIDATE_GID:
            bits = (mode >> 3) & 0o7
        else:
            bits = mode & 0o7
        return bool(bits & permission)

    def _materializer_command(self, *, source: Path, expected_size: int) -> list[str]:
        """Return the fixed, bounded reader for one execute-only file."""

        limits = execution_limits()
        script = "\n".join(
            (
                "import ctypes, os, stat, sys",
                "path = '/stage1-executable'",
                f"expected_size = {expected_size}",
                "libc = ctypes.CDLL(None, use_errno=True)",
                "if libc.prctl(38, 1, 0, 0, 0) != 0: sys.exit(7)",
                "before = os.stat(path, follow_symlinks=False)",
                "if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size: sys.exit(3)",
                "total = 0",
                "with open(path, 'rb', buffering=0) as source:",
                "    while total < expected_size:",
                "        chunk = source.read(min(1048576, expected_size - total))",
                "        if not chunk: sys.exit(4)",
                "        view = memoryview(chunk)",
                "        while view:",
                "            written = os.write(1, view)",
                "            view = view[written:]",
                "        total += len(chunk)",
                "    if source.read(1): sys.exit(5)",
                "after = os.stat(path, follow_symlinks=False)",
                "fields = ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns')",
                "if any(getattr(before, name) != getattr(after, name) for name in fields): sys.exit(6)",
            )
        )
        return [
            "run",
            "--rm",
            "--name",
            self._materializer_name,
            "--pull=never",
            "--network",
            "none",
            "--read-only",
            "--cap-drop=ALL",
            "--cap-add=DAC_READ_SEARCH",
            "--user",
            "0:0",
            "--cpus",
            str(limits["materializer_cpus"]),
            "--memory",
            str(limits["materializer_memory"]),
            "--memory-swap",
            str(limits["materializer_memory"]),
            "--pids-limit",
            str(limits["materializer_pids_limit"]),
            *self._label_args,
            "--label",
            "pb.testability.role=candidate-materializer",
            "--mount",
            (
                "type=bind,src="
                f"{_container_path(str(source))},dst=/stage1-executable,readonly"
            ),
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint",
            "python3",
            self.task_image_id,
            "-c",
            script,
        ]

    def _force_remove_materializer(self) -> bool:
        if not self._materializer_attempted or self._materializer_removed:
            return True
        try:
            inspected = self._run_docker(
                ["inspect", "--format", "{{.State.Status}}", self._materializer_name],
                timeout=10,
            )
            if inspected.returncode != 0:
                self._materializer_removed = True
                return True
            removed = self._run_docker(
                ["rm", "-f", self._materializer_name], timeout=30
            )
        except Exception:
            return False
        self._materializer_removed = removed.returncode == 0
        return self._materializer_removed

    def _read_execute_only_candidate(self, source: Path, expected_size: int) -> bytes:
        self._materializer_attempted = True
        self._materializer_removed = False
        try:
            completed = self._run_docker(
                self._materializer_command(source=source, expected_size=expected_size),
                timeout=120,
            )
        except BaseException:
            self._force_remove_materializer()
            raise
        # ``docker run --rm`` returns only after the fixed reader exits and its
        # container is removed.  Timeout/CLI failures take the explicit path
        # above, and the next owner reaper handles host SIGKILL.
        self._materializer_removed = True
        if completed.returncode != 0:
            raise AttemptRuntimeError(
                "execute-only candidate materializer failed with "
                f"status {completed.returncode}"
            )
        data = completed.stdout
        if len(data) != expected_size:
            raise AttemptRuntimeError(
                "execute-only candidate materializer returned an invalid byte count"
            )
        return data

    def _write_materialized_candidate(self, data: bytes) -> Path:
        assert self._runtime_root is not None
        directory = self._runtime_root / "candidate-executable"
        directory.mkdir(mode=0o700)
        destination = directory / "executable"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(destination, flags, 0o600)
        try:
            view = memoryview(data)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise AttemptRuntimeError(
                        "execute-only candidate materialization write stalled"
                    )
                view = view[written:]
            os.fsync(descriptor)
            os.fchmod(descriptor, 0o555)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size != len(data):
                raise AttemptRuntimeError(
                    "execute-only candidate materialization stat mismatch"
                )
        except BaseException:
            os.close(descriptor)
            destination.unlink(missing_ok=True)
            raise
        os.close(descriptor)
        return destination

    def _prepare_candidate_executable(self) -> None:
        """Select the direct bind or an executor-only byte-identical copy."""

        source = self.stage1_reference.canonical_path / "executable"
        try:
            info = source.lstat()
        except OSError as exc:
            raise AttemptRuntimeError("candidate executable is unavailable") from exc
        identity = self.stage1_reference.identity
        current = (
            info.st_dev,
            info.st_ino,
            stat.S_IMODE(info.st_mode),
            info.st_size,
            info.st_mtime_ns,
        )
        expected = (
            identity.executable_device,
            identity.executable_inode,
            identity.executable_mode,
            identity.executable_size,
            identity.executable_mtime_ns,
        )
        if not stat.S_ISREG(info.st_mode) or current != expected:
            raise AttemptRuntimeError("candidate executable identity changed")
        readable = self._candidate_mode_allows(info, 0o4)
        executable = self._candidate_mode_allows(info, 0o1)
        materialization = self._candidate_executable_materialization
        materialization.update(
            {
                "source_mode_octal": f"{stat.S_IMODE(info.st_mode):04o}",
                "candidate_readable": readable,
                "candidate_executable": executable,
            }
        )

        if readable or not executable:
            materialization["mode"] = (
                "direct_readable" if readable else "direct_inaccessible"
            )
            self._candidate_executable_mount_source = source
            return

        data = self._read_execute_only_candidate(source, identity.executable_size)
        digest = hashlib.sha256(data).hexdigest()
        if digest != identity.executable_sha256:
            raise AttemptRuntimeError(
                "execute-only candidate materialization hash mismatch"
            )
        destination = self._write_materialized_candidate(data)
        if _sha256_file(destination) != digest:
            raise AttemptRuntimeError(
                "materialized candidate failed its post-write hash check"
            )
        if data.startswith(b"#!"):
            mode = "normalized_execute_only_script"
        elif data.startswith(b"\x7fELF"):
            mode = "normalized_execute_only_binary"
        else:
            mode = "normalized_execute_only_other"
        self.stage1_reference.verify_identity(full_tree=False)
        self._materialized_candidate_path = destination
        self._candidate_executable_mount_source = destination
        materialization.update(
            {
                "mode": mode,
                "materialized": True,
                "materialized_mode_octal": "0555",
                "materialized_size_bytes": len(data),
                "materialized_sha256": digest,
                "temporary_copy_visibility": "executor_only",
                "materializer": {
                    **materialization["materializer"],
                    "used": True,
                },
            }
        )

    def _apply_candidate_instrumentation(self) -> None:
        """Swap only the executor-side candidate mount for a trusted profile."""

        if self.instrumented_candidate is None:
            return
        if self._candidate_executable_mount_source is None:
            raise AttemptRuntimeError("candidate executable was not prepared")
        self._original_candidate_executable_mount_source = (
            self._candidate_executable_mount_source
        )
        self._candidate_executable_mount_source = self.instrumented_candidate
        self._candidate_executable_materialization.update(
            {
                "coverage_instrumented": True,
                "instrumented_sha256": self.candidate_executable_sha256,
                "temporary_copy_visibility": "executor_only",
                "runner_mount": False,
            }
        )

    def _candidate_can_read_directory(self, info: os.stat_result) -> bool:
        return self._candidate_mode_allows(info, 0o4) and self._candidate_mode_allows(
            info, 0o1
        )

    @staticmethod
    def _relative_posix(parts: tuple[str, ...]) -> str:
        return "/".join(parts)

    @staticmethod
    def _workspace_destination(parts: tuple[str, ...]) -> str:
        relative = AttemptRuntime._relative_posix(parts)
        return "/workspace" if not relative else f"/workspace/{relative}"

    def _directory_entries(self, source: Path) -> list[tuple[str, os.stat_result]]:
        try:
            with os.scandir(source) as entries:
                result = [
                    (entry.name, entry.stat(follow_symlinks=False)) for entry in entries
                ]
        except OSError as exc:
            raise AttemptRuntimeError(
                "Stage1 changed or became unreadable while preparing its execution view"
            ) from exc
        result.sort(key=lambda item: os.fsencode(item[0]))
        return result

    def _restricted_stage1_directories(self) -> tuple[tuple[str, ...], ...]:
        """Find production directories the fixed candidate UID cannot enumerate."""

        canonical = self.stage1_reference.canonical_path
        blocked = {path for path, _kind in self.stage1_reference.blocked_mount_paths}
        restricted: list[tuple[str, ...]] = []
        visited = 0

        def visit(source: Path, parts: tuple[str, ...]) -> None:
            nonlocal visited
            try:
                info = source.lstat()
            except OSError as exc:
                raise AttemptRuntimeError(
                    "Stage1 changed or became unreadable while preparing its execution view"
                ) from exc
            if not stat.S_ISDIR(info.st_mode):
                raise AttemptRuntimeError("Stage1 execution view source is not a directory")
            if not self._candidate_can_read_directory(info):
                restricted.append(parts)
            for name, child_info in self._directory_entries(source):
                visited += 1
                if visited > 100_000:
                    raise AttemptRuntimeError(
                        "Stage1 execution view exceeds the admitted member limit"
                    )
                child_parts = (*parts, name)
                if self._relative_posix(child_parts) in blocked:
                    continue
                if stat.S_ISDIR(child_info.st_mode):
                    visit(source / name, child_parts)

        visit(canonical, ())
        return tuple(restricted)

    def _prepare_stage1_execution_view(self) -> None:
        """Build a metadata-only facade when permissions or instrumentation need it.

        Docker bind mounts preserve source directory modes.  A canonical
        workspace rooted at 0700 therefore remains opaque after the trusted
        launcher drops to UID 65532.  This facade contains only directories,
        empty mount points, and admitted internal symlink metadata.  Production
        files and traversable subtrees stay on canonical Stage1 and are mounted
        into those points read-only; no regular-file bytes are copied. Coverage
        instrumentation also uses the facade to create one empty mountpoint for
        the original executable while preserving its `/workspace`-relative path.
        """

        assert self._runtime_root is not None
        canonical = self.stage1_reference.canonical_path
        permission_restricted = self._restricted_stage1_directories()
        instrumentation_facade = self.instrumented_candidate is not None
        restricted = permission_restricted
        if instrumentation_facade and () not in restricted:
            restricted = ((), *restricted)
        root_info = canonical.lstat()
        metadata = self._stage1_permission_view
        metadata["source_root_mode_octal"] = f"{stat.S_IMODE(root_info.st_mode):04o}"
        if not restricted:
            self._candidate_workspace_mount_source = canonical
            metadata["mode"] = "direct_canonical"
            return

        blocked = {path for path, _kind in self.stage1_reference.blocked_mount_paths}
        restricted_set = set(restricted)
        view_root = self._runtime_root / "stage1-permission-view"
        view_root.mkdir(mode=0o755)
        original_alias = ".pb_original_executable"
        if instrumentation_facade and os.path.lexists(canonical / original_alias):
            raise AttemptRuntimeError(
                "Stage1 conflicts with the reserved coverage executable alias"
            )

        for parts in sorted(restricted, key=lambda value: (len(value), value)):
            source = canonical.joinpath(*parts)
            view = view_root.joinpath(*parts)
            view.mkdir(parents=True, exist_ok=True)
            view.chmod(0o755)
            for name, info in self._directory_entries(source):
                destination = view / name
                if stat.S_ISDIR(info.st_mode):
                    destination.mkdir(mode=0o755, exist_ok=True)
                elif stat.S_ISREG(info.st_mode):
                    destination.touch(mode=0o444, exist_ok=False)
                    destination.chmod(0o444)
                elif stat.S_ISLNK(info.st_mode):
                    try:
                        destination.symlink_to(os.readlink(source / name))
                    except OSError as exc:
                        raise AttemptRuntimeError(
                            "Stage1 symlink changed while preparing its execution view"
                        ) from exc
                else:  # Admission rejects special files; retain fail-closed defense.
                    raise AttemptRuntimeError(
                        "Stage1 execution view encountered an unsupported file type"
                    )
        if instrumentation_facade:
            alias = view_root / original_alias
            alias.touch(mode=0o444, exist_ok=False)
            alias.chmod(0o444)

        additional: list[tuple[Path, str]] = []

        def add_mount(source: Path, destination: str) -> None:
            if len(additional) >= MAX_PERMISSION_VIEW_MOUNTS:
                raise AttemptRuntimeError(
                    "Stage1 requires too many permission-view bind mounts"
                )
            additional.append((source, destination))

        for parts in sorted(restricted, key=lambda value: (len(value), value)):
            source = canonical.joinpath(*parts)
            view = view_root.joinpath(*parts)
            if parts:
                add_mount(view, self._workspace_destination(parts))
            for name, info in self._directory_entries(source):
                child_parts = (*parts, name)
                relative = self._relative_posix(child_parts)
                if (
                    relative in blocked
                    or child_parts == ("executable",)
                    or stat.S_ISLNK(info.st_mode)
                    or child_parts in restricted_set
                ):
                    continue
                add_mount(source / name, self._workspace_destination(child_parts))

        self.stage1_reference.verify_identity(full_tree=True)
        self._stage1_permission_view_root = view_root
        self._candidate_workspace_mount_source = (
            view_root if () in restricted_set else canonical
        )
        self._candidate_workspace_additional_mounts = additional
        metadata.update(
            {
                "mode": (
                    "metadata_only_directory_permission_facade"
                    if permission_restricted
                    else "metadata_only_instrumentation_facade"
                ),
                "normalized_directory_count": len(permission_restricted),
                "additional_readonly_bind_mount_count": len(additional),
                "coverage_executable_alias": instrumentation_facade,
            }
        )

    def _stage1_permission_view_mount_args(self) -> list[str]:
        result: list[str] = []
        for source, destination in self._candidate_workspace_additional_mounts:
            result.extend(
                [
                    "--mount",
                    "type=bind,src="
                    f"{_container_path(str(source))},dst={_container_path(destination)},readonly",
                ]
            )
        return result

    def _source_mask_mount_args(self) -> list[str]:
        if self._source_mask_root is None:
            raise AttemptRuntimeError("source mask package is unavailable")
        result: list[str] = []
        for relative, kind in self.stage1_reference.blocked_mount_paths:
            source_name = "empty-directory" if kind == "directory" else "empty-file"
            source = _container_path(str(self._source_mask_root / source_name))
            destination = _container_path(f"/workspace/{relative}")
            result.extend(
                ["--mount", f"type=bind,src={source},dst={destination},readonly"]
            )
        return result

    def __enter__(self) -> AttemptRuntime:
        if self._entered or self._closed:
            raise AttemptRuntimeError("AttemptRuntime cannot be entered twice")
        self._slot_context = self.resource_pool.attempt_slot()
        self._slot_context.__enter__()
        try:
            self._prepare_runtime_parent()
            self._reap_orphaned_resources()
            self.stage1_reference.verify_identity(full_tree=False)
            self._runtime_root = self._runtime_parent / f"pbts-{self._opaque_id}"
            self._runtime_root.mkdir(mode=0o700)
            _atomic_json(
                self._runtime_root / "owner.json",
                {
                    "schema_version": RUNTIME_DIRECTORY_SCHEMA,
                    "owner": self._owner,
                    "attempt_runtime_id": self._opaque_id,
                },
            )
            self._socket_dir = self._runtime_root / "socket"
            self._control_dir = self._runtime_root / "control"
            # The host tool caller and UID-1000 runner need traversal, while
            # the socket itself remains 0660 and excludes candidate UID 65532.
            self._socket_dir.mkdir(mode=0o711)
            self._control_dir.mkdir(mode=0o770)
            self._socket_dir.chmod(0o711)
            self._control_dir.chmod(0o770)
            self._persist_candidate_authorization()
            self._prepare_runtime_package()
            self._prepare_stage1_execution_view()
            self._prepare_candidate_executable()
            self._apply_candidate_instrumentation()
            self._entered = True
            return self
        except BaseException as exc:
            cleanup_error: OSError | None = None
            if not self._force_remove_materializer():
                self._cleanup_errors.append(
                    "candidate materializer cleanup failed during startup"
                )
            if self._runtime_root is not None and self._runtime_root.exists():
                try:
                    shutil.rmtree(self._runtime_root)
                except OSError as error:
                    cleanup_error = error
            self._slot_context.__exit__(None, None, None)
            self._slot_context = None
            if cleanup_error is not None:
                raise AttemptRuntimeError(
                    "runtime directory cleanup failed during startup"
                ) from exc
            raise

    def _prepare_runtime_parent(self) -> None:
        self._runtime_parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        info = self._runtime_parent.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise AttemptRuntimeError("runtime parent must be a real directory")
        if info.st_uid != os.getuid():
            raise AttemptRuntimeError("runtime parent is not owned by the orchestrator")
        self._runtime_parent.chmod(0o700)

    def _reap_orphaned_runtime_directories(
        self, receipt: dict[str, Any]
    ) -> None:
        receipt["runtime_directories_seen"] = 0
        receipt["runtime_directories_removed"] = []
        receipt["runtime_directories_ignored"] = []
        if not self._runtime_parent.exists():
            return
        try:
            entries = list(self._runtime_parent.iterdir())
        except OSError:
            receipt["errors"].append("could not list managed runtime directories")
            return
        for path in entries:
            if not RUNTIME_DIRECTORY_NAME.fullmatch(path.name):
                continue
            receipt["runtime_directories_seen"] += 1
            try:
                info = path.lstat()
                marker = path / "owner.json"
                marker_info = marker.lstat()
                if (
                    stat.S_ISLNK(info.st_mode)
                    or not stat.S_ISDIR(info.st_mode)
                    or stat.S_ISLNK(marker_info.st_mode)
                    or not stat.S_ISREG(marker_info.st_mode)
                ):
                    raise ValueError("unsafe managed runtime directory")
                value = json.loads(marker.read_text(encoding="utf-8"))
                if (
                    not isinstance(value, dict)
                    or value.get("schema_version") != RUNTIME_DIRECTORY_SCHEMA
                    or not isinstance(value.get("owner"), str)
                ):
                    raise ValueError("invalid managed runtime directory marker")
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
                receipt["runtime_directories_ignored"].append(path.name)
                continue
            owner = str(value["owner"])
            if owner == self._owner or _owner_is_live(owner):
                continue
            try:
                shutil.rmtree(path)
            except OSError:
                receipt["errors"].append("could not remove orphaned runtime directory")
            else:
                receipt["runtime_directories_removed"].append(path.name)

    def _reap_orphaned_resources(self) -> None:
        """Remove only protocol-labelled resources whose host owner is dead."""

        receipt: dict[str, Any] = {
            "schema_version": ORPHAN_CLEANUP_SCHEMA,
            "owner": self._owner,
            "containers_seen": 0,
            "containers_removed": [],
            "volumes_seen": 0,
            "volumes_removed": [],
            "errors": [],
        }
        self._reap_orphaned_runtime_directories(receipt)
        docker_receipt = reap_managed_docker_resources(
            run_docker=self._run_docker,
            current_owner=self._owner,
            managed_protocols=MANAGED_PROTOCOLS,
            owner_live=_owner_is_live,
        )
        for key in (
            "containers_seen",
            "containers_removed",
            "volumes_seen",
            "volumes_removed",
        ):
            receipt[key] = docker_receipt[key]
        receipt["errors"].extend(docker_receipt["errors"])
        receipt["status"] = "completed" if not receipt["errors"] else "incomplete"
        _atomic_json(self.orphan_cleanup_path, receipt)
        if receipt["errors"]:
            raise AttemptRuntimeError("managed Docker orphan cleanup was incomplete")

    def _require_active(self) -> None:
        if not self._entered or self._closed:
            raise AttemptRuntimeError("AttemptRuntime is not active")

    def _create_scratch_volume(self) -> None:
        if self._volume_created:
            return
        size = str(execution_limits()["fixture_scratch_size"])
        command = [
            "volume",
            "create",
            "--driver",
            "local",
            "--opt",
            "type=tmpfs",
            "--opt",
            "device=tmpfs",
            "--opt",
            f"o=size={size},uid=0,gid={RUNNER_GID},mode=1771,nosuid,nodev",
            *self._label_args,
            self._scratch_volume,
        ]
        self._run_docker(command, check=True)
        self._volume_created = True

    def _executor_command(self) -> list[str]:
        assert self._socket_dir is not None
        assert self._control_dir is not None
        assert self._runtime_package is not None
        limits = execution_limits()
        if self._candidate_workspace_mount_source is None:
            raise AttemptRuntimeError("candidate workspace mount was not prepared")
        stage1 = _container_path(str(self._candidate_workspace_mount_source))
        if self._candidate_executable_mount_source is None:
            raise AttemptRuntimeError("candidate executable mount was not prepared")
        stage1_executable = _container_path(
            str(self._candidate_executable_mount_source)
        )
        original_executable = (
            _container_path(str(self._original_candidate_executable_mount_source))
            if self._original_candidate_executable_mount_source is not None
            else None
        )
        runtime = _container_path(str(self._runtime_package))
        socket_dir = _container_path(str(self._socket_dir))
        control = _container_path(str(self._control_dir))
        command = [
            "run",
            "-d",
            "--name",
            self._executor_name,
            "--pull=never",
            "--network",
            "none",
            "--read-only",
            "--cap-drop=ALL",
            *[
                item
                for capability in EXECUTOR_CAPABILITIES
                for item in ("--cap-add", capability)
            ],
            "--user",
            EXECUTOR_CONTROL_USER,
            "--group-add",
            str(os.getgid()),
            "--hostname",
            "executor",
            "--cpus",
            str(limits["executor_cpus"]),
            "--memory",
            str(limits["executor_memory"]),
            "--memory-swap",
            str(limits["executor_memory"]),
            "--pids-limit",
            str(limits["executor_pids_limit"]),
            *self._label_args,
            "--label",
            "pb.testability.role=executor",
            "--mount",
            f"type=bind,src={stage1},dst=/workspace,readonly",
            *self._stage1_permission_view_mount_args(),
            "--mount",
            f"type=bind,src={stage1_executable},dst=/workspace/executable,readonly",
            "--mount",
            f"type=bind,src={runtime},dst=/pb_runtime,readonly",
            "--mount",
            f"type=bind,src={socket_dir},dst=/pb_socket",
            "--mount",
            f"type=bind,src={control},dst=/pb_ledger",
            *self._source_mask_mount_args(),
            "--mount",
            f"type=volume,src={self._scratch_volume},dst=/tmp,volume-nocopy",
            "--env",
            "HOME=/tmp",
            "--env",
            "TMPDIR=/tmp",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint",
            "python3",
            self.task_image_id,
            "/pb_runtime/carrybench_testability/workflow/runtime_assets/candidate_executor.py",
            "--budget",
            str(self.candidate_limit),
            "--timeout-seconds",
            str(execution_limits()["candidate_max_timeout_seconds"]),
            "--container-timeout-seconds",
            str(stage2_limits()["container_timeout_seconds"]),
            "--stage1-id",
            self.stage1_id,
            "--executable-sha256",
            self.stage1_reference.identity.executable_sha256,
            "--publish-uid",
            str(os.getuid()),
            "--publish-gid",
            str(os.getgid()),
            "--socket-owner-uid",
            str(os.getuid()),
            "--socket-owner-gid",
            str(RUNNER_GID),
            *[
                item
                for uid in sorted({RUNNER_UID, os.getuid()})
                for item in ("--allowed-peer-uid", str(uid))
            ],
            "--delegated-scope-root",
            FIXTURE_ROOT,
            "--delegated-scope-owner-uid",
            str(RUNNER_UID),
            "--delegated-scope-owner-gid",
            str(RUNNER_GID),
            "--delegated-scope-peer-uid",
            str(os.getuid()),
        ]
        executable_mount = next(
            index
            for index, value in enumerate(command)
            if isinstance(value, str)
            and value.startswith("type=bind,src=")
            and "dst=/workspace/executable" in value
        )
        insert_at = executable_mount - 1
        extra_mounts: list[str] = []
        if original_executable is not None:
            extra_mounts.extend(
                [
                    "--mount",
                    f"type=bind,src={original_executable},dst=/workspace/.pb_original_executable,readonly",
                ]
            )
        if self.coverage_output_dir is not None:
            extra_mounts.extend(
                [
                    "--mount",
                    f"type=bind,src={_container_path(str(self.coverage_output_dir))},dst=/pb_coverage",
                ]
            )
        if self.coverage_support_dir is not None:
            extra_mounts.extend(
                [
                    "--mount",
                    f"type=bind,src={_container_path(str(self.coverage_support_dir))},dst=/pb_coverage_support,readonly",
                ]
            )
        if extra_mounts:
            command[insert_at:insert_at] = extra_mounts
        for name, value in sorted(self.trusted_candidate_env.items()):
            command.extend(["--trusted-env", f"{name}={value}"])
        # The instrumented executable has a different digest from the
        # canonical Stage1 binary; the executor ledger authenticates that
        # evaluator-owned artifact while the Stage1 identity remains frozen
        # separately in AttemptRuntime.
        digest_index = command.index("--executable-sha256") + 1
        command[digest_index] = self.candidate_executable_sha256
        return command

    def _ensure_executor(self) -> None:
        self._require_active()
        if self._executor_stopped:
            raise AttemptRuntimeError("candidate executor has already stopped")
        if self._executor_started:
            return
        self.stage1_reference.verify_identity(
            full_tree=self._stage1_permission_view_root is not None
        )
        self._create_scratch_volume()
        self._executor_attempted = True
        self._executor_removed = False
        try:
            self._run_docker(self._executor_command(), timeout=120, check=True)
        except BaseException:
            try:
                removed = self._run_docker(
                    ["rm", "-f", self._executor_name], timeout=30
                )
            except Exception as exc:
                self._cleanup_errors.append(
                    "executor startup cleanup failed: "
                    f"{type(exc).__name__}: {exc}"
                )
            else:
                if removed.returncode == 0:
                    self._executor_removed = True
                else:
                    self._cleanup_errors.append(
                        "executor startup cleanup failed"
                    )
            raise
        self._executor_started = True
        # Close the bind-mount race window.  A permission facade uses several
        # canonical child mounts, so authenticate the full tree after Docker
        # has pinned them; the direct-tree path retains the cheaper root/entry
        # check used by ordinary attempts.
        self.stage1_reference.verify_identity(
            full_tree=self._stage1_permission_view_root is not None
        )
        assert self._socket_dir is not None
        assert self._control_dir is not None
        socket_path = self._socket_dir / "candidate.sock"
        ready_path = self._control_dir / "executor_ready.json"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if socket_path.exists() and ready_path.is_file():
                try:
                    ready = json.loads(ready_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    ready = None
                if isinstance(ready, dict):
                    break
            status = self._run_docker(
                ["inspect", "--format", "{{.State.Running}}", self._executor_name],
                timeout=10,
            )
            if status.returncode != 0 or status.stdout.strip() != b"true":
                logs = self._run_docker(["logs", self._executor_name], timeout=10)
                raise AttemptRuntimeError(
                    "candidate executor exited before readiness: "
                    + logs.stderr.decode("utf-8", errors="replace")[-2000:]
                )
            time.sleep(0.05)
        else:
            raise AttemptRuntimeError("candidate executor did not become ready")
        expected = {
            "schema_version": READY_SCHEMA_VERSION,
            "stage1_id": self.stage1_id,
            "executable_sha256": self.candidate_executable_sha256,
            "fixed_argv0": "/workspace/executable",
            "budget": self.candidate_limit,
            "broker_uid": 0,
            "broker_gid": 0,
            "allowed_peer_uids": sorted({RUNNER_UID, os.getuid()}),
            "scope_owner_delegations": [
                {
                    "scope": FIXTURE_ROOT,
                    "owner_uid": RUNNER_UID,
                    "requester_uid": os.getuid(),
                }
            ],
            "candidate_uid": CANDIDATE_UID,
            "candidate_gid": CANDIDATE_GID,
            "candidate_launcher": (
                "/pb_runtime/carrybench_testability/workflow/runtime_assets/"
                "candidate_launcher.py"
            ),
            "candidate_no_new_privileges": True,
            "candidate_capability_sets": "all_zero",
            "candidate_exec_handshake": (
                "cloexec_pipe_ready_then_eof_failure_marker"
            ),
            "candidate_exec_strategy": "script_path_or_native_pinned_fd",
            "workspace_lease_preflight": WORKSPACE_LEASE_PREFLIGHT,
            "workspace_lease_postflight": WORKSPACE_LEASE_POSTFLIGHT,
            "failure_attribution": FAILURE_ATTRIBUTION_POLICY,
            "descendant_cleanup": "process_group_plus_candidate_uid_sweep",
            "candidate_scratch_ownership_handoff": (
                "invocation_private_workspace_root_fd_relative_no_follow_cwd_fd_fchdir_"
                "current_peer_owned_with_fixed_pb_probe_delegation_"
                "restore_original_uid_gid_mode"
            ),
            "subreaper_enabled": True,
            "docker_integration_status": DOCKER_INTEGRATION_STATUS,
        }
        for field, value in expected.items():
            if ready.get(field) != value:
                raise AttemptRuntimeError(f"candidate executor readiness {field} mismatch")
        if ready.get("executable_hash_verification") not in {
            "executor_sha256",
            "trusted_readonly_admission",
        }:
            raise AttemptRuntimeError(
                "candidate executor readiness hash verification mismatch"
            )

    def _fixture_tool(self, operation: str, value: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self._ensure_executor()
        command = [
            "exec",
            "-i",
            "--user",
            EXECUTOR_CONTROL_USER,
            self._executor_name,
            "python3",
            "/pb_runtime/carrybench_testability/workflow/runtime_assets/fixture_materializer.py",
            operation,
        ]
        input_value = (
            json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
            if value is not None
            else None
        )
        completed = self._run_docker(command, timeout=30, input=input_value)
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", errors="replace").strip()
            raise AttemptRuntimeError(f"fixture {operation} failed: {detail}")
        try:
            result = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AttemptRuntimeError("fixture helper returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise AttemptRuntimeError("fixture helper returned a non-object")
        return result

    def _invoke_candidate(
        self,
        *,
        args: list[str],
        stdin: bytes,
        stdin_mode: str,
        cwd: str,
        env: Mapping[str, str],
        timeout_seconds: float,
    ) -> tuple[dict[str, Any], bytes, bool, bytes, bool]:
        assert self._socket_dir is not None
        invalid_env = set(env) - set(FORWARDED_ENV_NAMES)
        if invalid_env:
            raise AttemptRuntimeError(
                "candidate env contains unsupported names: " + ", ".join(sorted(invalid_env))
            )
        if any(not isinstance(value, str) for value in env.values()):
            raise AttemptRuntimeError("candidate env values must be strings")
        if not 0.05 <= timeout_seconds <= float(execution_limits()["candidate_max_timeout_seconds"]):
            raise AttemptRuntimeError("candidate timeout is outside the allowed range")
        request = {
            "op": "run",
            "request_id": uuid.uuid4().hex,
            "action_label": "direct_probe",
            "args": args,
            "cwd": cwd,
            "env": dict(env),
            "timeout_seconds": timeout_seconds,
        }
        packet = json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(packet) > MAX_PACKET_BYTES:
            raise AttemptRuntimeError("candidate request exceeds the protocol limit")

        input_file = None
        input_read: int | None = None
        input_writer: threading.Thread | None = None
        tty_master: int | None = None
        tty_slave: int | None = None
        if stdin_mode == "tty_eof":
            try:
                tty_master, tty_slave = os.openpty()
                os.write(tty_master, b"\x04")
            except OSError as exc:
                for descriptor in (tty_master, tty_slave):
                    if descriptor is not None:
                        try:
                            os.close(descriptor)
                        except OSError:
                            pass
                raise AttemptRuntimeError(
                    f"candidate pseudoterminal unavailable: {type(exc).__name__}"
                ) from exc
            stdin_descriptor = tty_slave
        elif stdin_mode == "pipe":
            input_read, input_write = os.pipe()
            stdin_descriptor = input_read

            def feed_stdin() -> None:
                view = memoryview(stdin)
                try:
                    while view:
                        view = view[os.write(input_write, view) :]
                except (BrokenPipeError, OSError):
                    pass
                finally:
                    try:
                        os.close(input_write)
                    except OSError:
                        pass

            input_writer = threading.Thread(target=feed_stdin, daemon=True)
            input_writer.start()
        else:
            input_file = open(os.devnull, "rb")
            stdin_descriptor = input_file.fileno()
        stdout_read, stdout_write = os.pipe()
        stderr_read, stderr_write = os.pipe()
        stdout_reader = _BoundedPipeReader(stdout_read, 8_000)
        stderr_reader = _BoundedPipeReader(stderr_read, 8_000)
        stdout_reader.start()
        stderr_reader.start()
        client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            client.settimeout(timeout_seconds + 10)
            client.connect(str(self._socket_dir / "candidate.sock"))
            descriptors = array.array("i", [stdin_descriptor, stdout_write, stderr_write])
            client.sendmsg(
                [packet],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, descriptors.tobytes())],
            )
            os.close(stdout_write)
            stdout_write = -1
            os.close(stderr_write)
            stderr_write = -1
            raw_response = client.recv(MAX_PACKET_BYTES)
        except OSError as exc:
            raise AttemptRuntimeError(f"candidate meter unavailable: {type(exc).__name__}") from exc
        finally:
            client.close()
            if input_file is not None:
                input_file.close()
            if input_read is not None:
                try:
                    os.close(input_read)
                except OSError:
                    pass
            if input_writer is not None:
                input_writer.join()
            for descriptor in (tty_slave, tty_master):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
            for descriptor in (stdout_write, stderr_write):
                if descriptor >= 0:
                    os.close(descriptor)
        stdout, stdout_truncated = stdout_reader.finish()
        stderr, stderr_truncated = stderr_reader.finish()
        try:
            response = json.loads(raw_response.decode("utf-8"))
        except (UnboundLocalError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AttemptRuntimeError("candidate meter returned an invalid response") from exc
        if not isinstance(response, dict) or not isinstance(response.get("returncode"), int):
            raise AttemptRuntimeError("candidate meter response is incomplete")
        return response, stdout, stdout_truncated, stderr, stderr_truncated

    def run_candidate(
        self,
        *,
        args: list[str],
        stdin: str,
        stdin_encoding: str,
        stdin_mode: str = "null",
        cwd: str = ".",
        env: Mapping[str, str],
        timeout_seconds: float,
        fixture: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        self._require_active()
        if any(not isinstance(value, str) or "\x00" in value for value in args):
            raise AttemptRuntimeError("candidate args must be NUL-free strings")
        stdin_bytes = _decode_input(stdin, stdin_encoding)
        if len(stdin_bytes) > 1024 * 1024:
            raise AttemptRuntimeError("candidate stdin exceeds the byte limit")
        if stdin_mode not in {"pipe", "null", "tty_eof"}:
            raise AttemptRuntimeError(
                "candidate stdin_mode must be pipe, null, or tty_eof"
            )
        if stdin_mode in {"null", "tty_eof"} and stdin_bytes:
            raise AttemptRuntimeError(
                f"candidate {stdin_mode} stdin_mode cannot include stdin data"
            )
        if cwd == ".":
            candidate_cwd = FIXTURE_ROOT
        else:
            relative_cwd = _safe_relative(cwd, "candidate cwd")
            candidate_cwd = f"{FIXTURE_ROOT}/{relative_cwd}"
        before = self._fixture_tool("materialize", fixture)
        response, stdout, stdout_truncated, stderr, stderr_truncated = self._invoke_candidate(
            args=args,
            stdin=stdin_bytes,
            stdin_mode=stdin_mode,
            cwd=candidate_cwd,
            env=env,
            timeout_seconds=timeout_seconds,
        )
        snapshot_available = response.get("status") != "request_invalid"
        if snapshot_available:
            after = self._fixture_tool("snapshot")
            fixture_changes = _snapshot_changes(before, after)
        else:
            # A postflight-invalid candidate tree may contain a hardlink,
            # special file, or an over-limit shape that the diagnostic
            # snapshot deliberately rejects.  Preserve the broker's primary
            # agent-attributed status instead of replacing it with a host-side
            # diagnostic exception.
            fixture_changes = []
        return {
            "status": response.get("status"),
            "reason": response.get("reason"),
            "exit_code": response["returncode"],
            "stdout": _stream_value(stdout, truncated=stdout_truncated),
            "stderr": _stream_value(stderr, truncated=stderr_truncated),
            "fixture_root": FIXTURE_ROOT,
            "fixture_changes": fixture_changes,
            "fixture_snapshot_available": snapshot_available,
            "candidate_budget": self.budget_status(),
        }

    def _support_source(self, relative: str) -> Path:
        current = self.support_bundle
        try:
            root_info = current.lstat()
        except OSError as exc:
            raise AttemptRuntimeError(
                f"declared support file is unavailable: {relative}"
            ) from exc
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            raise AttemptRuntimeError(f"declared support file is unsafe: {relative}")

        parts = PurePosixPath(relative).parts
        for index, component in enumerate(parts):
            current = current / component
            try:
                info = current.lstat()
            except OSError as exc:
                raise AttemptRuntimeError(
                    f"declared support file is unavailable: {relative}"
                ) from exc
            final = index == len(parts) - 1
            if stat.S_ISLNK(info.st_mode):
                raise AttemptRuntimeError(f"declared support file is unsafe: {relative}")
            if (final and not stat.S_ISREG(info.st_mode)) or (
                not final and not stat.S_ISDIR(info.st_mode)
            ):
                raise AttemptRuntimeError(f"declared support file is unsafe: {relative}")
        return current

    def _prepare_runner_views(self, root: Path, tests: Path) -> tuple[Path, Path]:
        workspace = root / "workspace"
        inputs = root / "input"
        workspace.mkdir()
        inputs.mkdir()
        (workspace / "stage2_tests").symlink_to("/tests/stage2_tests")
        (workspace / "run_stage2_tests.sh").symlink_to("/tests/run_stage2_tests.sh")
        (workspace / "executable").write_bytes(b"")
        (workspace / PurePosixPath(RUNNER_LAUNCHER_PATH).name).write_bytes(b"")
        if self.harness_mode == "observer":
            result = workspace / self.result_file
            result.parent.mkdir(parents=True, exist_ok=True)
            result.symlink_to(f"/output/{self.result_file}")
        for relative in self.support_files:
            source = self._support_source(relative)
            destination = inputs / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            alias = workspace / relative
            alias.parent.mkdir(parents=True, exist_ok=True)
            if alias.exists() or alias.is_symlink():
                raise AttemptRuntimeError(f"support path conflicts with runner workspace: {relative}")
            alias.symlink_to(f"/testability_input/{relative}")
        if not (tests / "run_stage2_tests.sh").is_file():
            raise AttemptRuntimeError("harness snapshot is missing its entry point")
        for tree in (tests, workspace, inputs):
            tree.chmod(0o755)
            for path in tree.rglob("*"):
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    path.chmod(0o755)
                elif stat.S_ISREG(info.st_mode):
                    mode = 0o555 if path == tests / "run_stage2_tests.sh" else 0o444
                    path.chmod(mode)
                else:
                    raise AttemptRuntimeError("runner view contains a special file")
        return workspace, inputs

    def _runner_command(self, *, runner_name: str, tests: Path, workspace: Path, inputs: Path) -> list[str]:
        assert self._socket_dir is not None
        assert self._runtime_package is not None
        limits = execution_limits()
        harness = self._harness_execution_limits
        meter_client = self._runtime_package / "carrybench_testability/workflow/runtime_assets/meter_client.py"
        harness_runner = (
            self._runtime_package
            / "carrybench_testability/workflow/runtime_assets/harness_runner.py"
        )
        mounts = {
            "/workspace": workspace,
            "/tests": tests,
            "/testability_input": inputs,
            "/pb_socket": self._socket_dir,
            "/workspace/executable": meter_client,
            RUNNER_LAUNCHER_PATH: harness_runner,
        }
        command = [
            "run",
            "--name",
            runner_name,
            "--pull=never",
            "--network",
            f"container:{self._executor_name}",
            "--read-only",
            "--cap-drop=ALL",
            "--user",
            CONTAINER_USER,
            "--group-add",
            str(RUNNER_GID),
            "--cpus",
            str(limits["runner_cpus"]),
            "--memory",
            str(limits["runner_memory"]),
            "--memory-swap",
            str(limits["runner_memory"]),
            "--pids-limit",
            str(limits["runner_pids_limit"]),
            *self._label_args,
            "--label",
            "pb.testability.role=runner",
        ]
        for destination, source in mounts.items():
            command.extend(
                [
                    "--mount",
                    f"type=bind,src={_container_path(str(source))},dst={destination},readonly",
                ]
            )
        command.extend(
            [
                "--mount",
                f"type=volume,src={self._scratch_volume},dst=/tmp,volume-nocopy",
                "--tmpfs",
                f"/output:rw,nosuid,nodev,size={limits['runner_output_size']},mode=0700,uid=1000,gid=1000",
                "--env",
                "HOME=/tmp",
                "--env",
                "TMPDIR=/tmp",
                "--env",
                "PYTHONDONTWRITEBYTECODE=1",
                "--env",
                f"PATH={FIXED_CANDIDATE_ENV['PATH']}",
                self.runner_image_id,
                "python3",
                RUNNER_LAUNCHER_PATH,
            ]
        )
        if self.harness_mode == "coverage":
            command.extend(
                [
                    "--mode",
                    "coverage",
                    "--max-result-bytes",
                    str(harness["max_result_bytes"]),
                    "--max-log-bytes",
                    str(harness["max_log_bytes"]),
                ]
            )
        else:
            command.extend(
                [
                    "--result-file",
                    self.result_file,
                    "--max-result-bytes",
                    str(harness["max_result_bytes"]),
                    "--max-log-bytes",
                    str(harness["max_log_bytes"]),
                ]
            )
        return command

    def run_harness(
        self,
        store: SubmissionStore,
        *,
        expected_revision: int | None = None,
    ) -> Mapping[str, Any]:
        self._require_active()
        self._ensure_executor()
        assert self._runtime_root is not None
        root = self._runtime_root / f"harness-{uuid.uuid4().hex}"
        tests = root / "tests"
        root.mkdir()
        snapshot = store.export_snapshot(tests, expected_revision=expected_revision)
        return self._run_harness_tree(
            root=root,
            tests=tests,
            revision=int(snapshot["revision"]),
            tree_sha256=str(snapshot["tree_sha256"]),
        )

    def _run_harness_tree(
        self,
        *,
        root: Path,
        tests: Path,
        revision: int,
        tree_sha256: str,
    ) -> Mapping[str, Any]:
        """Run one immutable harness tree through the source-blind runner.

        ``tests`` is always a runtime-owned transient directory.  The caller
        may populate it from an authoring snapshot or from a verified seal;
        neither path is allowed to expose the canonical Stage1 tree to the
        runner.
        """
        self._require_active()
        self._ensure_executor()
        assert self._runtime_root is not None
        workspace, inputs = self._prepare_runner_views(root, tests)
        runner_name = f"pbts-run-{uuid.uuid4().hex}"
        self._runner_names.append(runner_name)
        started = time.monotonic()
        try:
            completed = self._run_docker(
                self._runner_command(
                    runner_name=runner_name,
                    tests=tests,
                    workspace=workspace,
                    inputs=inputs,
                ),
                timeout=self.harness_timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise HarnessExecutionError(
                f"harness timed out after {self.harness_timeout_seconds:g} seconds"
            ) from exc
        finally:
            try:
                removed = self._run_docker(["rm", "-f", runner_name], timeout=30)
            except Exception:
                removed = None
            if removed is not None and removed.returncode == 0:
                self._removed_runner_names.add(runner_name)
            for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
                try:
                    if not path.is_symlink():
                        path.chmod(0o700 if path.is_dir() else 0o600)
                except OSError:
                    pass
            shutil.rmtree(root, ignore_errors=True)
        result = completed.stdout
        log = completed.stderr[
            -int(self._harness_execution_limits["max_log_bytes"]) :
        ]
        result_available = bool(result) and completed.returncode == 0
        if result_available:
            self.diagnostic_result_path.parent.mkdir(parents=True, exist_ok=True)
            self.diagnostic_result_path.write_bytes(result)
        return {
            "revision": revision,
            "harness_tree_sha256": tree_sha256,
            "exit_code": completed.returncode,
            "elapsed_seconds": time.monotonic() - started,
            "result_available": result_available,
            "result": _stream_value(result, truncated=False),
            "log": _stream_value(log, truncated=len(completed.stderr) > len(log)),
            "candidate_budget": self.budget_status(),
            "source_visible": False,
            "real_executable_visible": False,
        }

    def run_sealed_harness(
        self,
        seal_dir: Path | str,
        *,
        seal_metadata: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        """Run a previously sealed Stage2 harness without a model.

        The seal is expected to have been validated by the workflow-owned
        harness seal verifier. We still reject links and non-regular members
        before copying it into the attempt's private transient directory. This
        copy is intentionally limited to the agent-authored harness; the
        canonical Stage1 reference remains a direct read-only bind owned by the
        executor.
        """
        self._require_active()
        seal = Path(seal_dir).expanduser().resolve(strict=True)
        if not seal.is_dir() or seal.is_symlink():
            raise AttemptRuntimeError("sealed harness must be a real directory")
        script = seal / "run_stage2_tests.sh"
        source_tests = seal / "stage2_tests"
        if script.is_symlink() or not script.is_file():
            raise AttemptRuntimeError("sealed harness entrypoint is unavailable")
        if source_tests.is_symlink() or not source_tests.is_dir():
            raise AttemptRuntimeError("sealed harness test tree is unavailable")

        assert self._runtime_root is not None
        root = self._runtime_root / f"harness-{uuid.uuid4().hex}"
        tests = root / "tests"
        root.mkdir()
        tests.mkdir()
        try:
            # Validate each member before copying.  ``copytree`` is called with
            # symlink copying disabled so a changed seal fails closed.
            for source in (script, *source_tests.rglob("*")):
                info = source.lstat()
                if stat.S_ISLNK(info.st_mode):
                    raise AttemptRuntimeError(
                        f"sealed harness contains a symlink: {source.relative_to(seal)}"
                    )
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    raise AttemptRuntimeError(
                        f"sealed harness contains a special file: {source.relative_to(seal)}"
                    )
            shutil.copy2(script, tests / "run_stage2_tests.sh", follow_symlinks=False)
            shutil.copytree(source_tests, tests / "stage2_tests", symlinks=False)
            metadata = dict(seal_metadata or {})
            tree_sha256 = str(metadata.get("tree_sha256", "sealed-harness"))
            revision_value = metadata.get("revision", 0)
            revision = int(revision_value) if isinstance(revision_value, int) else 0
            return self._run_harness_tree(
                root=root,
                tests=tests,
                revision=revision,
                tree_sha256=tree_sha256,
            )
        except (OSError, shutil.Error) as exc:
            raise AttemptRuntimeError(f"could not stage sealed harness: {exc}") from exc

    def _runtime_ledger_path(self) -> Path:
        if self._control_dir is None:
            raise AttemptRuntimeError("runtime control directory is unavailable")
        return self._control_dir / "execution_ledger.json"

    def _candidate_authorization_path(self) -> Path:
        if self._control_dir is None:
            raise AttemptRuntimeError("runtime control directory is unavailable")
        return self._control_dir / "candidate_authorization.json"

    def _persist_candidate_authorization(self) -> None:
        _atomic_json(
            self._candidate_authorization_path(),
            {
                "schema_version": "pb-testability-candidate-authorization-v1",
                "maximum_limit": self.candidate_limit,
                "active_limit": self._candidate_authorization_limit,
            },
        )

    def set_candidate_authorization_limit(self, limit: int) -> None:
        """Initialize, then monotonically raise the candidate-start gate."""

        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 1
            or limit > self.candidate_limit
            or (
                self._executor_started
                and limit < self._candidate_authorization_limit
            )
        ):
            raise AttemptRuntimeError(
                "candidate authorization limit is outside the runtime budget "
                "or shrinks after execution starts"
            )
        if not self._entered or self._closed:
            raise AttemptRuntimeError("candidate authorization runtime is not active")
        self._candidate_authorization_limit = limit
        self._persist_candidate_authorization()

    def budget_status(self) -> Mapping[str, Any]:
        value: dict[str, Any] | None = None
        for path in (self._runtime_ledger_path() if self._control_dir else None, self.ledger_path):
            if path is None or not path.is_file():
                continue
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(loaded, dict):
                value = loaded
                break
        if value is None:
            return {
                "limit": self.candidate_limit,
                "used": 0,
                "remaining": self.candidate_limit,
                "rejected": 0,
                "exhausted": False,
            }
        used = int(value.get("accepted", 0))
        return {
            "limit": self.candidate_limit,
            "used": used,
            "remaining": max(self.candidate_limit - used, 0),
            "rejected": int(value.get("rejected", 0)),
            "exhausted": bool(value.get("exhausted", False)),
        }

    def _persist_ledger(self) -> None:
        runtime_ledger = self._runtime_ledger_path()
        if not runtime_ledger.is_file():
            raise AttemptRuntimeError("candidate executor did not produce a ledger")
        seal = verify_ledger_seal(runtime_ledger)
        data = runtime_ledger.read_bytes()
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.ledger_path.with_name(f".{self.ledger_path.name}.{uuid.uuid4().hex}.tmp")
        temporary.write_bytes(data)
        temporary.replace(self.ledger_path)
        self._ledger_seal = seal

    def _stop_executor(self) -> None:
        if self._executor_stopped:
            return
        if not self._executor_started:
            # Even an unused attempt gets a sealed zero-use ledger so replay
            # and provenance never need to infer missing-budget semantics.
            from .execution_meter import ExecutionLedger

            assert self._control_dir is not None
            ledger = ExecutionLedger(
                path=self._runtime_ledger_path(),
                limit=self.candidate_limit,
                stage1_id=self.stage1_id,
                executable_sha256=self.candidate_executable_sha256,
            )
            ledger.seal(clean_shutdown=True, reason="unused_attempt")
        else:
            stopped = self._run_docker(
                ["stop", "--time", "10", self._executor_name], timeout=30
            )
            if stopped.returncode != 0:
                self._cleanup_errors.append("executor did not stop cleanly")
            removed = self._run_docker(["rm", "-f", self._executor_name], timeout=30)
            if removed.returncode != 0:
                self._cleanup_errors.append("executor removal failed")
            else:
                self._executor_removed = True
        self._persist_ledger()
        self._executor_stopped = True

    def stop_accepting(self) -> None:
        self._require_active()
        self._stop_executor()

    def _remove_volume(self) -> None:
        if not self._volume_created:
            return
        try:
            removed = self._run_docker(
                ["volume", "rm", "-f", self._scratch_volume], timeout=30
            )
        except Exception as exc:
            self._cleanup_errors.append(
                f"scratch volume removal failed: {type(exc).__name__}: {exc}"
            )
            return
        if removed.returncode != 0:
            self._cleanup_errors.append("scratch volume removal failed")
            return
        self._volume_created = False

    def _verify_no_resources(self) -> bool:
        try:
            completed = self._run_docker(
                [
                    "ps",
                    "-aq",
                    "--filter",
                    f"label=pb.testability.attempt={self._opaque_id}",
                ],
                timeout=20,
            )
        except Exception as exc:
            self._cleanup_errors.append(
                f"container residual check failed: {type(exc).__name__}: {exc}"
            )
            return False
        if completed.returncode != 0:
            self._cleanup_errors.append("container residual check failed")
            return False
        clean = not completed.stdout.strip()
        if not clean:
            self._cleanup_errors.append("attempt containers remain after cleanup")
        return clean

    def serialize(self) -> Mapping[str, Any]:
        value: dict[str, Any] = {
            "schema_version": RUNTIME_SCHEMA,
            "phase": self.phase,
            "harness_mode": self.harness_mode,
            "task_image_id": self.task_image_id,
            "runner_image_id": self.runner_image_id,
            "candidate_executable_sha256": self.candidate_executable_sha256,
            "coverage_output_mounted": self.coverage_output_dir is not None,
            "coverage_support_mounted": self.coverage_support_dir is not None,
            "trusted_candidate_env_names": sorted(self.trusted_candidate_env),
            "candidate_budget": dict(self.budget_status()),
            "executor_attempted": self._executor_attempted,
            "executor_started": self._executor_started,
            "executor_stopped": self._executor_stopped,
            "harness_runs": len(self._runner_names),
            "ledger": str(self.ledger_path),
            "ledger_seal_sha256": (
                self._ledger_seal.get("seal", {}).get("content_sha256")
                if self._ledger_seal
                else None
            ),
            "resource_limits": execution_limits(),
            "executor_security": executor_security(),
            "candidate_source_mask_count": len(
                self.stage1_reference.blocked_mount_paths
            ),
            "stage1_permission_view": dict(self._stage1_permission_view),
            "candidate_executable_materialization": dict(
                self._candidate_executable_materialization
            ),
            "runner_filesystem_boundary": {
                "schema_version": RUNNER_FILESYSTEM_BOUNDARY_SCHEMA,
                "launcher_path": RUNNER_LAUNCHER_PATH,
                "launcher_mount": "trusted_single_file_readonly",
                "runtime_package_mounted": False,
                "isolation": "fail_closed_landlock_abi_gte_2_path_allowlist",
                "mountinfo_self_check": "proc_self_mountinfo_must_be_unreadable",
            },
        }
        limits_key = (
            "replay_limits"
            if self.phase == "replay"
            else "harness_execution_limits"
        )
        value[limits_key] = dict(self._harness_execution_limits)
        return value

    def close(self) -> dict[str, Any]:
        if self._closed:
            if self.cleanup_receipt_path.is_file():
                return json.loads(self.cleanup_receipt_path.read_text(encoding="utf-8"))
            return {"schema_version": CLEANUP_SCHEMA, "status": "already_closed"}
        try:
            self._stop_executor()
        except Exception as exc:
            self._cleanup_errors.append(f"ledger/executor cleanup failed: {type(exc).__name__}: {exc}")
            if self._executor_attempted and not self._executor_removed:
                try:
                    removed = self._run_docker(
                        ["rm", "-f", self._executor_name], timeout=30
                    )
                except Exception as remove_exc:
                    self._cleanup_errors.append(
                        "executor fallback removal failed: "
                        f"{type(remove_exc).__name__}: {remove_exc}"
                    )
                else:
                    if removed.returncode == 0:
                        self._executor_removed = True
                    else:
                        self._cleanup_errors.append("executor fallback removal failed")
        for name in self._runner_names:
            if name in self._removed_runner_names:
                continue
            try:
                removed = self._run_docker(["rm", "-f", name], timeout=30)
            except Exception as exc:
                self._cleanup_errors.append(
                    f"runner removal failed: {type(exc).__name__}: {exc}"
                )
            else:
                if removed.returncode == 0:
                    self._removed_runner_names.add(name)
                else:
                    self._cleanup_errors.append("runner removal failed")
        if not self._force_remove_materializer():
            self._cleanup_errors.append("candidate materializer removal failed")
        self._remove_volume()
        zero_residuals = (
            self._verify_no_resources()
            if self._executor_started
            or self._executor_attempted
            or self._materializer_attempted
            or bool(self._runner_names)
            or self._volume_created
            else True
        )
        if self._runtime_root is not None:
            try:
                _remove_runtime_directory(self._runtime_root)
            except OSError as exc:
                self._cleanup_errors.append(
                    f"runtime directory removal failed: {type(exc).__name__}: {exc}"
                )
        self._closed = True
        executor_removed = not self._executor_attempted or self._executor_removed
        runners_removed = all(
            name in self._removed_runner_names for name in self._runner_names
        )
        scratch_volume_removed = not self._volume_created
        runtime_directory_removed = (
            self._runtime_root is None or not self._runtime_root.exists()
        )
        materialized_candidate_removed = (
            self._materialized_candidate_path is None
            or not self._materialized_candidate_path.exists()
        )
        stage1_permission_view_removed = (
            self._stage1_permission_view_root is None
            or not self._stage1_permission_view_root.exists()
        )
        cleanup_complete = (
            not self._cleanup_errors
            and executor_removed
            and runners_removed
            and self._materializer_removed
            and materialized_candidate_removed
            and stage1_permission_view_removed
            and scratch_volume_removed
            and runtime_directory_removed
            and zero_residuals
        )
        receipt = {
            "schema_version": CLEANUP_SCHEMA,
            "phase": self.phase,
            "attempt_runtime_id": self._opaque_id,
            "executor_removed": executor_removed,
            "runners_removed": runners_removed,
            "candidate_materializer_removed": self._materializer_removed,
            "materialized_candidate_removed": materialized_candidate_removed,
            "stage1_permission_view_removed": stage1_permission_view_removed,
            "stage1_permission_view": dict(self._stage1_permission_view),
            "candidate_executable_materialization": dict(
                self._candidate_executable_materialization
            ),
            "scratch_volume_removed": scratch_volume_removed,
            "runtime_directory_removed": runtime_directory_removed,
            "zero_residual_containers": zero_residuals,
            "errors": list(self._cleanup_errors),
            "status": "completed" if cleanup_complete else "incomplete",
        }
        try:
            _atomic_json(self.cleanup_receipt_path, receipt)
        finally:
            # Receipt persistence failures must not strand the process-local
            # semaphore or benchmark-wide flock for all later attempts.
            if self._slot_context is not None:
                self._slot_context.__exit__(None, None, None)
                self._slot_context = None
        return receipt

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        receipt = self.close()
        if receipt.get("status") != "completed" and exc is None:
            raise AttemptRuntimeError("attempt runtime cleanup was incomplete")


__all__ = [
    "AttemptRuntime",
    "AttemptRuntimeError",
    "CLEANUP_SCHEMA",
    "HarnessExecutionError",
    "RUNTIME_SCHEMA",
]
