"""Seal helpers and the legacy v17 exact-result replay implementation.

The agent-produced observation is deliberately not an input to this module.
Only ``stage2_tests/`` and ``run_stage2_tests.sh`` are sealed.  Each hidden
replay gets a fresh :class:`AttemptRuntime`, a fresh candidate ledger, and a
direct read-only bind of the canonical Stage1 reference.  No model or
user-controlled command participates in replay.

The seal helpers remain shared. Private double replay and exact-M result
comparison are deprecated for new experiments.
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
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from .attempt_runtime import AttemptRuntime, AttemptRuntimeError, HarnessExecutionError
from .protocol import (
    executor_security,
    replay_candidate_limit,
    replay_limits,
    sandbox_compatibility,
)
from .resource_pool import AttemptResourcePool, GLOBAL_RESOURCE_POOL
from .runtime_validation import (
    RuntimeInfrastructureError,
    RuntimeValidationError,
    decode_runtime_stream,
    validate_candidate_execution_ledger,
)
from .stage1_reference import (
    Stage1Reference,
    Stage1ReferenceError,
    docker_executable_sha256,
)
from .task import sha256_file, snapshot_sha256, snapshot_workspace


SEAL_SCHEMA = "pb-testability-harness-seal-v1"
REPLAY_SCHEMA = "pb-testability-replay-v3"
DEFAULT_MAX_HARNESS_FILES = 2_048
DEFAULT_MAX_HARNESS_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_RESULT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_LOG_BYTES = 1024 * 1024
DEFAULT_REPLAY_TIMEOUT_SECONDS = 900.0
DEFAULT_REPLAY_CPUS = 2.0
DEFAULT_REPLAY_MEMORY = "4g"
DEFAULT_REPLAY_PIDS = 256
DEFAULT_TMPFS_SIZE = "256m"

_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
class ReplayError(RuntimeError):
    """Base error for a harness seal or replay failure."""


class ReplayInfrastructureError(ReplayError):
    """Trusted replay infrastructure failed; the attempt must remain unscored."""


class HarnessSealError(ReplayError):
    """The submitted Stage2 harness cannot be sealed safely."""


def _verify_replay_execution_ledger(
    path: Path,
    *,
    expected_limit: int,
    expected_stage1_id: str,
    expected_executable_sha256: str,
) -> dict[str, Any]:
    """Reject infrastructure faults before accepting an observer result.

    Candidate-level failures remain valid observations: a candidate may exit
    non-zero (``completed``) or hit its declared timeout (``timed_out``).
    Broker launch, cleanup, and shutdown failures instead invalidate the
    replay, even if the harness managed to write syntactically valid JSON.
    """

    try:
        return validate_candidate_execution_ledger(
            path,
            expected_limit=expected_limit,
            expected_stage1_id=expected_stage1_id,
            expected_executable_sha256=expected_executable_sha256,
        )
    except RuntimeInfrastructureError as exc:
        raise ReplayInfrastructureError(f"replay {exc}") from exc
    except RuntimeValidationError as exc:
        raise ReplayError(f"replay {exc}") from exc


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _atomic_write(path: Path, value: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _atomic_write_json(path: Path, value: Mapping[str, Any]) -> None:
    rendered = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _atomic_write(path, rendered.encode("utf-8"))


def _safe_relative(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ReplayError(f"{label} must be a non-empty relative path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path == PurePosixPath(".")
        or ".." in path.parts
        or path.as_posix() != value
        or "\\" in value
    ):
        raise ReplayError(f"{label} must be a safe relative POSIX path: {value!r}")
    return value


def _contract(value: Mapping[str, Any] | Any) -> Mapping[str, Any]:
    contract = getattr(value, "contract", value)
    if not isinstance(contract, Mapping):
        raise TypeError("task contract must be a mapping or TaskPack-like object")
    return contract


def _result_file(value: Mapping[str, Any] | Any) -> str:
    contract = _contract(value)
    result = _safe_relative(contract.get("result_file"), "result_file")
    path = PurePosixPath(result)
    if result == "run_stage2_tests.sh" or path.parts[:1] == ("stage2_tests",):
        raise ReplayError("result_file conflicts with the sealed harness paths")
    return result


def _source_entries(root: Path, relative_root: str) -> tuple[list[dict[str, Any]], int, int]:
    """Inspect a tree without following links and enforce regular-file inputs."""

    entries: list[dict[str, Any]] = []
    file_count = 0
    total_bytes = 0
    stack: list[tuple[Path, str]] = [(root, relative_root)]
    while stack:
        current, relative = stack.pop()
        try:
            info = current.lstat()
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISLNK(info.st_mode):
                raise HarnessSealError(f"harness path is a symlink: {relative}")
            if stat.S_ISDIR(info.st_mode):
                entries.append({"path": relative, "kind": "directory", "mode": mode})
                children = sorted(
                    current.iterdir(), key=lambda path: path.name, reverse=True
                )
                for child in children:
                    child_relative = f"{relative}/{child.name}"
                    stack.append((child, child_relative))
                continue
            if not stat.S_ISREG(info.st_mode):
                raise HarnessSealError(
                    f"harness path is not a regular file: {relative}"
                )
            digest = sha256_file(current)
        except OSError as exc:
            raise HarnessSealError(
                f"harness path cannot be read safely: {relative}: {exc}"
            ) from exc
        file_count += 1
        total_bytes += info.st_size
        entries.append(
            {
                "path": relative,
                "kind": "file",
                "mode": mode,
                "size": info.st_size,
                "sha256": digest,
            }
        )
    entries.sort(key=lambda entry: str(entry["path"]))
    return entries, file_count, total_bytes


def _sealed_entries(root: Path) -> tuple[list[dict[str, Any]], int, int]:
    script = root / "run_stage2_tests.sh"
    tests = root / "stage2_tests"
    script_entries, script_count, script_bytes = _source_entries(
        script, "run_stage2_tests.sh"
    )
    test_entries, test_count, test_bytes = _source_entries(tests, "stage2_tests")
    entries = sorted(script_entries + test_entries, key=lambda entry: str(entry["path"]))
    return entries, script_count + test_count, script_bytes + test_bytes


def _tree_sha256(entries: list[dict[str, Any]]) -> str:
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return _sha256_bytes(canonical.encode("utf-8"))


def _readonly_mode(path: Path, *, force_executable: bool = False) -> int:
    mode = stat.S_IMODE(path.stat().st_mode)
    executable = mode & 0o111
    if force_executable:
        executable |= 0o111
    return 0o444 | executable


def _make_seal_readonly(root: Path) -> None:
    files: list[Path] = []
    directories: list[Path] = []
    for path in root.rglob("*"):
        info = path.lstat()
        if stat.S_ISREG(info.st_mode):
            files.append(path)
        elif stat.S_ISDIR(info.st_mode):
            directories.append(path)
        else:
            raise HarnessSealError(
                f"sealed harness contains an unsupported path: {path.relative_to(root)}"
            )
    for path in files:
        path.chmod(
            _readonly_mode(
                path,
                force_executable=path.relative_to(root).as_posix()
                == "run_stage2_tests.sh",
            )
        )
    for path in sorted(directories, key=lambda value: len(value.parts), reverse=True):
        path.chmod(0o555)
    root.chmod(0o555)


def seal_harness(
    output_workspace: Path | str,
    seal_dir: Path | str,
    *,
    max_files: int = DEFAULT_MAX_HARNESS_FILES,
    max_bytes: int = DEFAULT_MAX_HARNESS_BYTES,
) -> dict[str, Any]:
    """Seal one agent-produced harness while excluding its observation.

    ``output_workspace`` is the evaluator-owned export of the Stage2
    submission (the v5 pipeline uses ``attempt/submission``).  The returned
    dictionary and ``seal_manifest.json`` contain only JSON-native provenance
    values; the agent observation is never sealed.
    """

    source = Path(output_workspace).expanduser().resolve()
    destination = Path(seal_dir).expanduser().resolve()
    if max_files < 1 or max_bytes < 1:
        raise ValueError("harness limits must be positive")
    if not source.is_dir():
        raise HarnessSealError(f"Stage2 output workspace does not exist: {source}")
    if destination.exists():
        raise FileExistsError(f"refusing to replace harness seal: {destination}")
    if destination == source or destination.is_relative_to(source):
        raise HarnessSealError("harness seal must be outside the Stage2 output workspace")

    script = source / "run_stage2_tests.sh"
    tests = source / "stage2_tests"
    if script.is_symlink() or not script.is_file():
        raise HarnessSealError("run_stage2_tests.sh must be a regular file")
    if not (script.stat().st_mode & 0o111):
        raise HarnessSealError("run_stage2_tests.sh must be executable")
    if tests.is_symlink() or not tests.is_dir():
        raise HarnessSealError("stage2_tests must be a regular directory")

    source_entries, file_count, total_bytes = _sealed_entries(source)
    if file_count > max_files:
        raise HarnessSealError(
            f"harness has {file_count} files; limit is {max_files}"
        )
    if total_bytes > max_bytes:
        raise HarnessSealError(
            f"harness has {total_bytes} bytes; limit is {max_bytes}"
        )

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.parent / f".{destination.name}.{uuid.uuid4().hex}.tmp"
    temporary.mkdir(mode=0o700)
    try:
        shutil.copy2(script, temporary / "run_stage2_tests.sh", follow_symlinks=False)
        shutil.copytree(tests, temporary / "stage2_tests", symlinks=False)
        _make_seal_readonly(temporary)

        sealed_entries, sealed_count, sealed_bytes = _sealed_entries(temporary)
        if sealed_count != file_count or sealed_bytes != total_bytes:
            raise HarnessSealError("sealed harness size changed while copying")
        # Modes intentionally change to a read-only representation, so compare
        # the content identities rather than the complete entry dictionaries.
        source_content = {
            (entry["path"], entry.get("size"), entry.get("sha256"))
            for entry in source_entries
            if entry["kind"] == "file"
        }
        sealed_content = {
            (entry["path"], entry.get("size"), entry.get("sha256"))
            for entry in sealed_entries
            if entry["kind"] == "file"
        }
        if source_content != sealed_content:
            raise HarnessSealError("sealed harness bytes differ from the submission")

        manifest: dict[str, Any] = {
            "schema_version": SEAL_SCHEMA,
            "created_at": _utc_now(),
            "source_workspace": str(source),
            "seal_dir": str(destination),
            "entrypoint": "run_stage2_tests.sh",
            "test_root": "stage2_tests",
            "file_count": sealed_count,
            "total_bytes": sealed_bytes,
            "max_files": max_files,
            "max_bytes": max_bytes,
            "tree_sha256": _tree_sha256(sealed_entries),
            "entries": sealed_entries,
            "agent_result_included": False,
        }
        # Temporarily restore root write permission to publish the manifest,
        # then make the complete seal read-only again.
        temporary.chmod(0o755)
        _atomic_write_json(temporary / "seal_manifest.json", manifest)
        _make_seal_readonly(temporary)
        temporary.replace(destination)
    finally:
        if temporary.exists():
            # This path is only reached on a failed seal.  Restore permissions
            # so cleanup does not obscure the original validation error.
            for path in sorted(
                temporary.rglob("*"), key=lambda value: len(value.parts), reverse=True
            ):
                try:
                    if path.is_dir() and not path.is_symlink():
                        path.chmod(0o700)
                    elif not path.is_symlink():
                        path.chmod(0o600)
                except OSError:
                    pass
            try:
                temporary.chmod(0o700)
            except OSError:
                pass
            shutil.rmtree(temporary, ignore_errors=True)

    result = verify_sealed_harness(destination)
    result["manifest_path"] = str(destination / "seal_manifest.json")
    result["manifest_sha256"] = sha256_file(destination / "seal_manifest.json")
    return result


def verify_sealed_harness(seal_dir: Path | str) -> dict[str, Any]:
    """Fail closed if a previously sealed harness changed on disk."""

    root = Path(seal_dir).expanduser().resolve()
    manifest_path = root / "seal_manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HarnessSealError(f"invalid harness seal manifest: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != SEAL_SCHEMA:
        raise HarnessSealError("unsupported harness seal manifest")
    entries, file_count, total_bytes = _sealed_entries(root)
    if any(int(entry["mode"]) & 0o222 for entry in entries):
        raise HarnessSealError("sealed harness contains a writable path")
    if stat.S_IMODE(root.stat().st_mode) & 0o222:
        raise HarnessSealError("sealed harness root is writable")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise HarnessSealError("seal_manifest.json must be a regular file")
    if stat.S_IMODE(manifest_path.stat().st_mode) & 0o222:
        raise HarnessSealError("seal_manifest.json is writable")
    expected = {
        "file_count": file_count,
        "total_bytes": total_bytes,
        "tree_sha256": _tree_sha256(entries),
        "entries": entries,
    }
    for field, value in expected.items():
        if manifest.get(field) != value:
            raise HarnessSealError(f"sealed harness {field} differs from its manifest")
    return dict(manifest)


def _resolve_image_id(docker_executable: str, task_image: str) -> str:
    completed = subprocess.run(
        [docker_executable, "image", "inspect", "--format", "{{.Id}}", task_image],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if completed.returncode:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise ReplayInfrastructureError(
            f"cannot inspect replay image {task_image!r}: {detail}"
        )
    image_id = completed.stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ReplayInfrastructureError(
            f"Docker returned an invalid image id: {image_id!r}"
        )
    return image_id


def _task_value(task: Mapping[str, Any] | Any, name: str, default: Any = None) -> Any:
    contract = getattr(task, "contract", task)
    if not isinstance(contract, Mapping):
        raise ReplayError("task must be a mapping or TaskPack-like object")
    return contract.get(name, default)


def _decode_runtime_stream(value: Any) -> bytes:
    try:
        return decode_runtime_stream(value)
    except RuntimeValidationError as exc:
        raise ReplayError(str(exc)) from exc


def _validate_fixed_replay_limits(
    *,
    timeout_seconds: float,
    cpus: float,
    memory: str,
    pids_limit: int,
    tmpfs_size: str,
    max_result_bytes: int,
    max_log_bytes: int,
) -> None:
    expected = replay_limits()
    supplied = {
        "timeout_seconds": timeout_seconds,
        "cpus": cpus,
        "memory": memory,
        "pids_limit": pids_limit,
        "tmpfs_size": tmpfs_size,
        "max_result_bytes": max_result_bytes,
        "max_log_bytes": max_log_bytes,
    }
    official = {
        "timeout_seconds": expected["timeout_seconds"],
        "cpus": expected["cpus"],
        "memory": expected["memory"],
        "pids_limit": expected["pids_limit"],
        "tmpfs_size": expected["tmpfs_size"],
        "max_result_bytes": expected["max_result_bytes"],
        "max_log_bytes": expected["max_log_bytes"],
    }
    for name, value in supplied.items():
        if value != official[name]:
            raise ReplayError(
                f"replay {name} differs from the official protocol: "
                f"{value!r} != {official[name]!r}"
            )


def _run_v5_replay_locked(
    *,
    repetition: int,
    seal: Path,
    seal_metadata: Mapping[str, Any],
    canonical_stage1: Path,
    stage1_identity: Mapping[str, Any] | None,
    stage1_id: str,
    task: Mapping[str, Any] | Any,
    task_image_id: str,
    runner_image_id: str | None,
    support_bundle: Path,
    replay_dir: Path,
    docker_executable: str,
    resource_pool: AttemptResourcePool,
    timeout_seconds: float,
) -> tuple[dict[str, Any], bytes]:
    replay_dir.mkdir(parents=True)
    result_file = _result_file(task)
    required_starts = getattr(
        task,
        "required_candidate_starts_per_observer_run",
        _task_value(task, "required_candidate_starts_per_observer_run"),
    )
    candidate_limit = replay_candidate_limit(required_starts)
    try:
        with Stage1Reference(
            canonical_stage1,
            executable_sha256_provider=lambda: docker_executable_sha256(
                canonical_stage1,
                task_image_id,
                docker_executable=docker_executable,
                resource_pool=resource_pool,
            ),
        ) as reference:
            current_identity = reference.identity.to_dict()
            if stage1_identity is not None and dict(stage1_identity) != current_identity:
                raise ReplayInfrastructureError(
                    "canonical Stage1 identity changed before replay"
                )
            runtime = AttemptRuntime(
                stage1_reference=reference,
                stage1_id=stage1_id,
                task_image_id=task_image_id,
                runner_image_id=runner_image_id,
                support_bundle=support_bundle,
                support_files=tuple(
                    str(item) for item in (_task_value(task, "support_files", []) or [])
                ),
                result_file=result_file,
                candidate_limit=candidate_limit,
                attempt_dir=replay_dir,
                phase="replay",
                docker_executable=docker_executable,
                resource_pool=resource_pool,
                harness_timeout_seconds=timeout_seconds,
            )
            try:
                with runtime:
                    observed = runtime.run_sealed_harness(
                        seal,
                        seal_metadata=seal_metadata,
                    )
                runtime_snapshot = dict(runtime.serialize())
            except HarnessExecutionError as exc:
                raise ReplayError(f"harness replay {repetition} failed: {exc}") from exc
            except AttemptRuntimeError as exc:
                raise ReplayInfrastructureError(
                    f"harness replay {repetition} infrastructure failed: {exc}"
                ) from exc
    except HarnessExecutionError as exc:
        raise ReplayError(f"harness replay {repetition} failed: {exc}") from exc
    except AttemptRuntimeError as exc:
        raise ReplayInfrastructureError(
            f"harness replay {repetition} infrastructure failed: {exc}"
        ) from exc
    except Stage1ReferenceError as exc:
        raise ReplayInfrastructureError(
            f"harness replay {repetition} cannot authenticate Stage1: {exc}"
        ) from exc

    _verify_replay_execution_ledger(
        replay_dir / "ledgers" / "replay.json",
        expected_limit=candidate_limit,
        expected_stage1_id=stage1_id,
        expected_executable_sha256=current_identity["executable_sha256"],
    )

    if int(observed.get("exit_code", 1)) != 0 or not observed.get("result_available"):
        raise ReplayError(f"harness replay {repetition} did not produce a result")
    budget = observed.get("candidate_budget")
    # A clean replay is also an admission test for the submitted observer:
    # it must actually exercise the fixed candidate once for every public
    # scenario slot.  Merely staying below the limit would allow a harness to
    # reconstruct an answer from the support specification without testing
    # Stage1 at all.  The golden observer is required to consume exactly the
    # same M starts, so replay uses the same strict equality gate.
    if not isinstance(budget, Mapping):
        raise ReplayError(
            f"harness replay {repetition} did not report its candidate budget"
        )
    try:
        budget_limit = int(budget.get("limit", -1))
        budget_used = int(budget.get("used", -1))
        budget_rejected = int(budget.get("rejected", 0))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ReplayError(
            f"harness replay {repetition} reported an invalid candidate budget"
        ) from exc
    if (
        budget_limit != candidate_limit
        or budget_used != candidate_limit
        or budget_rejected != 0
    ):
        raise ReplayError(
            f"harness replay {repetition} did not consume exactly {candidate_limit} "
            "candidate starts"
        )
    data = _decode_runtime_stream(observed.get("result"))
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReplayError(f"harness replay {repetition} produced invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise ReplayError(f"harness replay {repetition} result must be a JSON object")
    result_path = replay_dir / "result.json"
    _atomic_write(result_path, data)
    metadata: dict[str, Any] = {
        "repetition": repetition,
        "status": "completed",
        "result_path": str(result_path),
        "result_bytes": len(data),
        "result_sha256": _sha256_bytes(data),
        "harness_tree_sha256": observed.get("harness_tree_sha256"),
        "exit_code": observed.get("exit_code"),
        "elapsed_seconds": observed.get("elapsed_seconds"),
        "candidate_budget": budget,
        "runtime": runtime_snapshot,
        "ledger": str(replay_dir / "ledgers" / "replay.json"),
        "cleanup_receipt": str(replay_dir / "cleanup_replay.json"),
        "source_visible": False,
        "real_executable_visible": False,
    }
    _atomic_write_json(replay_dir / "replay_metadata.json", metadata)
    return metadata, data


def _run_v5_replay(
    *,
    repetition: int,
    seal: Path,
    seal_metadata: Mapping[str, Any],
    canonical_stage1: Path,
    stage1_identity: Mapping[str, Any] | None,
    stage1_id: str,
    task: Mapping[str, Any] | Any,
    task_image_id: str,
    runner_image_id: str | None,
    support_bundle: Path,
    replay_dir: Path,
    docker_executable: str,
    resource_pool: AttemptResourcePool,
    timeout_seconds: float,
) -> tuple[dict[str, Any], bytes]:
    """Cover Stage1 authentication and the replay runtime with one permit."""

    with resource_pool.attempt_slot():
        return _run_v5_replay_locked(
            repetition=repetition,
            seal=seal,
            seal_metadata=seal_metadata,
            canonical_stage1=canonical_stage1,
            stage1_identity=stage1_identity,
            stage1_id=stage1_id,
            task=task,
            task_image_id=task_image_id,
            runner_image_id=runner_image_id,
            support_bundle=support_bundle,
            replay_dir=replay_dir,
            docker_executable=docker_executable,
            resource_pool=resource_pool,
            timeout_seconds=timeout_seconds,
        )


def run_harness_replays(
    sealed_harness: Path | str,
    canonical_stage1: Path | str,
    task: Mapping[str, Any] | Any,
    *,
    task_image: str,
    replay_root: Path | str,
    support_bundle: Path | str,
    stage1_id: str | None = None,
    stage1_identity: Mapping[str, Any] | None = None,
    docker_executable: str = "docker",
    image_id: str | None = None,
    runner_image_id: str | None = None,
    timeout_seconds: float = DEFAULT_REPLAY_TIMEOUT_SECONDS,
    cpus: float = DEFAULT_REPLAY_CPUS,
    memory: str = DEFAULT_REPLAY_MEMORY,
    pids_limit: int = DEFAULT_REPLAY_PIDS,
    tmpfs_size: str = DEFAULT_TMPFS_SIZE,
    max_result_bytes: int = DEFAULT_MAX_RESULT_BYTES,
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
    container_uid: int | None = None,
    container_gid: int | None = None,
    resource_pool: AttemptResourcePool = GLOBAL_RESOURCE_POOL,
) -> dict[str, Any]:
    """Run one sealed harness twice in independent model-free v5 attempts."""

    _validate_fixed_replay_limits(
        timeout_seconds=timeout_seconds,
        cpus=cpus,
        memory=memory,
        pids_limit=pids_limit,
        tmpfs_size=tmpfs_size,
        max_result_bytes=max_result_bytes,
        max_log_bytes=max_log_bytes,
    )
    if container_uid not in (None, 1000) or container_gid not in (None, 65532):
        raise ReplayError("official replay uses fixed runner uid/gid 1000:65532")
    seal = Path(sealed_harness).expanduser().resolve()
    canonical = Path(canonical_stage1).expanduser().resolve()
    support = Path(support_bundle).expanduser().resolve()
    root = Path(replay_root).expanduser().resolve()
    if root.exists():
        raise FileExistsError(f"refusing to replace replay directory: {root}")
    if not canonical.is_dir() or not (canonical / "executable").is_file():
        raise ReplayInfrastructureError(
            f"invalid canonical Stage1 workspace: {canonical}"
        )
    if not support.is_dir():
        raise ReplayInfrastructureError(f"invalid replay support bundle: {support}")
    seal_metadata = verify_sealed_harness(seal)
    result_file = _result_file(task)
    resolved_image_id = image_id or _resolve_image_id(docker_executable, task_image)
    if not _IMAGE_ID.fullmatch(resolved_image_id):
        raise ReplayInfrastructureError(
            f"invalid replay image id: {resolved_image_id!r}"
        )
    try:
        with resource_pool.attempt_slot():
            with Stage1Reference(
                canonical,
                executable_sha256_provider=lambda: docker_executable_sha256(
                    canonical,
                    resolved_image_id,
                    docker_executable=docker_executable,
                    resource_pool=resource_pool,
                ),
            ) as reference:
                identity = reference.identity.to_dict()
    except Stage1ReferenceError as exc:
        raise ReplayInfrastructureError(
            f"cannot authenticate canonical Stage1: {exc}"
        ) from exc
    if stage1_identity is not None and dict(stage1_identity) != identity:
        raise ReplayInfrastructureError(
            "canonical Stage1 identity does not match the prepared manifest"
        )
    canonical_stage1_id = stage1_id or f"st1_{identity['tree_sha256'][:16]}"

    root.mkdir(parents=True)
    replay_metadata: list[dict[str, Any]] = []
    replay_results: list[bytes] = []
    for repetition in (1, 2):
        metadata, data = _run_v5_replay(
            repetition=repetition,
            seal=seal,
            seal_metadata=seal_metadata,
            canonical_stage1=canonical,
            stage1_identity=identity,
            stage1_id=canonical_stage1_id,
            task=task,
            task_image_id=resolved_image_id,
            runner_image_id=runner_image_id,
            support_bundle=support,
            replay_dir=root / f"replay-{repetition}",
            docker_executable=docker_executable,
            resource_pool=resource_pool,
            timeout_seconds=timeout_seconds,
        )
        replay_metadata.append(metadata)
        replay_results.append(data)
    if replay_results[0] != replay_results[1]:
        raise ReplayError("the two harness replay results are not byte-identical")

    scored_result = root / "scored_result.json"
    _atomic_write(scored_result, replay_results[0])
    provenance: dict[str, Any] = {
        "schema_version": REPLAY_SCHEMA,
        "created_at": _utc_now(),
        "status": "completed",
        "model_invocations": 0,
        "agent_result_used": False,
        "byte_identical": True,
        "task_image": task_image,
        "image_id": resolved_image_id,
        "runner_image_id": runner_image_id or resolved_image_id,
        "canonical_stage1_path": str(canonical),
        "canonical_stage1_identity": identity,
        "stage1_id": canonical_stage1_id,
        "support_bundle": str(support),
        "support_bundle_snapshot_sha256": snapshot_sha256(snapshot_workspace(support)),
        "executable_sha256": identity["executable_sha256"],
        "sealed_harness": str(seal),
        "sealed_harness_tree_sha256": seal_metadata["tree_sha256"],
        "result_file": result_file,
        "scored_result": str(scored_result),
        "scored_result_bytes": len(replay_results[0]),
        "scored_result_sha256": _sha256_bytes(replay_results[0]),
        "replays": replay_metadata,
        "executor_security": executor_security(),
        "sandbox": {
            "network": "none",
            "rootfs_read_only": True,
            "workspace_read_only": True,
            "sealed_harness_read_only": True,
            "stage1_direct_read_only": True,
            "stage1_copied": False,
            "runner_capabilities": "none",
            "executor_control_capabilities": executor_security()["docker_cap_add"],
            **sandbox_compatibility(),
            "runner_user": "1000:65532",
            "executor_control_user": "0:0",
            "cpus": cpus,
            "memory": memory,
            "pids_limit": pids_limit,
            "tmpfs_size": tmpfs_size,
            "timeout_seconds": timeout_seconds,
            "max_log_bytes": max_log_bytes,
        },
    }
    _atomic_write_json(root / "replay_provenance.json", provenance)
    return provenance


def seal_and_replay(
    output_workspace: Path | str,
    canonical_stage1: Path | str,
    task: Mapping[str, Any] | Any,
    *,
    seal_dir: Path | str,
    replay_root: Path | str,
    task_image: str,
    support_bundle: Path | str,
    **replay_kwargs: Any,
) -> dict[str, Any]:
    """Seal one submission and run the official model-free replay pair."""

    seal_metadata = seal_harness(output_workspace, seal_dir)
    replay_metadata = run_harness_replays(
        seal_dir,
        canonical_stage1,
        task,
        task_image=task_image,
        replay_root=replay_root,
        support_bundle=support_bundle,
        **replay_kwargs,
    )
    return {"seal": seal_metadata, "replay": replay_metadata}


__all__ = [
    "DEFAULT_MAX_HARNESS_BYTES",
    "DEFAULT_MAX_HARNESS_FILES",
    "DEFAULT_MAX_LOG_BYTES",
    "DEFAULT_MAX_RESULT_BYTES",
    "DEFAULT_REPLAY_CPUS",
    "DEFAULT_REPLAY_MEMORY",
    "DEFAULT_REPLAY_PIDS",
    "DEFAULT_REPLAY_TIMEOUT_SECONDS",
    "DEFAULT_TMPFS_SIZE",
    "HarnessSealError",
    "ReplayError",
    "REPLAY_SCHEMA",
    "SEAL_SCHEMA",
    "run_harness_replays",
    "seal_and_replay",
    "seal_harness",
    "verify_sealed_harness",
]
