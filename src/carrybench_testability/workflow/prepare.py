"""Prepare one legacy v17 golden-observer experiment over a canonical Stage1.

Preparation never copies, chmods, chowns, or otherwise touches the supplied
Stage1 tree.  It records a full-tree identity for that canonical read-only
reference, freezes only the small task/support inputs, and runs the hidden
golden observer twice through the exact metered runtime used for scored replay.

Deprecated for new experiments; see ``coverage_pipeline``.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Mapping

from .attempt_runtime import (
    CLEANUP_SCHEMA,
    RUNTIME_SCHEMA,
    AttemptRuntime,
    AttemptRuntimeError,
    HarnessExecutionError,
)
from .hidden import (
    HIDDEN_CASE_SET_ID,
    build_hidden_spec,
    hidden_seed_sha256,
    hidden_spec_sha256,
    load_or_create_hidden_seed,
    materialize_hidden_bundle,
    validate_workspace_support_spec,
)
from .golden_contract import validate_trusted_golden_result
from .identity import require_current_stage2_identity, resolve_stage2_identity
from .protocol import (
    HIDDEN_REPLAY_INPUTS,
    PROTOCOL_MODE,
    PROTOCOL_VERSION,
    REPLAY_INPUT_POLICY,
    REPLAY_VERSION,
    SANDBOX_VERSION,
    authoring_budget_policy,
    candidate_budget_limits,
    execution_limits,
    executor_security,
    replay_limits,
    sandbox_compatibility,
    source_limits,
    stage2_limits,
    submission_limits,
    tool_policy,
)
from .registry import compatible_tasks, discover_instance, load_registry, resolve_workspace_path
from .resource_cleanup import (
    OWNER_TOKEN_PATTERN,
    PREPARE_TEMP_SCHEMA,
    ResourceCleanupError,
    create_managed_temp_directory,
    reap_managed_temp_directories,
    release_managed_temp_marker,
    remove_owned_directory,
)
from .resource_pool import GLOBAL_RESOURCE_POOL
from .runtime_validation import (
    RuntimeValidationError,
    decode_runtime_stream,
    validate_candidate_execution_ledger,
)
from .stage1_reference import (
    Stage1Reference,
    docker_executable_sha256,
    stage1_admission_policy,
)
from .submission_store import SubmissionStore
from .task_bank import (
    load_task_bank,
    require_current_task_bank,
    require_task_bank_stage2_identity,
    select_task_bank_case,
)
from .task import (
    TaskPack,
    build_prompt,
    build_system_prompt,
    load_task_pack,
    overlay_support_files,
    sha256_file,
    sha256_text,
    snapshot_sha256,
    snapshot_workspace,
    task_bundle_sha256,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_ROOT = PROJECT_ROOT / "configs"
RUN_ROOT = PROJECT_ROOT / "runs"
REPORT_ROOT = PROJECT_ROOT / "reports"
LOG_ROOT = PROJECT_ROOT / "logs"
PRIVATE_ROOT = PROJECT_ROOT / "private"
SAFE_EXPERIMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
CONFIG_SCHEMA = "pb-testability-config-v6"
MANIFEST_SCHEMA = "pb-testability-run-v6"
GOLDEN_EXECUTION_CONTRACT = "attempt_runtime_scored_replay_v3"
GOLDEN_REPLAYS = 2
_GENERATED_TASK_DIRS = {"analysis", "runs", "__pycache__", ".pytest_cache"}
_FORBIDDEN_STAGE1_COPY_NAMES = frozenset(
    {"frozen_stage1", "prepared_stage1", "replay_stage1", "preload", "workspace"}
)
IMAGE_INSPECT_TIMEOUT_SECONDS = 60
IMMUTABLE_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
GOLDEN_HARNESS_DIR = "trusted_golden_harness"
GOLDEN_HARNESS_SEAL = "trusted_golden_harness_seal.json"
GOLDEN_REPLAY_DIR = "golden_replays"
GOLDEN_SUPPORT_MODULE = PROJECT_ROOT / "tasks" / "golden_observer_support.py"
GOLDEN_DECLARATIVE_OBSERVER_MODULE = (
    PROJECT_ROOT / "tasks" / "declarative_observer.py"
)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically replace one file without exposing a partial JSON artifact."""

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


def _resolve_registry_path(value: str | Path | None) -> Path | None:
    return None if value is None else Path(value).expanduser().resolve()


def _json_snapshot(value: Mapping[str, Any]) -> dict[str, Any]:
    """Return the exact JSON representation persisted in config/manifest."""

    rendered = json.dumps(dict(value), sort_keys=True, ensure_ascii=False)
    loaded = json.loads(rendered)
    if not isinstance(loaded, dict):  # pragma: no cover - Mapping guarantees this.
        raise TypeError("policy snapshot must be an object")
    return loaded


def _validate_golden_timeout(value: Any) -> float:
    """Keep golden preparation within the fixed replay resource envelope."""

    maximum = float(replay_limits()["timeout_seconds"])
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or not 0 < float(value) <= maximum
    ):
        raise ValueError(
            "golden_timeout_seconds must be a finite positive number no greater "
            f"than the official replay limit ({maximum:g})"
        )
    return float(value)


def _validate_task_image_pins(
    value: Mapping[str, str] | None,
    *,
    required_tags: set[str],
    field: str = "task_image_pins",
) -> dict[str, str] | None:
    """Validate an optional exact tag-to-immutable-ID launch mapping."""

    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object or null")
    if any(not isinstance(tag, str) or not tag for tag in value):
        raise ValueError(f"{field} keys must be non-empty image tags")
    if set(value) != required_tags:
        missing = sorted(required_tags - set(value))
        extra = sorted(set(value) - required_tags)
        raise ValueError(
            f"{field} must cover the exact selected task-image set "
            f"(missing={missing}, extra={extra})"
        )
    pins: dict[str, str] = {}
    for tag in sorted(required_tags):
        image_id = value[tag]
        if not isinstance(image_id, str) or not IMMUTABLE_IMAGE_ID.fullmatch(image_id):
            raise ValueError(
                f"{field}[{tag!r}] must be a canonical lowercase Docker sha256 ID"
            )
        pins[tag] = image_id
    return pins


def make_launch_plan(
    *,
    experiment_id: str,
    st1_path: Path | str,
    model_profile: str,
    repetitions: int,
    instance_id: str | None = None,
    requested_tasks: list[str] | None = None,
    hard_sandbox: bool = True,
    anonymous_stage1: bool = True,
    golden_timeout_seconds: float = 900.0,
    registry_path: Path | str | None = None,
    task_bank_path: Path | str | None = None,
    task_image_pins: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve a launch request without reading executable bytes or writing files."""

    identifier = validate_experiment_id(experiment_id)
    if not isinstance(model_profile, str) or not model_profile.strip():
        raise ValueError("model_profile must be a non-empty string")
    stage2_identity = resolve_stage2_identity(model_profile.strip())
    if not isinstance(repetitions, int) or repetitions < 1:
        raise ValueError("repetitions must be at least 1")
    golden_timeout_seconds = _validate_golden_timeout(golden_timeout_seconds)
    if hard_sandbox is not True:
        raise ValueError("official testability runs require hard_sandbox=True")
    if anonymous_stage1 is not True:
        raise ValueError("official testability runs require anonymous_stage1=True")

    registry_source = _resolve_registry_path(registry_path)
    registry = load_registry(registry_source)
    workspace = resolve_workspace_path(st1_path)
    # Admission and full-tree hashing happen in ``prepare_experiment``.  The
    # launch plan only resolves the canonical path and freezes all policies so
    # a later resume cannot silently pick up a different protocol.
    instance = discover_instance(workspace, explicit=instance_id, registry=registry)
    task_bank = None
    if task_bank_path is not None:
        loaded_bank = load_task_bank(task_bank_path, registry=registry)
        task_bank = select_task_bank_case(
            loaded_bank,
            instance_id=instance,
            requested_tasks=requested_tasks,
        )
        require_task_bank_stage2_identity(task_bank, stage2_identity)
        selected = compatible_tasks(instance, task_bank["task_ids"], registry=registry)
    else:
        selected = compatible_tasks(instance, requested_tasks, registry=registry)
    paths = experiment_paths(identifier)
    budget_limits = {
        task.task_id: candidate_budget_limits(
            load_task_pack(task.task_dir).required_candidate_starts_per_observer_run
        )
        for task in selected
    }
    image_tags = {task.task_image for task in selected}
    explicit_image_pins = _validate_task_image_pins(
        task_image_pins,
        required_tags=image_tags,
    )
    return {
        "schema_version": CONFIG_SCHEMA,
        "experiment_id": identifier,
        "st1_path": str(workspace),
        "instance_id": instance,
        "tasks": [task.task_id for task in selected],
        "task_bank": task_bank,
        "task_images": {task.task_id: task.task_image for task in selected},
        "task_image_pins": explicit_image_pins,
        "model_profile": model_profile.strip(),
        "stage2_identity": stage2_identity,
        "repetitions": repetitions,
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "sandbox_version": SANDBOX_VERSION,
        "replay_version": REPLAY_VERSION,
        "stage2_limits": stage2_limits(),
        "replay_limits": replay_limits(),
        "tool_policy": _json_snapshot(tool_policy()),
        "source_limits": _json_snapshot(source_limits()),
        "stage1_admission_policy": _json_snapshot(stage1_admission_policy()),
        "submission_limits": _json_snapshot(submission_limits()),
        "authoring_budget_policy": _json_snapshot(authoring_budget_policy()),
        "execution_limits": _json_snapshot(execution_limits()),
        "executor_security": _json_snapshot(executor_security()),
        "candidate_budget_limits": budget_limits,
        "sandbox_compatibility": sandbox_compatibility(),
        "replay_required": True,
        "hidden_replay_inputs": HIDDEN_REPLAY_INPUTS,
        "replay_input_policy": REPLAY_INPUT_POLICY,
        "hidden_case_set_id": HIDDEN_CASE_SET_ID,
        "golden_replays": GOLDEN_REPLAYS,
        "golden_timeout_seconds": golden_timeout_seconds,
        "anonymous_stage1": bool(anonymous_stage1),
        "hard_sandbox": bool(hard_sandbox),
        "registry_path": str(registry_source) if registry_source else None,
        "paths": {name: str(path) for name, path in paths.items()},
    }


def write_launch_config(plan: Mapping[str, Any]) -> Path:
    """Publish a new launch config, refusing to overwrite an experiment."""

    config_path = Path(str(plan["paths"]["config"]))
    run_dir = Path(str(plan["paths"]["run"]))
    report_dir = Path(str(plan["paths"]["report"]))
    log_dir = Path(str(plan["paths"]["log"]))
    for directory in (run_dir, report_dir, log_dir):
        if directory.exists() and any(directory.iterdir()):
            raise FileExistsError(
                f"refusing to reuse non-empty experiment directory: {directory}"
            )
    config_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = (
        json.dumps(dict(plan), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(config_path, flags, 0o600)
    except FileExistsError as exc:
        raise FileExistsError(
            f"experiment config already exists: {config_path}"
        ) from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        config_path.unlink(missing_ok=True)
        raise
    return config_path


def _config_sha256(config_path: Path) -> str:
    return sha256_file(config_path)


def _resolve_image_id(image: str) -> str:
    """Resolve a mutable local image reference to Docker's immutable image ID."""

    completed = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True,
        text=True,
        timeout=IMAGE_INSPECT_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(f"cannot inspect task image {image!r}: {detail}")
    image_id = completed.stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", image_id):
        raise RuntimeError(
            f"docker returned an invalid image ID for {image!r}: {image_id!r}"
        )
    return image_id.lower()


def load_config(config_path: Path | str) -> tuple[Path, dict[str, Any]]:
    source = Path(config_path).expanduser().resolve()
    config = load_json_object(source)
    if config.get("schema_version") != CONFIG_SCHEMA:
        raise ValueError(f"unsupported testability config schema in {source}")
    validate_experiment_id(str(config.get("experiment_id", "")))
    if int(config.get("repetitions", 0)) < 1:
        raise ValueError(f"{source}: repetitions must be at least 1")
    if config.get("golden_replays", GOLDEN_REPLAYS) != GOLDEN_REPLAYS:
        raise ValueError(f"{source}: golden_replays must be exactly {GOLDEN_REPLAYS}")
    configured_golden_timeout = config.get("golden_timeout_seconds", 900.0)
    try:
        validated_golden_timeout = _validate_golden_timeout(configured_golden_timeout)
    except ValueError as exc:
        raise ValueError(f"{source}: {exc}") from exc
    if configured_golden_timeout != validated_golden_timeout:
        raise ValueError(
            f"{source}: golden_timeout_seconds must be the canonical finite float "
            f"{validated_golden_timeout:g}"
        )
    if not isinstance(config.get("tasks"), list) or not config["tasks"]:
        raise ValueError(f"{source}: tasks must be a non-empty list")
    golden_cost = config.get("golden_cost")
    golden_budget_policy = config.get("authoring_budget_policy")
    golden_budget = (
        isinstance(golden_cost, Mapping)
        and golden_cost.get("schema_version")
        == "pb-testability-golden-cost-config-v9"
        and isinstance(golden_budget_policy, Mapping)
        and golden_budget_policy.get("schema_version")
        == "pb-testability-golden-cost-authoring-budget-v3"
    )
    required_stage2_limits = stage2_limits()
    if golden_budget:
        agent_step_limit = golden_cost.get("initial_agent_step_limit")
        if (
            isinstance(agent_step_limit, bool)
            or not isinstance(agent_step_limit, int)
            or agent_step_limit < 1
        ):
            raise ValueError(f"{source}: invalid golden-cost agent step limit")
        required_stage2_limits["step_limit"] = agent_step_limit
    required = {
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "sandbox_version": SANDBOX_VERSION,
        "replay_version": REPLAY_VERSION,
        "hard_sandbox": True,
        "anonymous_stage1": True,
        "replay_required": True,
        "stage2_limits": required_stage2_limits,
        "replay_limits": replay_limits(),
        "tool_policy": _json_snapshot(tool_policy()),
        "source_limits": _json_snapshot(source_limits()),
        "stage1_admission_policy": _json_snapshot(stage1_admission_policy()),
        "submission_limits": _json_snapshot(submission_limits()),
        "authoring_budget_policy": _json_snapshot(authoring_budget_policy()),
        "execution_limits": _json_snapshot(execution_limits()),
        "executor_security": _json_snapshot(executor_security()),
        "sandbox_compatibility": sandbox_compatibility(),
        "hidden_replay_inputs": HIDDEN_REPLAY_INPUTS,
        "replay_input_policy": REPLAY_INPUT_POLICY,
        "hidden_case_set_id": HIDDEN_CASE_SET_ID,
    }
    if golden_budget:
        required.pop("authoring_budget_policy")
    for field, expected in required.items():
        if config.get(field) != expected:
            raise ValueError(
                f"{source}: official protocol requires {field}={expected!r}"
            )
    identity = config.get("stage2_identity")
    if not isinstance(identity, dict):
        raise ValueError(f"{source}: stage2_identity must be an object")
    if identity.get("profile_name") != config.get("model_profile"):
        raise ValueError(
            f"{source}: stage2_identity profile differs from model_profile"
        )
    frozen_bank = config.get("task_bank")
    current_bank_images: dict[str, str] | None = None
    if frozen_bank is not None:
        if not isinstance(frozen_bank, Mapping):
            raise ValueError(f"{source}: task_bank must be an object or null")
        registry = load_registry(_resolve_registry_path(config.get("registry_path")))
        try:
            current_bank = require_current_task_bank(frozen_bank, registry=registry)
        except (OSError, ValueError) as exc:
            raise ValueError(f"{source}: task_bank is not current: {exc}") from exc
        if current_bank != dict(frozen_bank):
            raise ValueError(f"{source}: task_bank provenance differs from its manifest")
        try:
            require_task_bank_stage2_identity(current_bank, identity)
        except ValueError as exc:
            raise ValueError(f"{source}: {exc}") from exc
        bank_tasks = current_bank["task_ids"]
        if sorted(str(value) for value in config["tasks"]) != bank_tasks:
            raise ValueError(f"{source}: tasks differ from the exact task-bank selection")
        current_bank_images = {
            task.task_id: task.task_image
            for task in compatible_tasks(
                str(config.get("instance_id", "")),
                bank_tasks,
                registry=registry,
            )
        }
    configured_budgets = config.get("candidate_budget_limits")
    task_ids = [str(value) for value in config["tasks"]]
    configured_images = config.get("task_images")
    if (
        not isinstance(configured_images, dict)
        or set(configured_images) != set(task_ids)
        or any(
            not isinstance(image_tag, str) or not image_tag
            for image_tag in configured_images.values()
        )
    ):
        raise ValueError(f"{source}: task_images must cover every task with an image tag")
    if current_bank_images is not None and configured_images != current_bank_images:
        raise ValueError(f"{source}: task_images differ from the current task bank")
    _validate_task_image_pins(
        config.get("task_image_pins"),
        required_tags=set(configured_images.values()),
        field=f"{source}: task_image_pins",
    )
    if not isinstance(configured_budgets, dict) or set(configured_budgets) != set(
        task_ids
    ):
        raise ValueError(f"{source}: candidate_budget_limits must cover every task")
    for task_id in task_ids:
        value = configured_budgets.get(task_id)
        if not isinstance(value, dict):
            raise ValueError(f"{source}: invalid candidate budget for {task_id}")
        if golden_budget:
            from .golden_cost_protocol import (
                authoring_budget_metadata,
                task_budget_limits,
            )

            required_replay_starts = value.get("hidden_replay_required_starts")
            if (
                isinstance(required_replay_starts, bool)
                or not isinstance(required_replay_starts, int)
                or required_replay_starts < 1
            ):
                raise ValueError(
                    f"{source}: invalid hidden replay budget for {task_id}"
                )
            expected = task_budget_limits(
                candidate_start_limit=golden_cost.get("candidate_start_limit"),
                continuation_candidate_start_limit=golden_cost.get(
                    "continuation_candidate_start_limit"
                ),
                harness_run_limit=golden_cost.get("harness_run_limit"),
                continuation_harness_run_limit=golden_cost.get(
                    "continuation_harness_run_limit"
                ),
                submission_check_limit=golden_cost.get(
                    "submission_check_limit"
                ),
                required_replay_starts=required_replay_starts,
            )
            expected_policy = authoring_budget_metadata(
                candidate_start_limit=golden_cost.get("candidate_start_limit"),
                continuation_candidate_start_limit=golden_cost.get(
                    "continuation_candidate_start_limit"
                ),
                harness_run_limit=golden_cost.get("harness_run_limit"),
                continuation_harness_run_limit=golden_cost.get(
                    "continuation_harness_run_limit"
                ),
                submission_check_limit=golden_cost.get(
                    "submission_check_limit"
                ),
                initial_agent_step_limit=golden_cost.get(
                    "initial_agent_step_limit"
                ),
                continuation_agent_step_limit=golden_cost.get(
                    "continuation_agent_step_limit"
                ),
                agent_step_limit=golden_cost.get("agent_step_limit"),
                required_replay_starts=required_replay_starts,
            )
            if config.get("authoring_budget_policy") != expected_policy:
                raise ValueError(f"{source}: golden-cost authoring budget drift")
        else:
            expected = candidate_budget_limits(
                value.get("required_candidate_starts_per_observer_run")
            )
        if value != expected:
            raise ValueError(f"{source}: candidate budget drift for {task_id}")
    return source, config


def _make_bundle_readable(root: Path) -> None:
    """Make evaluator-owned task/support bundles readable in containers."""

    for path in [root, *sorted(root.rglob("*"))]:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            continue
        mode = stat.S_IMODE(info.st_mode)
        if stat.S_ISDIR(info.st_mode):
            path.chmod(mode | 0o555)
        elif stat.S_ISREG(info.st_mode):
            path.chmod(mode | (0o555 if mode & 0o111 else 0o444))


def _copy_clean_task_bundle(source: Path, target: Path) -> None:
    shutil.copytree(
        source,
        target,
        symlinks=True,
        ignore=shutil.ignore_patterns(*_GENERATED_TASK_DIRS),
    )


def _materialize_support_bundle(pack: TaskPack, target: Path) -> str:
    """Freeze only support files declared by the task contract."""

    target.mkdir(parents=True)
    overlay_support_files(pack, target)
    validate_workspace_support_spec(pack, target)
    _make_bundle_readable(target)
    return snapshot_sha256(snapshot_workspace(target))


def _assert_no_stage1_copies(run_dir: Path) -> None:
    offenders = sorted(
        path.relative_to(run_dir).as_posix()
        for path in run_dir.rglob("*")
        if path.name in _FORBIDDEN_STAGE1_COPY_NAMES
    )
    if offenders:
        raise RuntimeError(
            "run tree contains forbidden Stage1 copy paths: " + ", ".join(offenders)
        )


def _golden_script(pack: TaskPack) -> Path:
    scripts = sorted((pack.task_dir / "requirements" / "golden").glob("test_*.py"))
    if len(scripts) != 1:
        raise RuntimeError(
            f"expected exactly one golden observer in {pack.task_dir}, found {len(scripts)}"
        )
    return scripts[0]


def _validate_golden(path: Path, pack: TaskPack) -> dict[str, Any]:
    value = load_json_object(path)
    validate_trusted_golden_result(pack, value)
    return value


def _golden_runtime_files(pack: TaskPack) -> list[tuple[str, bytes]]:
    """Return the bounded, trusted files needed by one golden observer.

    Only Python files below ``requirements/golden`` are executable support.
    The task-local private-variant declaration is intentionally excluded.  A
    shared bounded-subprocess helper is frozen alongside every task so a later
    workflow update cannot change a prepared golden.
    """

    golden_root = pack.task_dir / "requirements" / "golden"
    files: list[tuple[str, bytes]] = []
    for source in sorted(golden_root.rglob("*.py")):
        info = source.lstat()
        if source.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError(f"golden runtime file is not a private regular file: {source}")
        relative = source.relative_to(golden_root).as_posix()
        files.append((f"stage2_tests/golden/{relative}", source.read_bytes()))
    observer = _golden_script(pack)
    expected_observer = f"stage2_tests/golden/{observer.relative_to(golden_root).as_posix()}"
    if expected_observer not in {path for path, _data in files}:
        raise RuntimeError("golden observer is absent from its runtime bundle")
    shared_modules = (
        ("golden_observer_support.py", GOLDEN_SUPPORT_MODULE),
        ("declarative_observer.py", GOLDEN_DECLARATIVE_OBSERVER_MODULE),
    )
    for name, source in shared_modules:
        try:
            support_info = source.lstat()
        except FileNotFoundError as exc:
            raise RuntimeError(f"missing shared golden observer support: {source}") from exc
        if (
            source.is_symlink()
            or not stat.S_ISREG(support_info.st_mode)
            or support_info.st_nlink != 1
        ):
            raise RuntimeError(
                "shared golden observer support must be a private regular file"
            )
        files.append((f"stage2_tests/golden/{name}", source.read_bytes()))
    files.append((f"stage2_tests/{pack.spec_path.name}", pack.spec_path.read_bytes()))
    return files


def _materialize_trusted_golden_harness(
    pack: TaskPack, task_root: Path
) -> tuple[Path, dict[str, Any]]:
    """Freeze the evaluator-owned golden harness using the submission sealer."""

    harness = task_root / GOLDEN_HARNESS_DIR
    seal_path = task_root / GOLDEN_HARNESS_SEAL
    store_root = task_root / f".golden-store.{uuid.uuid4().hex}.tmp"
    observer = _golden_script(pack)
    observer_runtime = f"/tests/stage2_tests/golden/{observer.name}"
    result = f"/workspace/{pack.result_file}"
    entrypoint = (
        "#!/bin/sh\n"
        "set -eu\n"
        f"exec python3 {shlex.quote(observer_runtime)} /workspace/executable "
        f"--output {shlex.quote(result)}\n"
    )
    try:
        with SubmissionStore(store_root) as store:
            store.write_file("run_stage2_tests.sh", entrypoint)
            for relative, data in _golden_runtime_files(pack):
                store.write_file(relative, data, encoding="bytes")
            seal = dict(store.seal())
            store.export(harness)
        seal["snapshot_sha256"] = snapshot_sha256(snapshot_workspace(harness))
        atomic_write_json(seal_path, seal)
        return harness, seal
    finally:
        shutil.rmtree(store_root, ignore_errors=True)


def _stage1_reference(path: Path, image_id: str) -> Stage1Reference:
    """Open Stage1, using a trusted sidecar only for execute-only artifacts."""

    return Stage1Reference(
        path,
        executable_sha256_provider=lambda: docker_executable_sha256(
            path, image_id, resource_pool=GLOBAL_RESOURCE_POOL
        ),
    )


def _verify_canonical_stage1(
    path: Path, expected: Mapping[str, Any], image_id: str
) -> None:
    """Re-open the path so replacement of the canonical directory is detected."""

    with _stage1_reference(path, image_id) as reference:
        actual = reference.identity.to_dict()
        if actual != dict(expected):
            raise RuntimeError("canonical Stage1 changed during golden preparation")


def _run_trusted_golden_replay_locked(
    *,
    replay: int,
    pack: TaskPack,
    canonical_stage1: Path,
    canonical_stage1_identity: Mapping[str, Any],
    stage1_id: str,
    image: str,
    support_bundle: Path,
    sealed_harness: Path,
    seal_metadata: Mapping[str, Any],
    timeout_seconds: float,
    task_root: Path,
) -> tuple[bytes, dict[str, Any]]:
    """Run one trusted golden through the same broker used by scored replay."""

    declared_starts = pack.required_candidate_starts_per_observer_run
    candidate_limit = pack.replay_candidate_limit
    if candidate_limit != declared_starts:
        raise RuntimeError("golden replay limit differs from declared scenario count")
    if snapshot_sha256(snapshot_workspace(sealed_harness)) != seal_metadata.get(
        "snapshot_sha256"
    ):
        raise RuntimeError("trusted golden harness changed before replay")
    replay_relative = Path(GOLDEN_REPLAY_DIR) / f"replay-{replay}"
    replay_dir = task_root / replay_relative
    try:
        with _stage1_reference(canonical_stage1, image) as reference:
            current_identity = reference.identity.to_dict()
            if current_identity != dict(canonical_stage1_identity):
                raise RuntimeError("canonical Stage1 changed before golden replay")
            runtime = AttemptRuntime(
                stage1_reference=reference,
                stage1_id=stage1_id,
                task_image_id=image,
                support_bundle=support_bundle,
                support_files=pack.support_files,
                result_file=pack.result_file,
                candidate_limit=candidate_limit,
                attempt_dir=replay_dir,
                phase="replay",
                harness_timeout_seconds=timeout_seconds,
            )
            with runtime:
                observed = runtime.run_sealed_harness(
                    sealed_harness,
                    seal_metadata=seal_metadata,
                )
            runtime_snapshot = dict(runtime.serialize())
    except HarnessExecutionError as exc:
        raise RuntimeError(f"golden observer replay {replay} failed: {exc}") from exc
    except AttemptRuntimeError as exc:
        raise RuntimeError(
            f"golden observer replay {replay} infrastructure failed: {exc}"
        ) from exc

    ledger_path = replay_dir / "ledgers" / "replay.json"
    cleanup_path = replay_dir / "cleanup_replay.json"
    try:
        validate_candidate_execution_ledger(
            ledger_path,
            expected_limit=candidate_limit,
            expected_stage1_id=stage1_id,
            expected_executable_sha256=str(
                canonical_stage1_identity["executable_sha256"]
            ),
        )
    except RuntimeValidationError as exc:
        raise RuntimeError(f"golden observer replay {replay} {exc}") from exc
    cleanup = load_json_object(cleanup_path)
    if cleanup.get("schema_version") != CLEANUP_SCHEMA:
        raise RuntimeError(
            f"golden observer replay {replay} cleanup schema is unsupported"
        )
    if cleanup.get("status") != "completed":
        raise RuntimeError(f"golden observer replay {replay} cleanup was incomplete")
    if runtime_snapshot.get("schema_version") != RUNTIME_SCHEMA:
        raise RuntimeError(
            f"golden observer replay {replay} runtime schema is unsupported"
        )
    if int(observed.get("exit_code", 1)) != 0 or not observed.get("result_available"):
        detail = observed.get("log")
        raise RuntimeError(
            f"golden observer replay {replay} did not produce a result: {detail}"
        )
    budget = observed.get("candidate_budget")
    if not isinstance(budget, Mapping):
        raise RuntimeError(f"golden observer replay {replay} omitted its budget")
    try:
        budget_limit = int(budget.get("limit", -1))
        budget_used = int(budget.get("used", -1))
        budget_rejected = int(budget.get("rejected", 0))
    except (TypeError, ValueError, OverflowError) as exc:
        raise RuntimeError(f"golden observer replay {replay} budget is invalid") from exc
    if (
        budget_limit != candidate_limit
        or budget_used != candidate_limit
        or budget_rejected != 0
    ):
        raise RuntimeError(
            f"golden observer replay {replay} did not consume exactly "
            f"M={candidate_limit} candidate starts"
        )
    try:
        data = decode_runtime_stream(observed.get("result"))
    except RuntimeValidationError as exc:
        raise RuntimeError(f"golden observer replay {replay} {exc}") from exc
    diagnostic = replay_dir / "diagnostic" / pack.result_file
    if not diagnostic.is_file() or diagnostic.read_bytes() != data:
        raise RuntimeError(f"golden observer replay {replay} diagnostic result differs")
    evidence = {
        "replay": replay,
        "attempt_dir": replay_relative.as_posix(),
        "ledger": (replay_relative / "ledgers" / "replay.json").as_posix(),
        "ledger_sha256": sha256_file(ledger_path),
        "cleanup_receipt": (replay_relative / "cleanup_replay.json").as_posix(),
        "cleanup_receipt_sha256": sha256_file(cleanup_path),
        "diagnostic_result": (
            replay_relative / "diagnostic" / pack.result_file
        ).as_posix(),
        "result_sha256": hashlib.sha256(data).hexdigest(),
        "harness_tree_sha256": observed.get("harness_tree_sha256"),
        "candidate_budget": dict(budget),
        "runtime_schema": runtime_snapshot.get("schema_version"),
        "runtime_phase": runtime_snapshot.get("phase"),
        "cleanup_schema": cleanup.get("schema_version"),
        "candidate_executable_materialization": runtime_snapshot.get(
            "candidate_executable_materialization"
        ),
        "source_visible": False,
        "real_executable_visible": False,
        "cleanup_complete": True,
    }
    return data, evidence


def _run_trusted_golden_replay(
    *,
    replay: int,
    pack: TaskPack,
    canonical_stage1: Path,
    canonical_stage1_identity: Mapping[str, Any],
    stage1_id: str,
    image: str,
    support_bundle: Path,
    sealed_harness: Path,
    seal_metadata: Mapping[str, Any],
    timeout_seconds: float,
    task_root: Path,
) -> tuple[bytes, dict[str, Any]]:
    """Cover Stage1 authentication and runtime under one global permit."""

    with GLOBAL_RESOURCE_POOL.attempt_slot():
        return _run_trusted_golden_replay_locked(
            replay=replay,
            pack=pack,
            canonical_stage1=canonical_stage1,
            canonical_stage1_identity=canonical_stage1_identity,
            stage1_id=stage1_id,
            image=image,
            support_bundle=support_bundle,
            sealed_harness=sealed_harness,
            seal_metadata=seal_metadata,
            timeout_seconds=timeout_seconds,
            task_root=task_root,
        )


def _run_golden_twice(
    *,
    pack: TaskPack,
    canonical_stage1: Path,
    canonical_stage1_identity: Mapping[str, Any],
    authoring_pack: TaskPack,
    authoring_support_sha256: str,
    replay_support_sha256: str,
    hidden_seed_digest: str,
    image: str,
    image_tag: str,
    timeout_seconds: float,
    stage1_id: str,
    instance_id: str,
    anonymous_stage1: bool,
    task_root: Path,
) -> dict[str, Any]:
    observer = _golden_script(pack)
    sealed_harness, seal_metadata = _materialize_trusted_golden_harness(pack, task_root)
    replay_data: list[bytes] = []
    replay_hashes: list[str] = []
    observed_starts: list[int] = []
    replay_evidence: list[dict[str, Any]] = []
    declared_starts = pack.required_candidate_starts_per_observer_run
    for replay in range(1, GOLDEN_REPLAYS + 1):
        data, evidence = _run_trusted_golden_replay(
            replay=replay,
            pack=pack,
            canonical_stage1=canonical_stage1,
            canonical_stage1_identity=canonical_stage1_identity,
            stage1_id=stage1_id,
            image=image,
            support_bundle=task_root / "replay_support_bundle",
            sealed_harness=sealed_harness,
            seal_metadata=seal_metadata,
            timeout_seconds=timeout_seconds,
            task_root=task_root,
        )
        replay_data.append(data)
        replay_hashes.append(hashlib.sha256(data).hexdigest())
        observed_starts.append(int(evidence["candidate_budget"]["used"]))
        replay_evidence.append(evidence)
    _verify_canonical_stage1(canonical_stage1, canonical_stage1_identity, image)
    if replay_data[0] != replay_data[1]:
        raise RuntimeError("the two golden observer replays are not byte-identical")

    golden_path = task_root / "golden.json"
    atomic_write_bytes(golden_path, replay_data[0])
    _validate_golden(golden_path, pack)
    if pack.contract != authoring_pack.contract:
        raise RuntimeError("private replay changed the public result contract")
    metadata = {
        "task_id": pack.task_id,
        "instance_id": instance_id,
        "stage1_id": stage1_id,
        "result_file": pack.result_file,
        "golden_sha256": sha256_file(golden_path),
        "golden_replay_sha256": replay_hashes,
        "golden_observer_sha256": sha256_file(observer),
        "golden_execution_contract": GOLDEN_EXECUTION_CONTRACT,
        "golden_harness": GOLDEN_HARNESS_DIR,
        "golden_harness_seal": GOLDEN_HARNESS_SEAL,
        "golden_harness_snapshot_sha256": seal_metadata["snapshot_sha256"],
        "golden_harness_tree_sha256": seal_metadata["tree_sha256"],
        "golden_replays": replay_evidence,
        "task_image": image,
        "task_image_id": image,
        "task_image_tag": image_tag,
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "sandbox_version": SANDBOX_VERSION,
        "replay_version": REPLAY_VERSION,
        "hidden_replay_inputs": True,
        "replay_input_policy": REPLAY_INPUT_POLICY,
        "hidden_case_set_id": HIDDEN_CASE_SET_ID,
        "hidden_seed_sha256": hidden_seed_digest,
        "sandbox_compatibility": sandbox_compatibility(),
        "canonical_stage1_identity": dict(canonical_stage1_identity),
        "executable_sha256": canonical_stage1_identity["executable_sha256"],
        "canonical_stage1_tree_sha256": canonical_stage1_identity["tree_sha256"],
        "authoring_support_bundle_sha256": authoring_support_sha256,
        "replay_support_bundle_sha256": replay_support_sha256,
        "required_candidate_starts_per_observer_run": declared_starts,
        "candidate_budget_limits": candidate_budget_limits(declared_starts),
        "golden_candidate_starts": {
            "declared": declared_starts,
            "observed": observed_starts,
            "enforced_by": "attempt_runtime_sealed_ledger",
            "admission_proven": all(value == declared_starts for value in observed_starts),
        },
        "task_bundle_sha256": task_bundle_sha256(authoring_pack),
        "replay_task_bundle_sha256": task_bundle_sha256(pack),
        "hidden_spec_sha256": hidden_spec_sha256(pack.spec),
        "contract_sha256": sha256_file(authoring_pack.contract_path),
        "prompt_sha256": sha256_text(
            build_prompt(
                authoring_pack,
                stage1_id,
                anonymous_stage1=anonymous_stage1,
            )
        ),
        "system_prompt_sha256": sha256_text(build_system_prompt(authoring_pack)),
    }
    atomic_write_json(task_root / "golden_metadata.json", metadata)
    return metadata


def _task_record_from_disk(
    task_root: Path,
    task_id: str,
    image_tag: str,
    image_id: str,
    hidden_seed_digest: str,
    canonical_stage1_identity: Mapping[str, Any],
) -> dict[str, Any]:
    bundle = task_root / "task_bundle"
    replay_bundle = task_root / "replay_task_bundle"
    authoring_support = task_root / "authoring_support_bundle"
    replay_support = task_root / "replay_support_bundle"
    golden = task_root / "golden.json"
    metadata_path = task_root / "golden_metadata.json"
    pack = load_task_pack(bundle)
    replay_pack = load_task_pack(replay_bundle)
    if pack.task_id != task_id:
        raise RuntimeError(f"frozen task id mismatch below {task_root}")
    if not golden.is_file() or not authoring_support.is_dir() or not replay_support.is_dir():
        raise RuntimeError(f"incomplete prepared task directory: {task_root}")
    _validate_golden(golden, replay_pack)
    metadata = load_json_object(metadata_path)
    if metadata.get("golden_sha256") != sha256_file(golden):
        raise RuntimeError(f"golden metadata hash mismatch below {task_root}")
    if metadata.get("golden_replay_sha256") != [sha256_file(golden)] * GOLDEN_REPLAYS:
        raise RuntimeError(f"golden replay hashes mismatch below {task_root}")
    if metadata.get("golden_execution_contract") != GOLDEN_EXECUTION_CONTRACT:
        raise RuntimeError(f"golden execution contract mismatch below {task_root}")
    golden_replays = metadata.get("golden_replays")
    if not isinstance(golden_replays, list) or len(golden_replays) != GOLDEN_REPLAYS:
        raise RuntimeError(f"golden replay evidence mismatch below {task_root}")
    for replay in golden_replays:
        if not isinstance(replay, Mapping):
            raise RuntimeError(f"golden replay evidence is invalid below {task_root}")
        if replay.get("runtime_schema") != RUNTIME_SCHEMA:
            raise RuntimeError(f"golden runtime schema mismatch below {task_root}")
        if replay.get("cleanup_schema") != CLEANUP_SCHEMA:
            raise RuntimeError(f"golden cleanup schema mismatch below {task_root}")
    harness = task_root / GOLDEN_HARNESS_DIR
    seal_path = task_root / GOLDEN_HARNESS_SEAL
    if not harness.is_dir() or not seal_path.is_file():
        raise RuntimeError(f"trusted golden harness is incomplete below {task_root}")
    seal = load_json_object(seal_path)
    harness_snapshot = snapshot_sha256(snapshot_workspace(harness))
    if (
        seal.get("snapshot_sha256") != harness_snapshot
        or metadata.get("golden_harness_snapshot_sha256") != harness_snapshot
        or metadata.get("golden_harness_tree_sha256") != seal.get("tree_sha256")
        or metadata.get("golden_harness") != GOLDEN_HARNESS_DIR
        or metadata.get("golden_harness_seal") != GOLDEN_HARNESS_SEAL
    ):
        raise RuntimeError(f"trusted golden harness hash mismatch below {task_root}")
    if metadata.get("task_image_id") != image_id:
        raise RuntimeError(f"golden image ID mismatch below {task_root}")
    if metadata.get("task_image_tag") != image_tag:
        raise RuntimeError(f"golden image tag mismatch below {task_root}")
    if metadata.get("hidden_seed_sha256") != hidden_seed_digest:
        raise RuntimeError(f"hidden seed changed below {task_root}")
    if metadata.get("hidden_spec_sha256") != hidden_spec_sha256(replay_pack.spec):
        raise RuntimeError(f"hidden spec hash mismatch below {task_root}")
    golden_starts = metadata.get("golden_candidate_starts")
    if not isinstance(golden_starts, dict) or golden_starts.get("admission_proven") is not True:
        raise RuntimeError(f"golden candidate-start admission was not proven below {task_root}")
    expected_starts = pack.required_candidate_starts_per_observer_run
    observed_starts = golden_starts.get("observed")
    if (
        golden_starts.get("declared") != expected_starts
        or metadata.get("required_candidate_starts_per_observer_run")
        != expected_starts
        or observed_starts != [expected_starts] * GOLDEN_REPLAYS
    ):
        raise RuntimeError(f"golden candidate-start count mismatch below {task_root}")
    replay_evidence = metadata.get("golden_replays")
    if not isinstance(replay_evidence, list) or len(replay_evidence) != GOLDEN_REPLAYS:
        raise RuntimeError(f"golden replay evidence is incomplete below {task_root}")
    for replay, evidence in enumerate(replay_evidence, start=1):
        if not isinstance(evidence, Mapping) or evidence.get("replay") != replay:
            raise RuntimeError(f"golden replay evidence is invalid below {task_root}")
        base = Path(GOLDEN_REPLAY_DIR) / f"replay-{replay}"
        expected_paths = {
            "attempt_dir": base.as_posix(),
            "ledger": (base / "ledgers" / "replay.json").as_posix(),
            "cleanup_receipt": (base / "cleanup_replay.json").as_posix(),
            "diagnostic_result": (base / "diagnostic" / pack.result_file).as_posix(),
        }
        if any(evidence.get(field) != value for field, value in expected_paths.items()):
            raise RuntimeError(f"golden replay artifact path mismatch below {task_root}")
        ledger_path = task_root / expected_paths["ledger"]
        cleanup_path = task_root / expected_paths["cleanup_receipt"]
        diagnostic_path = task_root / expected_paths["diagnostic_result"]
        if (
            not ledger_path.is_file()
            or not cleanup_path.is_file()
            or not diagnostic_path.is_file()
            or evidence.get("ledger_sha256") != sha256_file(ledger_path)
            or evidence.get("cleanup_receipt_sha256") != sha256_file(cleanup_path)
            or evidence.get("result_sha256") != sha256_file(diagnostic_path)
            or evidence.get("result_sha256") != sha256_file(golden)
        ):
            raise RuntimeError(f"golden replay artifact hash mismatch below {task_root}")
        cleanup = load_json_object(cleanup_path)
        if cleanup.get("status") != "completed" or evidence.get("cleanup_complete") is not True:
            raise RuntimeError(f"golden replay cleanup is incomplete below {task_root}")
        try:
            validate_candidate_execution_ledger(
                ledger_path,
                expected_limit=expected_starts,
                expected_stage1_id=str(metadata.get("stage1_id", "")),
                expected_executable_sha256=str(
                    canonical_stage1_identity["executable_sha256"]
                ),
            )
        except RuntimeValidationError as exc:
            raise RuntimeError(f"golden replay ledger mismatch below {task_root}: {exc}") from exc
        budget = evidence.get("candidate_budget")
        if (
            not isinstance(budget, Mapping)
            or budget.get("limit") != expected_starts
            or budget.get("used") != expected_starts
            or budget.get("rejected", 0) != 0
            or evidence.get("source_visible") is not False
            or evidence.get("real_executable_visible") is not False
        ):
            raise RuntimeError(f"golden replay contract mismatch below {task_root}")
    validate_workspace_support_spec(pack, authoring_support)
    validate_workspace_support_spec(replay_pack, replay_support)
    if metadata.get("canonical_stage1_identity") != dict(canonical_stage1_identity):
        raise RuntimeError(f"canonical Stage1 identity mismatch below {task_root}")
    budget = candidate_budget_limits(pack.required_candidate_starts_per_observer_run)
    if metadata.get("candidate_budget_limits") != budget:
        raise RuntimeError(f"candidate budget mismatch below {task_root}")
    resumed_hashes = {
        "authoring_support_bundle_sha256": snapshot_sha256(
            snapshot_workspace(authoring_support)
        ),
        "replay_support_bundle_sha256": snapshot_sha256(
            snapshot_workspace(replay_support)
        ),
        "task_bundle_sha256": task_bundle_sha256(pack),
        "replay_task_bundle_sha256": task_bundle_sha256(replay_pack),
        "contract_sha256": sha256_file(pack.contract_path),
        "prompt_sha256": sha256_text(
            build_prompt(
                pack,
                str(metadata.get("stage1_id", "")),
                anonymous_stage1=True,
            )
        ),
        "system_prompt_sha256": sha256_text(build_system_prompt(pack)),
    }
    for field, actual in resumed_hashes.items():
        if metadata.get(field) != actual:
            raise RuntimeError(f"golden {field} mismatch below {task_root}")
    return {
        "task_id": task_id,
        "status": "prepared",
        "task_image": image_id,
        "task_image_id": image_id,
        "task_image_tag": image_tag,
        "task_bundle": str(bundle),
        "replay_task_bundle": str(replay_bundle),
        "canonical_stage1_path": str(canonical_stage1_identity["canonical_path"]),
        "canonical_stage1_identity": dict(canonical_stage1_identity),
        "authoring_support_bundle": str(authoring_support),
        "replay_support_bundle": str(replay_support),
        "hidden_spec_sha256": metadata["hidden_spec_sha256"],
        "task_bundle_sha256": metadata["task_bundle_sha256"],
        "replay_task_bundle_sha256": metadata["replay_task_bundle_sha256"],
        "contract_sha256": metadata["contract_sha256"],
        "golden_sha256": metadata["golden_sha256"],
        "authoring_support_bundle_sha256": metadata[
            "authoring_support_bundle_sha256"
        ],
        "replay_support_bundle_sha256": metadata[
            "replay_support_bundle_sha256"
        ],
        "candidate_budget_limits": metadata["candidate_budget_limits"],
        "golden_candidate_starts": metadata["golden_candidate_starts"],
        "golden_execution_contract": metadata["golden_execution_contract"],
        "golden_harness_snapshot_sha256": metadata[
            "golden_harness_snapshot_sha256"
        ],
        "golden_replays": metadata["golden_replays"],
        "golden": str(golden),
        "golden_metadata": str(metadata_path),
        "result_file": pack.result_file,
        "attempts": [],
    }


def _prepare_task(
    *,
    source_task: Path,
    task_id: str,
    image_tag: str,
    image_id: str,
    canonical_stage1: Path,
    canonical_stage1_identity: Mapping[str, Any],
    stage1_id: str,
    instance_id: str,
    anonymous_stage1: bool,
    timeout_seconds: float,
    hidden_seed: bytes,
    hidden_seed_digest: str,
    expected_task_bundle_sha256: str | None,
    final_root: Path,
) -> dict[str, Any]:
    orphan_receipt = _reap_prepare_task_temporaries(final_root, task_id)
    if orphan_receipt["status"] != "completed":
        raise ResourceCleanupError("prepare task orphan cleanup was incomplete")
    if final_root.exists():
        record = _task_record_from_disk(
            final_root,
            task_id,
            image_tag,
            image_id,
            hidden_seed_digest,
            canonical_stage1_identity,
        )
        if (
            expected_task_bundle_sha256 is not None
            and record.get("task_bundle_sha256") != expected_task_bundle_sha256
        ):
            raise RuntimeError(
                f"frozen task {task_id!r} differs from the task-bank bundle hash"
            )
        return record

    temporary, _temporary_owner = create_managed_temp_directory(
        final_root.parent,
        prefix=f".{task_id}.pbts-",
        suffix=".tmp",
        schema=PREPARE_TEMP_SCHEMA,
    )
    try:
        bundle = temporary / "task_bundle"
        _copy_clean_task_bundle(source_task, bundle)
        _make_bundle_readable(bundle)
        pack = load_task_pack(bundle)
        if pack.task_id != task_id:
            raise RuntimeError(
                f"registry task id {task_id!r} differs from bundle id {pack.task_id!r}"
            )
        if (
            expected_task_bundle_sha256 is not None
            and task_bundle_sha256(pack) != expected_task_bundle_sha256
        ):
            raise RuntimeError(
                f"task {task_id!r} changed after task-bank admission"
            )
        authoring_support = temporary / "authoring_support_bundle"
        authoring_support_sha256 = _materialize_support_bundle(pack, authoring_support)
        private_spec = build_hidden_spec(pack, hidden_seed)
        replay_bundle = temporary / "replay_task_bundle"
        replay_pack = materialize_hidden_bundle(bundle, replay_bundle, private_spec)
        _make_bundle_readable(replay_bundle)
        replay_support = temporary / "replay_support_bundle"
        replay_support_sha256 = _materialize_support_bundle(replay_pack, replay_support)
        _run_golden_twice(
            pack=replay_pack,
            canonical_stage1=canonical_stage1,
            canonical_stage1_identity=canonical_stage1_identity,
            authoring_pack=pack,
            authoring_support_sha256=authoring_support_sha256,
            replay_support_sha256=replay_support_sha256,
            hidden_seed_digest=hidden_seed_digest,
            image=image_id,
            image_tag=image_tag,
            timeout_seconds=timeout_seconds,
            stage1_id=stage1_id,
            instance_id=instance_id,
            anonymous_stage1=anonymous_stage1,
            task_root=temporary,
        )
        release_managed_temp_marker(temporary)
        temporary.replace(final_root)
    finally:
        remove_owned_directory(temporary)
    return _task_record_from_disk(
        final_root,
        task_id,
        image_tag,
        image_id,
        hidden_seed_digest,
        canonical_stage1_identity,
    )


def _reap_prepare_task_temporaries(
    final_root: Path, task_id: str
) -> dict[str, Any]:
    """Recover current and pre-owner-marker temp roots for one locked task."""

    temporary_prefix = f".{task_id}.pbts-"
    temporary_pattern = re.compile(
        rf"^{re.escape(temporary_prefix)}(?P<owner>{OWNER_TOKEN_PATTERN})-"
        rf"[0-9a-f]{{32}}\.tmp$"
    )
    legacy_pattern = re.compile(
        rf"^\.{re.escape(task_id)}\.[0-9a-f]{{32}}\.tmp$"
    )
    return reap_managed_temp_directories(
        final_root.parent,
        name_pattern=temporary_pattern,
        schema=PREPARE_TEMP_SCHEMA,
        legacy_pattern=legacy_pattern,
        # prepare_experiment holds this experiment's exclusive lock, so no
        # legacy task temp below this private task root can still be active.
        legacy_is_exclusive=True,
    )


def _manifest_matches_config(
    manifest: Mapping[str, Any], config: Mapping[str, Any], config_path: Path
) -> None:
    if manifest.get("experiment_id") != config.get("experiment_id"):
        raise RuntimeError("run manifest experiment id differs from config")
    if manifest.get("config_sha256") != _config_sha256(config_path):
        raise RuntimeError("config changed after the experiment was prepared")
    if manifest.get("stage2_identity") != config.get("stage2_identity"):
        raise RuntimeError("run manifest Stage2 identity differs from config")
    for field in (
        "task_bank",
        "tool_policy",
        "source_limits",
        "stage1_admission_policy",
        "submission_limits",
        "authoring_budget_policy",
        "execution_limits",
        "executor_security",
        "candidate_budget_limits",
        "stage2_limits",
        "replay_limits",
    ):
        if manifest.get(field) != config.get(field):
            raise RuntimeError(f"run manifest {field} differs from config")


def _validate_completed_prepare(
    manifest: Mapping[str, Any], config: Mapping[str, Any], run_dir: Path
) -> None:
    """Rehash canonical Stage1 and every small persisted input on resume."""

    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        raise RuntimeError("run manifest uses an unsupported schema")
    _assert_no_stage1_copies(run_dir)
    stage1 = manifest.get("stage1")
    if not isinstance(stage1, Mapping):
        raise RuntimeError("run manifest is missing the canonical Stage1 identity")
    canonical_path = Path(str(stage1.get("canonical_path", ""))).expanduser()
    if not canonical_path.is_absolute():
        raise RuntimeError("canonical Stage1 path must be absolute")
    raw_pins = manifest.get("task_image_pins")
    if not isinstance(raw_pins, Mapping) or not raw_pins:
        raise RuntimeError("run manifest is missing pinned task images")
    pins = _validate_task_image_pins(
        raw_pins,
        required_tags=set(config["task_images"].values()),
        field="run manifest task_image_pins",
    )
    if pins is None:  # pragma: no cover - raw_pins is non-empty above.
        raise RuntimeError("run manifest is missing pinned task images")
    configured_pins = config.get("task_image_pins")
    if configured_pins is not None and pins != configured_pins:
        raise RuntimeError("run manifest task image pins differ from config")
    identity_images = sorted({str(value) for value in pins.values()})
    identity_image = identity_images[0]
    with _stage1_reference(canonical_path, identity_image) as reference:
        identity = reference.identity.to_dict()
        admission_receipt = reference.admission_receipt
    if stage1.get("identity") != identity:
        raise RuntimeError("canonical Stage1 identity differs from its manifest")
    if stage1.get("admission_receipt") != admission_receipt:
        raise RuntimeError("canonical Stage1 admission receipt differs from its manifest")
    if stage1.get("stage1_id") != f"st1_{identity['tree_sha256'][:16]}":
        raise RuntimeError("canonical Stage1 id differs from its manifest")
    if config.get("st1_path") != identity["canonical_path"]:
        raise RuntimeError("canonical Stage1 path differs from launch config")

    hidden_commitment = manifest.get("hidden_seed_sha256")
    if not isinstance(hidden_commitment, str):
        raise RuntimeError("run manifest is missing the hidden input commitment")
    stored_tasks = {
        str(record.get("task_id")): record
        for record in manifest.get("tasks", [])
        if isinstance(record, Mapping) and record.get("task_id")
    }
    expected_ids = sorted(str(value) for value in config["tasks"])
    if sorted(stored_tasks) != expected_ids:
        raise RuntimeError("prepared task set differs from the launch config")
    for task_id in expected_ids:
        stored = stored_tasks[task_id]
        task_root = run_dir / "tasks" / task_id
        if Path(str(stored.get("task_bundle"))).resolve().parent != task_root.resolve():
            raise RuntimeError(f"prepared task path escaped its run root: {task_id}")
        verified = _task_record_from_disk(
            task_root,
            task_id,
            str(stored.get("task_image_tag")),
            str(stored.get("task_image_id")),
            hidden_commitment,
            identity,
        )
        for field, expected in verified.items():
            if field in {"attempts", "status"}:
                continue
            if stored.get(field) != expected:
                raise RuntimeError(f"prepared task {task_id} {field} differs")


def prepare_experiment(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    """Prepare or resume the model-free phase for one experiment config."""

    if _acquire_lock:
        from .locking import experiment_lock_for_config

        with experiment_lock_for_config(config_path):
            return prepare_experiment(config_path, _acquire_lock=False)

    source, config = load_config(config_path)
    require_current_stage2_identity(config["stage2_identity"])
    paths = experiment_paths(str(config["experiment_id"]))
    run_dir = paths["run"]
    manifest_path = run_dir / "manifest.json"
    if manifest_path.is_file():
        manifest = load_json_object(manifest_path)
        if manifest.get("schema_version") != MANIFEST_SCHEMA:
            raise RuntimeError("run manifest uses an unsupported schema")
        _manifest_matches_config(manifest, config, source)
        if "prepare" in manifest.get("completed_phases", []):
            _validate_completed_prepare(manifest, config, run_dir)
            for task_id in sorted(str(value) for value in config["tasks"]):
                receipt = _reap_prepare_task_temporaries(
                    run_dir / "tasks" / task_id,
                    task_id,
                )
                if receipt["status"] != "completed":
                    raise ResourceCleanupError(
                        "completed prepare orphan cleanup was incomplete"
                    )
            return manifest
    else:
        if run_dir.exists() and any(run_dir.iterdir()):
            raise FileExistsError(
                f"refusing to reuse non-empty experiment directory: {run_dir}"
            )
        for directory in (paths["report"], paths["log"]):
            if directory.exists() and any(directory.iterdir()):
                raise FileExistsError(
                    f"refusing to reuse non-empty experiment directory: {directory}"
                )
        run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        paths["log"].mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(run_dir, 0o700)
        os.chmod(paths["log"], 0o700)
        manifest = {
            "schema_version": MANIFEST_SCHEMA,
            "experiment_id": config["experiment_id"],
            "protocol_mode": config["protocol_mode"],
            "protocol_version": config["protocol_version"],
            "sandbox_version": config["sandbox_version"],
            "replay_version": config["replay_version"],
            "stage2_limits": config["stage2_limits"],
            "replay_limits": config["replay_limits"],
            "tool_policy": config["tool_policy"],
            "source_limits": config["source_limits"],
            "stage1_admission_policy": config["stage1_admission_policy"],
            "submission_limits": config["submission_limits"],
            "authoring_budget_policy": config["authoring_budget_policy"],
            "execution_limits": config["execution_limits"],
            "executor_security": config["executor_security"],
            "candidate_budget_limits": config["candidate_budget_limits"],
            "sandbox_compatibility": config["sandbox_compatibility"],
            "replay_required": True,
            "hidden_replay_inputs": config["hidden_replay_inputs"],
            "replay_input_policy": config["replay_input_policy"],
            "hidden_case_set_id": config["hidden_case_set_id"],
            "status": "preparing",
            "completed_phases": [],
            "config_path": str(source),
            "config_sha256": _config_sha256(source),
            "instance_id": config["instance_id"],
            "task_bank": config.get("task_bank"),
            "model_profile": config["model_profile"],
            "stage2_identity": config["stage2_identity"],
            "repetitions": config["repetitions"],
            "hard_sandbox": True,
            "anonymous_stage1": True,
            "created_at": utc_now(),
            "updated_at": utc_now(),
            "stage1": {},
            "tasks": [],
        }
        atomic_write_json(manifest_path, manifest)

    registry = load_registry(_resolve_registry_path(config.get("registry_path")))
    workspace = resolve_workspace_path(config["st1_path"])
    discovered = discover_instance(
        workspace, explicit=str(config["instance_id"]), registry=registry
    )
    if discovered != config["instance_id"]:
        raise RuntimeError("Stage1 instance changed after launch planning")
    selected = compatible_tasks(discovered, config["tasks"], registry=registry)
    if [task.task_id for task in selected] != sorted(config["tasks"]):
        raise RuntimeError("registered task selection changed after launch planning")
    configured_images = config.get("task_images", {})
    if not isinstance(configured_images, dict) or any(
        configured_images.get(task.task_id) != task.task_image for task in selected
    ):
        raise RuntimeError("registered task images changed after launch planning")
    configured_policy = config.get("authoring_budget_policy")
    golden_cost = config.get("golden_cost")
    if (
        isinstance(configured_policy, Mapping)
        and configured_policy.get("schema_version")
        == "pb-testability-golden-cost-authoring-budget-v3"
        and isinstance(golden_cost, Mapping)
    ):
        from .golden_cost_protocol import task_budget_limits

        registered_budgets = {
            task.task_id: task_budget_limits(
                candidate_start_limit=golden_cost.get("candidate_start_limit"),
                continuation_candidate_start_limit=golden_cost.get(
                    "continuation_candidate_start_limit"
                ),
                harness_run_limit=golden_cost.get("harness_run_limit"),
                continuation_harness_run_limit=golden_cost.get(
                    "continuation_harness_run_limit"
                ),
                submission_check_limit=golden_cost.get(
                    "submission_check_limit"
                ),
                required_replay_starts=load_task_pack(
                    task.task_dir
                ).required_candidate_starts_per_observer_run,
            )
            for task in selected
        }
    else:
        registered_budgets = {
            task.task_id: candidate_budget_limits(
                load_task_pack(
                    task.task_dir
                ).required_candidate_starts_per_observer_run
            )
            for task in selected
        }
    if config.get("candidate_budget_limits") != registered_budgets:
        raise RuntimeError("registered task candidate budgets changed after launch planning")

    image_tags = {task.task_image for task in selected}
    configured_pins = _validate_task_image_pins(
        config.get("task_image_pins"),
        required_tags=image_tags,
        field="launch config task_image_pins",
    )
    if configured_pins is None:
        image_ids_by_tag = {
            image_tag: _resolve_image_id(image_tag)
            for image_tag in sorted(image_tags)
        }
    else:
        image_ids_by_tag = {
            image_tag: _resolve_image_id(configured_pins[image_tag])
            for image_tag in sorted(image_tags)
        }
        if image_ids_by_tag != configured_pins:
            raise RuntimeError("Docker image IDs differ from the explicit launch pins")
    pinned_images = manifest.get("task_image_pins")
    if pinned_images and pinned_images != image_ids_by_tag:
        raise RuntimeError("task image ID changed during experiment preparation")
    manifest["task_image_pins"] = image_ids_by_tag
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)

    hidden_seed = load_or_create_hidden_seed(PRIVATE_ROOT / "hidden_seed")
    hidden_seed_digest = hidden_seed_sha256(hidden_seed)
    if manifest.get("hidden_seed_sha256") not in {None, hidden_seed_digest}:
        raise RuntimeError("private hidden seed changed after experiment preparation")
    manifest["hidden_seed_sha256"] = hidden_seed_digest
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)

    identity_image = sorted(image_ids_by_tag.values())[0]
    with _stage1_reference(workspace, identity_image) as reference:
        canonical_identity = reference.identity.to_dict()
        admission_receipt = reference.admission_receipt
    stage1_id = f"st1_{canonical_identity['tree_sha256'][:16]}"
    previous_stage1 = manifest.get("stage1")
    if previous_stage1 and (
        not isinstance(previous_stage1, Mapping)
        or previous_stage1.get("identity") != canonical_identity
        or previous_stage1.get("admission_receipt") != admission_receipt
        or previous_stage1.get("stage1_id") != stage1_id
    ):
        raise RuntimeError("canonical Stage1 changed after preparation started")
    manifest["stage1"] = {
        "stage1_id": stage1_id,
        "canonical_path": canonical_identity["canonical_path"],
        "identity": canonical_identity,
        "admission_receipt": admission_receipt,
        "tree_sha256": canonical_identity["tree_sha256"],
        "executable_sha256": canonical_identity["executable_sha256"],
    }
    _assert_no_stage1_copies(run_dir)
    atomic_write_json(manifest_path, manifest)

    existing = {
        str(record["task_id"]): record
        for record in manifest.get("tasks", [])
        if isinstance(record, dict) and record.get("task_id")
    }
    tasks_root = run_dir / "tasks"
    tasks_root.mkdir(exist_ok=True)
    records: list[dict[str, Any]] = []
    frozen_task_hashes = {}
    if isinstance(config.get("task_bank"), Mapping):
        raw_hashes = config["task_bank"].get("task_bundle_sha256", {})
        if not isinstance(raw_hashes, Mapping):
            raise RuntimeError("task-bank bundle-hash mapping is invalid")
        frozen_task_hashes = {str(key): str(value) for key, value in raw_hashes.items()}
    for task_spec in selected:
        record = _prepare_task(
            source_task=task_spec.task_dir,
            task_id=task_spec.task_id,
            image_tag=task_spec.task_image,
            image_id=image_ids_by_tag[task_spec.task_image],
            canonical_stage1=workspace,
            canonical_stage1_identity=canonical_identity,
            stage1_id=stage1_id,
            instance_id=discovered,
            anonymous_stage1=True,
            timeout_seconds=float(config.get("golden_timeout_seconds", 900.0)),
            hidden_seed=hidden_seed,
            hidden_seed_digest=hidden_seed_digest,
            expected_task_bundle_sha256=frozen_task_hashes.get(task_spec.task_id),
            final_root=tasks_root / task_spec.task_id,
        )
        records.append(record)
        manifest["tasks"] = records + [
            value
            for key, value in existing.items()
            if key not in {item["task_id"] for item in records}
        ]
        manifest["updated_at"] = utc_now()
        atomic_write_json(manifest_path, manifest)

    manifest["tasks"] = records
    manifest["status"] = "prepared"
    manifest["completed_phases"] = ["prepare"]
    manifest["updated_at"] = utc_now()
    _assert_no_stage1_copies(run_dir)
    atomic_write_json(manifest_path, manifest)
    return manifest


__all__ = [
    "CONFIG_ROOT",
    "LOG_ROOT",
    "PROJECT_ROOT",
    "REPORT_ROOT",
    "RUN_ROOT",
    "atomic_write_bytes",
    "atomic_write_json",
    "experiment_paths",
    "load_config",
    "load_json_object",
    "make_launch_plan",
    "prepare_experiment",
    "validate_experiment_id",
    "write_launch_config",
]
