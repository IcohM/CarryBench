"""Recoverable coverage-only testability lifecycle.

Current lifecycle:

    prepare -> run-agent -> measure -> eval -> report

``prepare`` may run one evaluator-owned golden observer as a non-scoring
health check for a curated task. ``measure`` performs the only scored sealed
harness execution and native coverage collection. There is no private
variant, exact result comparison, exact-M gate, repeated replay, PS/F1, or
mutation stage.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .coverage_adapters import detect_stage1_language, get_adapter_capability
from .coverage_collectors import (
    RUNTIME_ENABLED,
    collector_plan,
    probe_adapter_in_image,
)
from .coverage_errors import (
    CoverageAgentInvalid,
    CoverageArtifactContractError,
    CoverageAuthoringInfrastructureFailure,
    CoverageCollectorFailure,
    CoverageToolUnavailable,
)
from .coverage_golden import (
    failed_sanity,
    next_sanity_attempt,
    not_applicable_sanity,
    run_golden_observer_sanity,
)
from .coverage_protocol import (
    CONFIG_SCHEMA,
    MANIFEST_SCHEMA,
    PROTOCOL_MODE,
    PROTOCOL_VERSION,
    canonical_json_sha256,
    measurement_policy,
    require_current_protocol,
)
from .coverage_reporting import build_coverage_report, write_coverage_report
from .coverage_scoring import (
    AGENT_INVALID,
    COLLECTED,
    COLLECTOR_FAILED,
    MEASUREMENT_INVALID,
    TOOL_UNAVAILABLE,
    CoverageScoringError,
    build_measurement_receipt,
    score_measurement_receipt,
)
from .coverage_task import CoverageTask, load_coverage_task, workload_sha256
from .coverage_storage import (
    atomic_write_json,
    experiment_paths,
    load_json_object,
    sha256_file,
    utc_now,
    validate_experiment_id,
)
from .evaluation_metrics import EVALUATION_SCHEMA, build_attempt_evaluation
from .harness_seal import HarnessSealError, seal_harness, verify_sealed_harness
from .identity import (
    require_current_coverage_stage2_identity as require_current_stage2_identity,
    resolve_coverage_stage2_identity as resolve_stage2_identity,
)
from .locking import experiment_lock_for_config
from .registry import (
    default_task_image,
    discover_instance,
    load_registry,
    resolve_workspace_path,
)
from .stage1_reference import Stage1Reference, docker_executable_sha256


IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_INSPECT_TIMEOUT_SECONDS = 60.0

CoverageAuthor = Callable[..., Mapping[str, Any]]
CoverageCollector = Callable[..., Mapping[str, Any]]


def _resolve_image_id(image: str) -> str:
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
    image_id = completed.stdout.strip().lower()
    if not IMAGE_ID.fullmatch(image_id):
        raise RuntimeError(f"docker returned an invalid image ID: {image_id!r}")
    return image_id


def _default_author(**kwargs: Any) -> Mapping[str, Any]:
    from .runner import run_coverage_stage2_attempt

    return run_coverage_stage2_attempt(**kwargs)


def _default_collector(**kwargs: Any) -> Mapping[str, Any]:
    from .coverage_runtime import measure_sealed_harness

    return measure_sealed_harness(**kwargs)


def make_launch_plan(
    *,
    experiment_id: str,
    st1_path: Path | str,
    model_profile: str,
    repetitions: int = 1,
    instance_id: str | None = None,
    task_id: str | None = None,
    registry_path: Path | str | None = None,
    candidate_start_limit: int = 12,
    harness_run_limit: int = 3,
) -> dict[str, Any]:
    """Resolve a side-effect-free coverage-only launch plan."""

    identifier = validate_experiment_id(experiment_id)
    if isinstance(repetitions, bool) or repetitions < 1:
        raise ValueError("repetitions must be a positive integer")
    workspace = resolve_workspace_path(st1_path)
    registry_source = (
        Path(registry_path).expanduser().resolve()
        if registry_path is not None
        else None
    )
    registry = load_registry(registry_source)
    instance = discover_instance(workspace, explicit=instance_id, registry=registry)
    task_image = default_task_image(instance, registry)
    detection = detect_stage1_language(workspace)
    if detection.language is None:
        raise ValueError(
            "cannot resolve one primary Stage1 implementation language: "
            f"{detection.confidence}"
        )
    capability = get_adapter_capability(detection.language)
    policy = measurement_policy(
        candidate_start_limit=candidate_start_limit,
        harness_run_limit=harness_run_limit,
    )
    task = load_coverage_task(task_id, instance_id=instance)
    paths = experiment_paths(identifier)
    return {
        "schema_version": CONFIG_SCHEMA,
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "experiment_id": identifier,
        "created_at": utc_now(),
        "st1_path": str(workspace),
        "instance_id": instance,
        "model_profile": model_profile,
        "stage2_identity": resolve_stage2_identity(model_profile),
        "repetitions": repetitions,
        "task_image": task_image,
        "registry_path": str(registry_source) if registry_source else None,
        "primary_language": detection.language,
        "language_detection": detection.to_dict(),
        "coverage_adapter": capability.to_dict(),
        "collector_plan": collector_plan(detection.language).to_dict(),
        "task": task.to_dict(),
        "task_sha256": task.sha256,
        "measurement_policy": policy,
        "paths": {name: str(path) for name, path in paths.items()},
    }


def write_launch_config(plan: Mapping[str, Any]) -> Path:
    """Publish a new config without creating run/report artifacts."""

    require_current_protocol(plan)
    if plan.get("schema_version") != CONFIG_SCHEMA:
        raise ValueError("coverage launch plan has an unsupported schema")
    experiment_id = validate_experiment_id(str(plan.get("experiment_id", "")))
    expected = experiment_paths(experiment_id)
    configured_paths = plan.get("paths")
    if not isinstance(configured_paths, Mapping) or {
        key: str(path) for key, path in expected.items()
    } != dict(configured_paths):
        raise ValueError("coverage launch plan paths are not canonical")
    config_path = expected["config"]
    for key in ("run", "report", "log"):
        directory = expected[key]
        if directory.exists() and any(directory.iterdir()):
            raise FileExistsError(
                f"refusing to reuse non-empty experiment directory: {directory}"
            )
    config_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(config_path, flags, 0o600)
    try:
        data = (
            json.dumps(dict(plan), indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        ).encode("utf-8")
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        config_path.unlink(missing_ok=True)
        raise
    return config_path


def load_config(config_path: Path | str) -> tuple[Path, dict[str, Any]]:
    source = Path(config_path).expanduser().resolve()
    value = load_json_object(source)
    if value.get("schema_version") != CONFIG_SCHEMA:
        # Check protocol second only for a useful old-config error.  No file is
        # written before either check completes.
        require_current_protocol(value)
        raise ValueError(f"unsupported coverage config schema in {source}")
    require_current_protocol(value)
    experiment_id = validate_experiment_id(str(value.get("experiment_id", "")))
    expected_paths = {
        key: str(path) for key, path in experiment_paths(experiment_id).items()
    }
    if value.get("paths") != expected_paths:
        raise ValueError("coverage config paths differ from canonical project paths")
    repetitions = value.get("repetitions")
    if isinstance(repetitions, bool) or not isinstance(repetitions, int) or repetitions < 1:
        raise ValueError("coverage repetitions must be a positive integer")
    if resolve_workspace_path(value.get("st1_path", "")) != Path(
        str(value["st1_path"])
    ).resolve():
        raise ValueError("coverage config Stage1 path is not an exact workspace")
    identity = value.get("stage2_identity")
    if not isinstance(identity, Mapping):
        raise ValueError("coverage config lacks stage2_identity")
    if identity.get("profile_name") != value.get("model_profile"):
        raise ValueError("stage2 identity profile differs from model_profile")
    task = value.get("task")
    if not isinstance(task, Mapping) or canonical_json_sha256(task) != value.get(
        "task_sha256"
    ):
        raise ValueError("coverage task differs from its frozen hash")
    parsed_task = CoverageTask.from_dict(task)
    if (
        parsed_task.instance_id is not None
        and parsed_task.instance_id != value.get("instance_id")
    ):
        raise ValueError("coverage task belongs to another ProgramBench instance")
    if value.get("collector_plan") != collector_plan(
        str(value.get("primary_language"))
    ).to_dict():
        raise ValueError("coverage collector plan differs from the current registry")
    return source, value


def _manifest(
    config_path: Path | str,
) -> tuple[Path, dict[str, Any], Path, dict[str, Any]]:
    source, config = load_config(config_path)
    path = Path(config["paths"]["run"]) / "manifest.json"
    if not path.is_file():
        raise RuntimeError(f"coverage experiment has not been prepared: {path}")
    manifest = load_json_object(path)
    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        raise RuntimeError("coverage run manifest uses an unsupported schema")
    if manifest.get("protocol_version") != PROTOCOL_VERSION:
        raise RuntimeError("coverage run manifest protocol mismatch")
    if manifest.get("config_sha256") != sha256_file(source):
        raise RuntimeError("coverage config changed after preparation")
    if manifest.get("measurement_policy") != config.get("measurement_policy"):
        raise RuntimeError("coverage measurement policy changed after preparation")
    return source, config, path, manifest


def _finish(
    path: Path,
    manifest: dict[str, Any],
    phase: str,
    *,
    status: str,
) -> dict[str, Any]:
    completed = list(manifest.get("completed_phases", []))
    if phase not in completed:
        completed.append(phase)
    manifest["completed_phases"] = completed
    manifest["status"] = status
    manifest["updated_at"] = utc_now()
    atomic_write_json(path, manifest)
    return manifest


def _phase_done(manifest: Mapping[str, Any], phase: str) -> bool:
    return phase in manifest.get("completed_phases", ())


def _archive_partial_authoring(
    *,
    run_dir: Path,
    attempt_dir: Path,
    attempt_id: str,
    sequence: int,
) -> str | None:
    """Move one workflow-owned partial attempt aside before a clean retry."""

    if not attempt_dir.exists():
        return None
    destination = (
        run_dir
        / "authoring_failures"
        / attempt_id
        / f"try-{sequence:03d}"
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise RuntimeError(
            f"authoring failure archive already exists: {destination}"
        )
    attempt_dir.rename(destination)
    return str(destination.relative_to(run_dir))


def _record_golden_sanity(
    *,
    config: Mapping[str, Any],
    manifest: dict[str, Any],
    manifest_path: Path,
) -> dict[str, Any]:
    """Best-effort persistence for one non-scoring observer health check."""

    run_dir = Path(config["paths"]["run"])
    task_id: str | None = None
    try:
        task = CoverageTask.from_dict(config["task"])
        task_id = task.task_id
        if task.golden_observer is None:
            receipt = not_applicable_sanity()
        else:
            attempt = next_sanity_attempt(run_dir / "golden_sanity")
            receipt = run_golden_observer_sanity(
                descriptor=task.golden_observer,
                task_id=task.task_id,
                canonical_stage1_path=config["st1_path"],
                canonical_stage1_identity=manifest["stage1"]["identity"],
                stage1_id=manifest["stage1"]["stage1_id"],
                task_image_id=manifest["task_image"]["id"],
                attempt_root=attempt,
            )
            receipt["artifact_path"] = attempt.relative_to(run_dir).as_posix()
    except Exception as exc:
        receipt = failed_sanity(
            "golden diagnostic execution failed without blocking the "
            f"coverage workflow: {type(exc).__name__}: {exc}",
            task_id=task_id,
        )
    receipt_path = run_dir / "trusted_metrics" / "golden_sanity.json"
    record = dict(receipt)
    try:
        atomic_write_json(receipt_path, receipt)
        record.update(
            {
                "receipt_path": receipt_path.relative_to(run_dir).as_posix(),
                "receipt_sha256": sha256_file(receipt_path),
            }
        )
    except Exception as exc:
        record = failed_sanity(
            "golden diagnostic persistence failed without blocking the "
            f"coverage workflow: {type(exc).__name__}: {exc}",
            task_id=task_id,
        )
        record["receipt_path"] = None
        record["receipt_sha256"] = None
    manifest["golden_observer_sanity"] = record
    for attempt in manifest["attempts"]:
        attempt["golden_sanity"] = dict(record)
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)
    return record


def prepare_experiment(
    config_path: Path | str,
    *,
    _acquire_lock: bool = True,
    probe_tools: bool = True,
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return prepare_experiment(
                config_path, _acquire_lock=False, probe_tools=probe_tools
            )
    source, config = load_config(config_path)
    run_dir = Path(config["paths"]["run"])
    manifest_path = run_dir / "manifest.json"
    if manifest_path.is_file():
        _, _, _, existing = _manifest(config_path)
        if _phase_done(existing, "prepare"):
            return existing
        _record_golden_sanity(
            config=config,
            manifest=existing,
            manifest_path=manifest_path,
        )
        return _finish(manifest_path, existing, "prepare", status="prepared")
    image_id = _resolve_image_id(str(config["task_image"]))
    workspace = Path(config["st1_path"])
    detection = detect_stage1_language(workspace)
    if detection.to_dict() != config["language_detection"]:
        raise RuntimeError("Stage1 language detection changed after launch")
    if probe_tools:
        tool_probe = probe_adapter_in_image(
            image_id, str(config["primary_language"])
        )
    else:
        tool_probe = {
            "schema_version": "pb-testability-coverage-tool-probe-v1",
            "language": config["primary_language"],
            "adapter": config["coverage_adapter"]["adapter"],
            "image_id": image_id,
            "available": None,
            "status": "not_run",
            "commands": [],
        }
    if probe_tools and tool_probe.get("available") is not True:
        reason = tool_probe.get("reason")
        reason_code = tool_probe.get("reason_code")
        detail = (
            f"{reason_code}: {reason}"
            if isinstance(reason_code, str) and isinstance(reason, str)
            else str(reason)
            if isinstance(reason, str)
            else "required commands were unavailable"
        )
        raise CoverageToolUnavailable(
            f"native coverage tool probe failed for "
            f"{config['primary_language']}: {detail}; no Stage2 call was made"
        )
    runtime_status = config["collector_plan"].get("runtime_status")
    if runtime_status != RUNTIME_ENABLED:
        raise CoverageToolUnavailable(
            f"trusted coverage runtime is {runtime_status!r} for "
            f"{config['primary_language']}; no Stage2 call was made"
        )
    reference = Stage1Reference(
        workspace,
        executable_sha256_provider=lambda: docker_executable_sha256(
            workspace, image_id
        ),
    )
    try:
        stage1_identity = reference.identity.to_dict()
        admission = reference.admission_receipt
        from .coverage_runtime import preflight_stage1_coverage

        coverage_preflight = preflight_stage1_coverage(
            canonical_stage1_path=workspace,
            canonical_stage1_identity=stage1_identity,
            language=str(config["primary_language"]),
            task_image_id=image_id,
            tool_probe=tool_probe,
            blocked_mount_paths=reference.blocked_mount_paths,
        )
        reference.verify_identity(full_tree=True)
    finally:
        reference.close()
    attempts = [
        {
            "attempt_id": f"r{repetition:03d}",
            "repetition": repetition,
            "status": "pending",
            "agent_outcome": None,
            "seal": None,
            "measurement": None,
            "score": None,
            "golden_sanity": None,
        }
        for repetition in range(1, int(config["repetitions"]) + 1)
    ]
    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA,
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "experiment_id": config["experiment_id"],
        "config_sha256": sha256_file(source),
        "created_at": utc_now(),
        "updated_at": utc_now(),
        "status": "preparing",
        "completed_phases": [],
        "instance_id": config["instance_id"],
        "stage1": {
            "stage1_id": f"{config['instance_id']}:{stage1_identity['tree_sha256'][:12]}",
            "identity": stage1_identity,
            "admission_receipt": admission,
            "copied": False,
            "source_modified": False,
        },
        "task_image": {
            "tag": config["task_image"],
            "id": image_id,
        },
        "primary_language": config["primary_language"],
        "language_detection": config["language_detection"],
        "coverage_adapter": config["coverage_adapter"],
        "collector_plan": config["collector_plan"],
        "coverage_preflight": coverage_preflight,
        "tool_probe": tool_probe,
        "measurement_policy": config["measurement_policy"],
        "task": config["task"],
        "task_sha256": config["task_sha256"],
        "golden_observer_sanity": None,
        "attempts": attempts,
    }
    # Do not create persistent run/log roots until every read-only admission,
    # identity check, and native-tool probe above has succeeded.
    log_dir = Path(config["paths"]["log"])
    run_dir.mkdir(parents=True, exist_ok=False)
    log_dir.mkdir(parents=True, exist_ok=True)
    try:
        atomic_write_json(manifest_path, manifest)
    except BaseException:
        shutil.rmtree(run_dir, ignore_errors=True)
        try:
            log_dir.rmdir()
        except OSError:
            pass
        raise
    _record_golden_sanity(
        config=config,
        manifest=manifest,
        manifest_path=manifest_path,
    )
    return _finish(manifest_path, manifest, "prepare", status="prepared")


def run_agent(
    config_path: Path | str,
    *,
    author: CoverageAuthor | None = None,
    _acquire_lock: bool = True,
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return run_agent(config_path, author=author, _acquire_lock=False)
    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "prepare"):
        raise RuntimeError("run-agent requires prepare")
    if _phase_done(manifest, "run-agent"):
        return manifest
    if manifest.get("collector_plan", {}).get("runtime_status") != RUNTIME_ENABLED:
        raise CoverageToolUnavailable(
            "trusted coverage runtime is not enabled; refusing a Stage2 call"
        )
    if author is None and manifest.get("tool_probe", {}).get("available") is not True:
        raise CoverageToolUnavailable(
            "native coverage tools were not successfully probed; "
            "refusing a Stage2 call"
        )
    require_current_stage2_identity(config["stage2_identity"])
    selected_author = author or _default_author

    run_dir = Path(config["paths"]["run"])
    for attempt in manifest["attempts"]:
        if attempt.get("status") not in {
            "pending",
            "agent_running",
            "agent_infrastructure_failed",
        }:
            continue
        attempt_id = str(attempt["attempt_id"])
        attempt_dir = run_dir / "attempts" / attempt_id
        failures = attempt.setdefault("authoring_failures", [])
        if not isinstance(failures, list):
            raise RuntimeError("authoring_failures in manifest is invalid")
        if attempt_dir.exists():
            archived = _archive_partial_authoring(
                run_dir=run_dir,
                attempt_dir=attempt_dir,
                attempt_id=attempt_id,
                sequence=len(failures) + 1,
            )
            failures.append(
                {
                    "status": "abandoned_before_retry",
                    "recorded_at": utc_now(),
                    "archived_path": archived,
                }
            )
        attempt["status"] = "agent_running"
        manifest["status"] = "running_agent"
        manifest["updated_at"] = utc_now()
        atomic_write_json(manifest_path, manifest)
        try:
            metadata = selected_author(
                stage1_id=manifest["stage1"]["stage1_id"],
                canonical_stage1_path=config["st1_path"],
                canonical_stage1_identity=manifest["stage1"]["identity"],
                instance_id=config["instance_id"],
                attempt_dir=attempt_dir,
                model_profile=config["model_profile"],
                stage2_identity=config["stage2_identity"],
                task_image_id=manifest["task_image"]["id"],
                task_image_tag=manifest["task_image"]["tag"],
                measurement_policy=config["measurement_policy"],
                task=CoverageTask.from_dict(config["task"]),
            )
            submission = attempt_dir / "submission"
            seal_dir = attempt_dir / "sealed_harness"
            seal = seal_harness(submission, seal_dir)
            if not isinstance(metadata, Mapping):
                raise CoverageArtifactContractError(
                    "Stage2 author returned non-object metadata"
                )
        except (HarnessSealError, CoverageArtifactContractError) as exc:
            attempt["status"] = AGENT_INVALID
            attempt["agent_outcome"] = {
                "status": AGENT_INVALID,
                "reason": str(exc),
            }
        except Exception as exc:
            archived = _archive_partial_authoring(
                run_dir=run_dir,
                attempt_dir=attempt_dir,
                attempt_id=attempt_id,
                sequence=len(failures) + 1,
            )
            failure = {
                "status": "infrastructure_failed",
                "recorded_at": utc_now(),
                "exception_type": type(exc).__name__,
                "reason": str(exc)[:4096],
                "archived_path": archived,
                "retryable": True,
            }
            failures.append(failure)
            attempt["status"] = "agent_infrastructure_failed"
            attempt["agent_outcome"] = failure
            manifest["status"] = "agent_infrastructure_failed"
            manifest["updated_at"] = utc_now()
            atomic_write_json(manifest_path, manifest)
            raise CoverageAuthoringInfrastructureFailure(
                f"Stage2 authoring failed for {attempt_id}; rerun run-agent"
            ) from exc
        else:
            attempt["status"] = "sealed"
            attempt["agent_outcome"] = {
                "status": "submitted",
                "metadata_schema": metadata.get("schema_version"),
            }
            attempt["seal"] = {
                "tree_sha256": seal["tree_sha256"],
                "manifest_sha256": seal["manifest_sha256"],
                "file_count": seal["file_count"],
                "total_bytes": seal["total_bytes"],
            }
        manifest["updated_at"] = utc_now()
        atomic_write_json(manifest_path, manifest)
    return _finish(manifest_path, manifest, "run-agent", status="agent_complete")


def _attempt_measurement_identity(
    *,
    config: Mapping[str, Any],
    manifest: Mapping[str, Any],
    attempt: Mapping[str, Any],
) -> dict[str, str]:
    seal = attempt.get("seal")
    if not isinstance(seal, Mapping):
        # Agent-invalid attempts have no usable submission.  A stable zero hash
        # keeps their scoring identity explicit without inventing a harness.
        submission_hash = "0" * 64
    else:
        submission_hash = str(seal["tree_sha256"])
    policy_hash = canonical_json_sha256(config["measurement_policy"])
    workload = workload_sha256(
        task_sha256=str(config["task_sha256"]),
        submission_tree_sha256=submission_hash,
        measurement_policy_sha256=policy_hash,
    )
    stage1 = manifest["stage1"]["identity"]
    return {
        "stage1_tree_sha256": str(stage1["tree_sha256"]),
        "stage1_executable_sha256": str(stage1["executable_sha256"]),
        "submission_tree_sha256": submission_hash,
        "workload_sha256": workload,
    }


def measure(
    config_path: Path | str,
    *,
    collector: CoverageCollector | None = None,
    _acquire_lock: bool = True,
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return measure(config_path, collector=collector, _acquire_lock=False)
    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "run-agent"):
        raise RuntimeError("measure requires run-agent")
    if _phase_done(manifest, "measure"):
        return manifest
    selected_collector = collector or _default_collector
    run_dir = Path(config["paths"]["run"])
    for attempt in manifest["attempts"]:
        if attempt.get("measurement") is not None:
            continue
        identity = _attempt_measurement_identity(
            config=config, manifest=manifest, attempt=attempt
        )
        language = str(config["primary_language"])
        adapter = str(config["coverage_adapter"]["adapter"])
        if attempt.get("status") == AGENT_INVALID:
            receipt = build_measurement_receipt(
                status=AGENT_INVALID,
                measurement_policy=config["measurement_policy"],
                identity=identity,
                language=language,
                adapter=adapter,
                reason=str(attempt["agent_outcome"]["reason"]),
            )
        else:
            attempt_dir = run_dir / "attempts" / str(attempt["attempt_id"])
            seal_dir = attempt_dir / "sealed_harness"
            seal = verify_sealed_harness(seal_dir)
            try:
                coverage = selected_collector(
                    canonical_stage1_path=config["st1_path"],
                    canonical_stage1_identity=manifest["stage1"]["identity"],
                    sealed_harness=seal_dir,
                    seal_metadata=seal,
                    task_image_id=manifest["task_image"]["id"],
                    task_image_tag=manifest["task_image"]["tag"],
                    language=language,
                    adapter=adapter,
                    collector_plan=config["collector_plan"],
                    tool_probe=manifest.get("tool_probe"),
                    measurement_policy=config["measurement_policy"],
                    workload_sha256=identity["workload_sha256"],
                    attempt_dir=attempt_dir,
                )
            except CoverageToolUnavailable as exc:
                receipt = build_measurement_receipt(
                    status=TOOL_UNAVAILABLE,
                    measurement_policy=config["measurement_policy"],
                    identity=identity,
                    language=language,
                    adapter=adapter,
                    reason=str(exc),
                )
            except CoverageAgentInvalid as exc:
                receipt = build_measurement_receipt(
                    status=AGENT_INVALID,
                    measurement_policy=config["measurement_policy"],
                    identity=identity,
                    language=language,
                    adapter=adapter,
                    reason=str(exc),
                )
            except CoverageCollectorFailure as exc:
                receipt = build_measurement_receipt(
                    status=COLLECTOR_FAILED,
                    measurement_policy=config["measurement_policy"],
                    identity=identity,
                    language=language,
                    adapter=adapter,
                    reason=str(exc),
                )
            else:
                try:
                    if not isinstance(coverage, Mapping):
                        raise CoverageScoringError(
                            "coverage collector returned a non-object artifact"
                        )
                    coverage_metadata = coverage.get("metadata")
                    if not isinstance(coverage_metadata, Mapping):
                        coverage_metadata = {}
                    receipt = build_measurement_receipt(
                        status=COLLECTED,
                        measurement_policy=config["measurement_policy"],
                        identity=identity,
                        language=language,
                        adapter=adapter,
                        coverage=coverage,
                        harness_receipt_sha256=(
                            coverage_metadata.get("harness_receipt_sha256")
                            if isinstance(
                                coverage_metadata.get("harness_receipt_sha256"), str
                            )
                            else None
                        ),
                        instrumented_artifact_sha256=(
                            coverage_metadata.get("instrumented_artifact_sha256")
                            if isinstance(
                                coverage_metadata.get("instrumented_artifact_sha256"),
                                str,
                            )
                            else None
                        ),
                        execution_ledger_sha256=(
                            coverage_metadata.get("execution_ledger_sha256")
                            if isinstance(
                                coverage_metadata.get("execution_ledger_sha256"), str
                            )
                            else None
                        ),
                    )
                except CoverageScoringError as exc:
                    receipt = build_measurement_receipt(
                        status=MEASUREMENT_INVALID,
                        measurement_policy=config["measurement_policy"],
                        identity=identity,
                        language=language,
                        adapter=adapter,
                        reason=str(exc),
                    )
        measurement_path = (
            run_dir
            / "attempts"
            / str(attempt["attempt_id"])
            / "trusted_metrics"
            / "coverage_receipt.json"
        )
        atomic_write_json(measurement_path, receipt)
        attempt["measurement"] = {
            "schema_version": receipt["schema_version"],
            "status": receipt["status"],
            "sha256": sha256_file(measurement_path),
        }
        attempt["status"] = "measured"
        manifest["updated_at"] = utc_now()
        atomic_write_json(manifest_path, manifest)
    return _finish(manifest_path, manifest, "measure", status="measured")


def evaluate(
    config_path: Path | str,
    *,
    _acquire_lock: bool = True,
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return evaluate(config_path, _acquire_lock=False)
    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "measure"):
        raise RuntimeError("eval requires measure")
    if _phase_done(manifest, "eval"):
        return manifest
    run_dir = Path(config["paths"]["run"])
    for attempt in manifest["attempts"]:
        receipt_path = (
            run_dir
            / "attempts"
            / str(attempt["attempt_id"])
            / "trusted_metrics"
            / "coverage_receipt.json"
        )
        if attempt.get("measurement", {}).get("sha256") != sha256_file(receipt_path):
            raise RuntimeError("coverage measurement changed before evaluation")
        receipt = load_json_object(receipt_path)
        if (
            receipt.get("language") != config["primary_language"]
            or receipt.get("adapter") != config["coverage_adapter"]["adapter"]
        ):
            raise RuntimeError("coverage measurement adapter differs from the frozen config")
        expected_identity = _attempt_measurement_identity(
            config=config, manifest=manifest, attempt=attempt
        )
        score = score_measurement_receipt(
            receipt,
            measurement_policy=config["measurement_policy"],
            expected_identity=expected_identity,
        )
        score_path = receipt_path.parent / "score.json"
        atomic_write_json(score_path, score)
        attempt_dir = run_dir / "attempts" / str(attempt["attempt_id"])
        seal_dir = attempt_dir / "sealed_harness"
        evaluation = build_attempt_evaluation(
            attempt_dir=attempt_dir,
            score=score,
            measurement_receipt=receipt,
            sealed_harness=seal_dir if seal_dir.is_dir() else None,
            golden_sanity=(
                attempt.get("golden_sanity")
                if isinstance(attempt.get("golden_sanity"), Mapping)
                else None
            ),
        )
        evaluation_path = receipt_path.parent / "evaluation.json"
        atomic_write_json(evaluation_path, evaluation)
        attempt["score"] = score
        attempt["evaluation"] = {
            "schema_version": EVALUATION_SCHEMA,
            "sha256": sha256_file(evaluation_path),
        }
        attempt["status"] = "evaluated"
    return _finish(manifest_path, manifest, "eval", status="evaluated")


def report(
    config_path: Path | str,
    *,
    _acquire_lock: bool = True,
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return report(config_path, _acquire_lock=False)
    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "eval"):
        raise RuntimeError("report requires eval")
    if _phase_done(manifest, "report"):
        return load_json_object(Path(config["paths"]["report"]) / "report.json")
    evaluated_manifest_sha256 = sha256_file(manifest_path)
    attempts = []
    run_dir = Path(config["paths"]["run"])
    for attempt in manifest["attempts"]:
        evaluation_path = (
            run_dir
            / "attempts"
            / str(attempt["attempt_id"])
            / "trusted_metrics"
            / "evaluation.json"
        )
        evaluation_record = attempt.get("evaluation")
        if not isinstance(evaluation_record, Mapping):
            raise RuntimeError("attempt is missing its three-layer evaluation")
        if evaluation_record.get("sha256") != sha256_file(evaluation_path):
            raise RuntimeError("attempt evaluation changed before reporting")
        evaluation = load_json_object(evaluation_path)
        if evaluation.get("schema_version") != EVALUATION_SCHEMA:
            raise RuntimeError("attempt evaluation schema is unsupported")
        attempts.append(
            {
                "attempt_id": attempt["attempt_id"],
                "stage1_id": manifest["stage1"]["stage1_id"],
                "repetition": attempt["repetition"],
                "score": attempt["score"],
                "evaluation": evaluation,
            }
        )
    payload = build_coverage_report(
        experiment_id=str(config["experiment_id"]),
        measurement_policy=config["measurement_policy"],
        manifest_sha256=evaluated_manifest_sha256,
        attempts=attempts,
    )
    outputs = write_coverage_report(config["paths"]["report"], payload)
    manifest["report"] = {
        "schema_version": payload["schema_version"],
        "evaluated_manifest_sha256": evaluated_manifest_sha256,
        "report_sha256": sha256_file(outputs["json"]),
    }
    _finish(manifest_path, manifest, "report", status="complete")
    return payload


def run_all(
    config_path: Path | str,
    *,
    author: CoverageAuthor | None = None,
    collector: CoverageCollector | None = None,
    _acquire_lock: bool = True,
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return run_all(
                config_path,
                author=author,
                collector=collector,
                _acquire_lock=False,
            )
    prepare_experiment(config_path, _acquire_lock=False)
    run_agent(config_path, author=author, _acquire_lock=False)
    measure(config_path, collector=collector, _acquire_lock=False)
    evaluate(config_path, _acquire_lock=False)
    payload = report(config_path, _acquire_lock=False)
    _, _, _, manifest = _manifest(config_path)
    return {"manifest": manifest, "report": payload}


__all__ = [
    "CoverageCollector",
    "CoverageCollectorFailure",
    "CoverageToolUnavailable",
    "CoverageAuthor",
    "evaluate",
    "load_config",
    "make_launch_plan",
    "measure",
    "prepare_experiment",
    "report",
    "run_agent",
    "run_all",
    "write_launch_config",
]
