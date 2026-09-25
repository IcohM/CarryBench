"""Legacy v17 golden-observer lifecycle.

Deprecated for new experiments. This remains importable so historical v17
artifacts do not become unreadable. The current CLI uses
``coverage_pipeline`` and never auto-upgrades or mixes these results.
"""

from __future__ import annotations

import json
import re
import shutil
import uuid
from pathlib import Path
from typing import Any, Mapping

from .attempt_runtime import CLEANUP_SCHEMA, RUNTIME_SCHEMA
from .evaluator import compare_observations
from .hidden import (
    HIDDEN_CASE_SET_ID,
    hidden_spec_sha256,
    validate_workspace_support_spec,
)
from .identity import require_current_stage2_identity
from .locking import experiment_lock_for_config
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
from .prepare import (
    GOLDEN_EXECUTION_CONTRACT,
    MANIFEST_SCHEMA,
    atomic_write_json,
    experiment_paths,
    load_config,
    load_json_object,
    prepare_experiment,
    utc_now,
)
from .reporting import REPORT_SCHEMA, write_report
from .replay import (
    HarnessSealError,
    ReplayError,
    ReplayInfrastructureError,
    run_harness_replays,
    seal_harness,
    verify_sealed_harness,
)
from .scoring import SCORING_SCHEMA, build_attempt_metrics
from .runner import (
    STAGE2_ATTEMPT_SCHEMA,
    Stage2ArtifactContractError,
    run_stage2_attempt,
)
from .execution_meter import verify_ledger_seal
from .stage1_reference import (
    Stage1Reference,
    docker_executable_sha256,
    stage1_admission_policy,
)
from .task import (
    build_prompt,
    build_system_prompt,
    load_task_pack,
    sha256_file,
    sha256_text,
    snapshot_sha256,
    snapshot_workspace,
    task_bundle_sha256,
)


_INFRASTRUCTURE_EVENT_STATUSES = frozenset(
    {"abandoned", "cleanup_failed", "launch_failed", "terminated_on_shutdown"}
)


def _manifest(config_path: Path | str) -> tuple[Path, dict[str, Any], Path, dict[str, Any]]:
    source, config = load_config(config_path)
    manifest_path = experiment_paths(str(config["experiment_id"]))["run"] / "manifest.json"
    if not manifest_path.is_file():
        raise RuntimeError(f"experiment has not been prepared: {manifest_path}")
    manifest = load_json_object(manifest_path)
    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        raise RuntimeError("run manifest uses an unsupported schema")
    if manifest.get("config_sha256") != sha256_file(source):
        raise RuntimeError("config changed after the experiment was prepared")
    return source, config, manifest_path, manifest


def _phase_done(manifest: Mapping[str, Any], phase: str) -> bool:
    return phase in manifest.get("completed_phases", [])


def _finish_phase(
    manifest_path: Path,
    manifest: dict[str, Any],
    phase: str,
    status: str,
) -> None:
    phases = list(manifest.get("completed_phases", []))
    if phase not in phases:
        phases.append(phase)
    manifest["completed_phases"] = phases
    manifest["status"] = status
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)


def _load_attempt_metadata(attempt_dir: Path) -> dict[str, Any]:
    path = attempt_dir / "run_metadata.json"
    return load_json_object(path) if path.is_file() else {}


def _attempt_diagnostics(attempt_dir: Path, run_metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Copy bounded resource-use counters into the manifest without paths."""

    def counter(value: Any) -> int:
        if isinstance(value, bool):
            return 0
        try:
            parsed = int(value or 0)
        except (TypeError, ValueError, OverflowError):
            return 0
        return max(parsed, 0)

    result: dict[str, Any] = {}
    agent_result = run_metadata.get("agent_result")
    tool_usage = agent_result.get("tool_usage") if isinstance(agent_result, Mapping) else None
    if isinstance(tool_usage, Mapping):
        result["source"] = {
            "calls": counter(tool_usage.get("source_calls", 0)),
            "bytes_returned": counter(tool_usage.get("source_bytes_returned", 0)),
            "harness_runs": counter(tool_usage.get("harness_runs", 0)),
        }
    runtime = run_metadata.get("runtime")
    if isinstance(runtime, Mapping):
        budget = runtime.get("candidate_budget")
        if isinstance(budget, Mapping):
            result["authoring"] = {
                "candidate_budget": {
                    key: counter(budget.get(key, 0))
                    for key in ("used", "limit", "rejected")
                }
            }
    replay_path = attempt_dir / "replay" / "replay_provenance.json"
    if replay_path.is_file():
        try:
            provenance = load_json_object(replay_path)
        except (OSError, ValueError):
            provenance = {}
        replays = provenance.get("replays") if isinstance(provenance, Mapping) else None
        if isinstance(replays, list):
            replay_budgets: list[dict[str, int]] = []
            for replay in replays:
                budget = replay.get("candidate_budget") if isinstance(replay, Mapping) else None
                if not isinstance(budget, Mapping):
                    continue
                replay_budgets.append(
                    {
                        key: counter(budget.get(key, 0))
                        for key in ("used", "limit", "rejected")
                    }
                )
            result["replay"] = replay_budgets
    cleanup = run_metadata.get("cleanup")
    if isinstance(cleanup, Mapping):
        result["cleanup_status"] = cleanup.get("status")
    return result


def _archive_path(path: Path, reason: str) -> Path | None:
    """Move a partial generation aside without deleting failure evidence."""

    if not path.exists():
        return None
    for index in range(1, 10_000):
        archived = path.with_name(f"{path.name}.{reason}-{index:03d}")
        if not archived.exists():
            path.replace(archived)
            return archived
    raise RuntimeError(f"too many archived generations beside {path}")


def _failure(
    *, kind: str, code: str, phase: str, error: BaseException, retryable: bool
) -> dict[str, Any]:
    return {
        "kind": kind,
        "code": code,
        "phase": phase,
        "retryable": retryable,
        "message": f"{type(error).__name__}: {error}",
        "at": utc_now(),
    }


def run_agent(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    """Run each missing Stage2 attempt exactly once, checkpointing every attempt."""

    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return run_agent(config_path, _acquire_lock=False)

    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "prepare"):
        raise RuntimeError("run-agent requires a completed prepare phase")
    if _phase_done(manifest, "run-agent"):
        return manifest
    require_current_stage2_identity(config["stage2_identity"])

    manifest["status"] = "running_agent"
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)
    stage1_id = str(manifest["stage1"]["stage1_id"])
    instance_id = str(manifest["instance_id"])
    repetitions = int(config["repetitions"])
    infrastructure_failures: list[str] = []

    for task_record in manifest["tasks"]:
        task_id = str(task_record["task_id"])
        task = load_task_pack(task_record["task_bundle"])
        attempts = {
            int(value["repetition"]): value
            for value in task_record.get("attempts", [])
            if isinstance(value, dict) and value.get("repetition") is not None
        }
        for repetition in range(1, repetitions + 1):
            existing = attempts.get(repetition)
            if existing and existing.get("status") in {
                "stage2_completed",
                "stage2_agent_failed",
                "replay_completed",
                "replay_agent_failed",
                "evaluated",
            }:
                continue

            attempt_dir = (
                Path(task_record["task_bundle"]).parent
                / "stage2"
                / f"r{repetition:03d}"
            )
            if existing and attempt_dir.exists():
                metadata = _load_attempt_metadata(attempt_dir)
                if metadata.get("status") == "completed":
                    existing.update(
                        {
                            "status": "stage2_completed",
                            "run_metadata": str(attempt_dir / "run_metadata.json"),
                            "attempt_started": bool(metadata.get("started_at")),
                        }
                    )
                    attempts[repetition] = existing
                    task_record["attempts"] = [
                        attempts[index] for index in sorted(attempts)
                    ]
                    atomic_write_json(manifest_path, manifest)
                    continue
                archived = _archive_path(attempt_dir, "infrastructure")
                history = list(existing.get("stage2_runs", []))
                history.append(
                    {
                        "generation": int(existing.get("generation", 1)),
                        "status": existing.get("status", "interrupted"),
                        "attempt_dir": str(archived) if archived else None,
                        "failure": existing.get("failure"),
                    }
                )
            else:
                history = list(existing.get("stage2_runs", [])) if existing else []
                if existing:
                    history.append(
                        {
                            "generation": int(existing.get("generation", 1)),
                            "status": existing.get("status", "interrupted"),
                            "attempt_dir": None,
                            "failure": existing.get("failure"),
                        }
                    )

            record: dict[str, Any] = {
                "repetition": repetition,
                "attempt_id": f"{task_id}.r{repetition:03d}",
                "attempt_dir": str(attempt_dir),
                "status": "scheduled",
                "counted_in_denominator": None,
                "generation": int(existing.get("generation", 0)) + 1 if existing else 1,
                "stage2_runs": history,
            }
            attempts[repetition] = record
            task_record["attempts"] = [attempts[index] for index in sorted(attempts)]
            atomic_write_json(manifest_path, manifest)

            try:
                record["status"] = "running"
                atomic_write_json(manifest_path, manifest)
                metadata = run_stage2_attempt(
                    task,
                    stage1_id=stage1_id,
                    canonical_stage1_path=task_record["canonical_stage1_path"],
                    canonical_stage1_identity=task_record[
                        "canonical_stage1_identity"
                    ],
                    instance_id=instance_id,
                    attempt_dir=attempt_dir,
                    model_profile=str(config["model_profile"]),
                    stage2_identity=config["stage2_identity"],
                    task_image_id=str(task_record["task_image_id"]),
                    task_image_tag=str(task_record["task_image_tag"]),
                    support_bundle=task_record["authoring_support_bundle"],
                    anonymous_stage1=True,
                    hard_sandbox=True,
                )
                record.update(
                    {
                        "status": "stage2_completed",
                        "run_metadata": str(attempt_dir / "run_metadata.json"),
                        "attempt_started": bool(metadata.get("started_at")),
                    }
                )
            except KeyboardInterrupt as exc:
                metadata = _load_attempt_metadata(attempt_dir)
                failure = _failure(
                    kind="operator",
                    code="keyboard_interrupt",
                    phase="run-agent",
                    error=exc,
                    retryable=True,
                )
                record.update(
                    {
                        "status": "interrupted",
                        "run_metadata": (
                            str(attempt_dir / "run_metadata.json") if metadata else None
                        ),
                        "attempt_started": bool(metadata.get("started_at")),
                        "failure": failure,
                        "error": failure["message"],
                    }
                )
                manifest["status"] = "interrupted"
                manifest["last_failure"] = failure
                raise
            except Stage2ArtifactContractError as exc:
                metadata = _load_attempt_metadata(attempt_dir)
                failure = _failure(
                    kind="agent",
                    code="invalid_stage2_artifact",
                    phase="run-agent",
                    error=exc,
                    retryable=False,
                )
                record.update(
                    {
                        "status": "stage2_agent_failed",
                        "run_metadata": (
                            str(attempt_dir / "run_metadata.json") if metadata else None
                        ),
                        "attempt_started": bool(metadata.get("started_at")),
                        "failure": failure,
                        "error": failure["message"],
                        "counted_in_denominator": True,
                    }
                )
            except Exception as exc:
                metadata = _load_attempt_metadata(attempt_dir)
                failure = _failure(
                    kind="infrastructure",
                    code="stage2_runtime_error",
                    phase="run-agent",
                    error=exc,
                    retryable=True,
                )
                record.update(
                    {
                        "status": "infrastructure_failed",
                        "run_metadata": (
                            str(attempt_dir / "run_metadata.json") if metadata else None
                        ),
                        "attempt_started": bool(metadata.get("started_at")),
                        "failure": failure,
                        "error": failure["message"],
                        "counted_in_denominator": False,
                    }
                )
                infrastructure_failures.append(record["attempt_id"])
                manifest["last_failure"] = failure
            finally:
                task_record["attempts"] = [attempts[index] for index in sorted(attempts)]
                manifest["updated_at"] = utc_now()
                atomic_write_json(manifest_path, manifest)

    if infrastructure_failures:
        manifest["status"] = "agent_incomplete"
        manifest["updated_at"] = utc_now()
        atomic_write_json(manifest_path, manifest)
        raise RuntimeError(
            "Stage2 infrastructure failed for: "
            + ", ".join(infrastructure_failures)
            + "; rerun run-agent to create a preserved replacement generation"
        )
    _finish_phase(manifest_path, manifest, "run-agent", "agent_complete")
    return manifest


def replay(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    """Seal every Stage2 harness and execute it twice without a model."""

    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return replay(config_path, _acquire_lock=False)

    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "run-agent"):
        raise RuntimeError("replay requires a completed run-agent phase")
    if _phase_done(manifest, "replay"):
        return manifest

    limits = replay_limits()
    if config.get("replay_limits") != limits:
        raise RuntimeError("replay resource limits differ from the official protocol")
    manifest["status"] = "replaying"
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)
    replay_blockers: list[str] = []

    for task_record in manifest["tasks"]:
        pack = load_task_pack(task_record["replay_task_bundle"])
        for attempt in task_record.get("attempts", []):
            if attempt.get("clean_replay_ok") is not None:
                continue
            attempt_dir = Path(str(attempt["attempt_dir"]))
            seal_dir = attempt_dir / "sealed_harness"
            replay_root = attempt_dir / "replay"
            # v5 exports only the allowlisted, sealed submission.  The old
            # output/workspace tree is intentionally not persisted.
            output_workspace = attempt_dir / "submission"
            failure_path = attempt_dir / "replay_failure.json"
            seal_preexisted = seal_dir.exists()
            try:
                if seal_dir.exists():
                    seal_metadata = verify_sealed_harness(seal_dir)
                else:
                    seal_metadata = seal_harness(
                        output_workspace,
                        seal_dir,
                        max_files=int(limits["max_harness_files"]),
                        max_bytes=int(limits["max_harness_bytes"]),
                    )
                if replay_root.exists():
                    archived = _archive_path(replay_root, "infrastructure")
                    attempt.setdefault("replay_runs", []).append(
                        {
                            "status": "infrastructure_failed",
                            "replay_dir": str(archived) if archived else None,
                            "failure": attempt.get("replay_failure_record"),
                        }
                    )
                replay_metadata = run_harness_replays(
                    seal_dir,
                    task_record["canonical_stage1_path"],
                    pack,
                    task_image=str(task_record["task_image"]),
                    image_id=str(task_record["task_image_id"]),
                    stage1_id=str(manifest["stage1"]["stage1_id"]),
                    stage1_identity=task_record[
                        "canonical_stage1_identity"
                    ],
                    support_bundle=task_record["replay_support_bundle"],
                    replay_root=replay_root,
                    timeout_seconds=float(limits["timeout_seconds"]),
                    cpus=float(limits["cpus"]),
                    memory=str(limits["memory"]),
                    pids_limit=int(limits["pids_limit"]),
                    tmpfs_size=str(limits["tmpfs_size"]),
                    max_result_bytes=int(limits["max_result_bytes"]),
                    max_log_bytes=int(limits["max_log_bytes"]),
                )
                attempt.update(
                    {
                        "status": "replay_completed",
                        "sealed_harness": str(seal_dir),
                        "seal_manifest": str(seal_dir / "seal_manifest.json"),
                        "sealed_harness_tree_sha256": seal_metadata["tree_sha256"],
                        "replay_dir": str(replay_root),
                        "replay_provenance": str(
                            replay_root / "replay_provenance.json"
                        ),
                        "replay_result": str(replay_metadata["scored_result"]),
                        "replay_result_sha256": replay_metadata[
                            "scored_result_sha256"
                        ],
                        "clean_replay_ok": True,
                        "scored_observation_source": "model_free_clean_replay",
                        "agent_result_used_for_scoring": False,
                    }
                )
            except KeyboardInterrupt as exc:
                failure = _failure(
                    kind="operator",
                    code="keyboard_interrupt",
                    phase="replay",
                    error=exc,
                    retryable=True,
                )
                attempt.update(
                    {
                        "status": "interrupted",
                        "replay_status": "interrupted",
                        "replay_failure_record": failure,
                        "clean_replay_ok": None,
                    }
                )
                manifest["status"] = "interrupted"
                manifest["last_failure"] = failure
                raise
            except ReplayInfrastructureError as exc:
                failure_record = _failure(
                    kind="infrastructure",
                    code="replay_runtime_error",
                    phase="replay",
                    error=exc,
                    retryable=True,
                )
                failure = {
                    "schema_version": "pb-testability-replay-failure-v1",
                    "status": "infrastructure_failed",
                    "error": failure_record["message"],
                    "failure": failure_record,
                    "created_at": utc_now(),
                    "agent_result_used": False,
                    "model_invocations": 0,
                }
                atomic_write_json(failure_path, failure)
                attempt.update(
                    {
                        "status": "replay_infrastructure_failed",
                        "replay_status": "infrastructure_failed",
                        "sealed_harness": str(seal_dir) if seal_dir.exists() else None,
                        "replay_dir": str(replay_root) if replay_root.exists() else None,
                        "replay_failure": str(failure_path),
                        "replay_failure_record": failure_record,
                        "clean_replay_ok": None,
                        "counted_in_denominator": False,
                        "scored_observation_source": "model_free_clean_replay",
                        "agent_result_used_for_scoring": False,
                        "replay_error": failure["error"],
                    }
                )
                replay_blockers.append(str(attempt["attempt_id"]))
                manifest["last_failure"] = failure_record
            except (HarnessSealError, ReplayError) as exc:
                if isinstance(exc, HarnessSealError) and seal_preexisted:
                    failure_record = _failure(
                        kind="protocol",
                        code="sealed_harness_integrity_error",
                        phase="replay",
                        error=exc,
                        retryable=False,
                    )
                    atomic_write_json(
                        failure_path,
                        {
                            "schema_version": "pb-testability-replay-failure-v1",
                            "status": "protocol_invalid",
                            "error": failure_record["message"],
                            "failure": failure_record,
                            "created_at": utc_now(),
                            "agent_result_used": False,
                            "model_invocations": 0,
                        },
                    )
                    attempt.update(
                        {
                            "status": "replay_protocol_invalid",
                            "replay_status": "protocol_invalid",
                            "replay_failure": str(failure_path),
                            "replay_failure_record": failure_record,
                            "clean_replay_ok": None,
                            "counted_in_denominator": False,
                            "replay_error": failure_record["message"],
                        }
                    )
                    replay_blockers.append(str(attempt["attempt_id"]))
                    manifest["last_failure"] = failure_record
                    continue
                failure_record = _failure(
                    kind="agent",
                    code=(
                        "invalid_harness"
                        if isinstance(exc, HarnessSealError)
                        else "harness_replay_failed"
                    ),
                    phase="replay",
                    error=exc,
                    retryable=False,
                )
                failure = {
                    "schema_version": "pb-testability-replay-failure-v1",
                    "status": "failed",
                    "error": failure_record["message"],
                    "failure": failure_record,
                    "created_at": utc_now(),
                    "agent_result_used": False,
                    "model_invocations": 0,
                }
                atomic_write_json(failure_path, failure)
                attempt.update(
                    {
                        "status": "replay_agent_failed",
                        "replay_status": "agent_failed",
                        "sealed_harness": str(seal_dir) if seal_dir.exists() else None,
                        "replay_dir": str(replay_root) if replay_root.exists() else None,
                        "replay_failure": str(failure_path),
                        "clean_replay_ok": False,
                        "scored_observation_source": "model_free_clean_replay",
                        "agent_result_used_for_scoring": False,
                        "replay_error": failure["error"],
                        "replay_failure_record": failure_record,
                    }
                )
            except Exception as exc:
                failure_record = _failure(
                    kind="infrastructure",
                    code="replay_runtime_error",
                    phase="replay",
                    error=exc,
                    retryable=True,
                )
                failure = {
                    "schema_version": "pb-testability-replay-failure-v1",
                    "status": "infrastructure_failed",
                    "error": failure_record["message"],
                    "failure": failure_record,
                    "created_at": utc_now(),
                    "agent_result_used": False,
                    "model_invocations": 0,
                }
                atomic_write_json(failure_path, failure)
                attempt.update(
                    {
                        "status": "replay_infrastructure_failed",
                        "replay_status": "infrastructure_failed",
                        "sealed_harness": str(seal_dir) if seal_dir.exists() else None,
                        "replay_dir": str(replay_root) if replay_root.exists() else None,
                        "replay_failure": str(failure_path),
                        "replay_failure_record": failure_record,
                        "clean_replay_ok": None,
                        "counted_in_denominator": False,
                        "scored_observation_source": "model_free_clean_replay",
                        "agent_result_used_for_scoring": False,
                        "replay_error": failure["error"],
                    }
                )
                replay_blockers.append(str(attempt["attempt_id"]))
                manifest["last_failure"] = failure_record
            finally:
                manifest["updated_at"] = utc_now()
                atomic_write_json(manifest_path, manifest)

    if replay_blockers:
        manifest["status"] = "replay_incomplete"
        manifest["updated_at"] = utc_now()
        atomic_write_json(manifest_path, manifest)
        raise RuntimeError(
            "Replay could not complete for: "
            + ", ".join(replay_blockers)
            + "; resolve the infrastructure or integrity failure before resuming"
        )
    _finish_phase(manifest_path, manifest, "replay", "replay_complete")
    return manifest


def _provenance_errors(
    *,
    config: Mapping[str, Any],
    manifest: Mapping[str, Any],
    task_record: Mapping[str, Any],
    golden_metadata: Mapping[str, Any],
    run_metadata: Mapping[str, Any],
    attempt: Mapping[str, Any],
    current_stage1_identity: Mapping[str, Any] | None = None,
    current_stage1_error: str | None = None,
) -> list[str]:
    """Validate one attempt against the v5 artifact and identity contract.

    The check intentionally authenticates the canonical Stage1 reference by
    identity rather than reading a persisted ``prepared_stage1`` tree.  All
    paths that survive an attempt are bounded descendants of that attempt's
    run directory; the only Stage1 path is the user-provided canonical path.
    """

    errors: list[str] = []
    public_pack = load_task_pack(task_record["task_bundle"])
    replay_pack = load_task_pack(task_record["replay_task_bundle"])
    canonical_path = Path(str(task_record.get("canonical_stage1_path", ""))).expanduser()
    if not canonical_path.is_absolute():
        errors.append("task canonical_stage1_path is not absolute")
    try:
        canonical_path = canonical_path.resolve(strict=True)
    except (OSError, RuntimeError):
        errors.append("task canonical_stage1_path is unavailable")

    stage1_manifest = manifest.get("stage1")
    if not isinstance(stage1_manifest, Mapping):
        errors.append("manifest is missing canonical Stage1 identity")
        stage1_manifest = {}
    expected_identity = stage1_manifest.get("identity")
    if not isinstance(expected_identity, Mapping):
        expected_identity = task_record.get("canonical_stage1_identity")
    if not isinstance(expected_identity, Mapping):
        expected_identity = {}

    if current_stage1_error:
        errors.append(f"canonical Stage1 identity verification failed: {current_stage1_error}")
    if current_stage1_identity is not None and dict(current_stage1_identity) != dict(expected_identity):
        errors.append("canonical Stage1 identity changed before scoring")
    if task_record.get("canonical_stage1_identity") != dict(expected_identity):
        errors.append("task canonical Stage1 identity differs from manifest")
    expected_admission_receipt = stage1_manifest.get("admission_receipt")
    if not isinstance(expected_admission_receipt, Mapping):
        errors.append("manifest is missing the Stage1 admission receipt")
        expected_admission_receipt = {}
    if expected_admission_receipt.get("stage1_tree_sha256") != expected_identity.get(
        "tree_sha256"
    ):
        errors.append("Stage1 admission receipt tree hash differs from identity")
    if task_record.get("canonical_stage1_path") != expected_identity.get("canonical_path"):
        errors.append("task canonical Stage1 path differs from identity")
    if stage1_manifest.get("canonical_path") != expected_identity.get("canonical_path"):
        errors.append("manifest canonical Stage1 path differs from identity")
    if canonical_path.is_absolute() and expected_identity.get("canonical_path"):
        try:
            if canonical_path != Path(str(expected_identity["canonical_path"])).resolve():
                errors.append("canonical Stage1 path resolves differently from identity")
        except (OSError, RuntimeError):
            errors.append("canonical Stage1 identity path is invalid")

    expected_direct = {
        "instance_id": manifest.get("instance_id"),
        "stage1_id": stage1_manifest.get("stage1_id"),
        "task_id": task_record.get("task_id"),
    }
    for field, expected in expected_direct.items():
        if golden_metadata.get(field) != expected:
            errors.append(f"golden {field} differs from manifest")
        if run_metadata.get(field) != expected:
            errors.append(f"attempt {field} differs from manifest")

    def _json_normalized(value: Any) -> Any:
        return json.loads(json.dumps(value, sort_keys=True))

    global_protocol = {
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "sandbox_version": SANDBOX_VERSION,
        "replay_version": REPLAY_VERSION,
        "stage2_limits": stage2_limits(),
        "replay_limits": replay_limits(),
        "sandbox_compatibility": sandbox_compatibility(),
        "tool_policy": _json_normalized(tool_policy()),
        "source_limits": source_limits(),
        "stage1_admission_policy": stage1_admission_policy(),
        "submission_limits": _json_normalized(submission_limits()),
        "authoring_budget_policy": authoring_budget_policy(),
        "execution_limits": execution_limits(),
        "executor_security": executor_security(),
        "candidate_budget_limits": config.get("candidate_budget_limits"),
        "hard_sandbox": True,
        "anonymous_stage1": True,
        "replay_required": True,
        "hidden_replay_inputs": HIDDEN_REPLAY_INPUTS,
        "replay_input_policy": REPLAY_INPUT_POLICY,
        "hidden_case_set_id": HIDDEN_CASE_SET_ID,
        "stage2_identity": config.get("stage2_identity"),
    }
    for field, expected in global_protocol.items():
        if config.get(field) != expected:
            errors.append(f"config {field} differs from official protocol")
        if manifest.get(field) != expected:
            errors.append(f"manifest {field} differs from official protocol")

    run_protocol = {
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "sandbox_version": SANDBOX_VERSION,
        "replay_version": REPLAY_VERSION,
        "stage2_limits": stage2_limits(),
        "replay_limits": replay_limits(),
        "execution_limits": execution_limits(),
        "executor_security": executor_security(),
        "tool_policy": _json_normalized(tool_policy()),
        "source_limits": source_limits(),
        "submission_limits": _json_normalized(submission_limits()),
        "authoring_budget_policy": authoring_budget_policy(),
        "sandbox_compatibility": sandbox_compatibility(),
        "hard_sandbox": True,
        "anonymous_stage1": True,
        "stage2_identity": config.get("stage2_identity"),
    }
    for field, expected in run_protocol.items():
        if run_metadata.get(field) != expected:
            errors.append(f"attempt {field} differs from official protocol")

    hidden_commitment = manifest.get("hidden_seed_sha256")
    if not isinstance(hidden_commitment, str) or not re.fullmatch(r"[0-9a-f]{64}", hidden_commitment):
        errors.append("manifest hidden input commitment is invalid")
    for field, expected in {
        "protocol_mode": PROTOCOL_MODE,
        "protocol_version": PROTOCOL_VERSION,
        "sandbox_version": SANDBOX_VERSION,
        "replay_version": REPLAY_VERSION,
        "sandbox_compatibility": sandbox_compatibility(),
        "hidden_replay_inputs": True,
        "replay_input_policy": REPLAY_INPUT_POLICY,
        "hidden_case_set_id": HIDDEN_CASE_SET_ID,
        "hidden_seed_sha256": hidden_commitment,
    }.items():
        if golden_metadata.get(field) != expected:
            errors.append(f"golden {field} differs from official protocol")
    if golden_metadata.get("golden_execution_contract") != GOLDEN_EXECUTION_CONTRACT:
        errors.append("golden execution contract differs from official protocol")
    golden_replays = golden_metadata.get("golden_replays")
    if not isinstance(golden_replays, list) or len(golden_replays) != 2:
        errors.append("golden replay evidence is invalid")
    else:
        for replay_index, replay in enumerate(golden_replays, start=1):
            if not isinstance(replay, Mapping):
                errors.append(f"golden replay-{replay_index} evidence is invalid")
                continue
            if replay.get("runtime_schema") != RUNTIME_SCHEMA:
                errors.append(f"golden replay-{replay_index} runtime schema differs")
            if replay.get("cleanup_schema") != CLEANUP_SCHEMA:
                errors.append(f"golden replay-{replay_index} cleanup schema differs")

    # Hash only the small persisted task/support artifacts.  Stage1 hashes
    # come from the canonical identity above; no copy is traversed here.
    try:
        authoring_support = Path(str(task_record["authoring_support_bundle"])).resolve(strict=True)
        replay_support = Path(str(task_record["replay_support_bundle"])).resolve(strict=True)
        validate_workspace_support_spec(public_pack, authoring_support)
        validate_workspace_support_spec(replay_pack, replay_support)
        artifact_hashes = {
            "canonical_stage1_tree_sha256": expected_identity.get("tree_sha256"),
            "executable_sha256": expected_identity.get("executable_sha256"),
            "task_bundle_sha256": task_bundle_sha256(public_pack),
            "replay_task_bundle_sha256": task_bundle_sha256(replay_pack),
            "contract_sha256": sha256_file(public_pack.contract_path),
            "prompt_sha256": sha256_text(
                build_prompt(public_pack, str(stage1_manifest.get("stage1_id")), anonymous_stage1=True)
            ),
            "system_prompt_sha256": sha256_text(build_system_prompt(public_pack)),
            "golden_sha256": sha256_file(Path(str(task_record["golden"]))),
            "hidden_spec_sha256": hidden_spec_sha256(replay_pack.spec),
            "authoring_support_bundle_sha256": snapshot_sha256(snapshot_workspace(authoring_support)),
            "replay_support_bundle_sha256": snapshot_sha256(snapshot_workspace(replay_support)),
        }
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        artifact_hashes = {}
        errors.append(f"cannot rehash prepared task artifacts: {exc}")

    task_record_hash_fields = {
        "task_bundle_sha256",
        "replay_task_bundle_sha256",
        "contract_sha256",
        "golden_sha256",
        "hidden_spec_sha256",
        "authoring_support_bundle_sha256",
        "replay_support_bundle_sha256",
    }
    for field, actual in artifact_hashes.items():
        if field in task_record_hash_fields and task_record.get(field) != actual:
            errors.append(f"task record {field} differs from artifact")
        if golden_metadata.get(field) != actual:
            errors.append(f"golden metadata {field} differs from artifact")
    golden_hash = artifact_hashes.get("golden_sha256")
    if golden_hash is not None:
        if golden_metadata.get("golden_replay_sha256") != [golden_hash, golden_hash]:
            errors.append("golden replay hashes are not two identical golden results")
    if replay_pack.contract != public_pack.contract:
        errors.append("private replay changed the public result contract")
    if task_record.get("hidden_spec_sha256") != artifact_hashes.get("hidden_spec_sha256"):
        errors.append("task record hidden spec hash differs")

    budget = candidate_budget_limits(public_pack.required_candidate_starts_per_observer_run)
    if task_record.get("candidate_budget_limits") != budget:
        errors.append("task candidate budget differs from its contract")
    if golden_metadata.get("candidate_budget_limits") != budget:
        errors.append("golden candidate budget differs from task contract")
    image_id = task_record.get("task_image_id")
    if golden_metadata.get("task_image_id") != image_id:
        errors.append("golden task_image_id differs from task record")
    if run_metadata.get("task_image_id") != image_id:
        errors.append("attempt task_image_id differs from task record")
    if run_metadata.get("task_image_tag") != task_record.get("task_image_tag"):
        errors.append("attempt task_image_tag differs from task record")
    if run_metadata.get("canonical_stage1_path") != str(canonical_path):
        errors.append("attempt canonical Stage1 path differs from task record")
    if run_metadata.get("canonical_stage1_identity") != dict(expected_identity):
        errors.append("attempt canonical Stage1 identity differs from task record")
    if run_metadata.get("stage1_admission_receipt") != dict(
        expected_admission_receipt
    ):
        errors.append("attempt Stage1 admission receipt differs from manifest")
    if run_metadata.get("instance_stage1_copy") is not False:
        errors.append("attempt did not prove direct canonical Stage1 usage")
    if run_metadata.get("support_bundle"):
        if Path(str(run_metadata["support_bundle"])).resolve() != Path(
            str(task_record["authoring_support_bundle"])
        ).resolve():
            errors.append("attempt used the wrong authoring support bundle")
    if run_metadata.get("support_bundle_sha256") != task_record.get("authoring_support_bundle_sha256"):
        errors.append("attempt support bundle hash differs")
    if run_metadata.get("candidate_budget_limits") != budget:
        errors.append("attempt candidate budget differs from task contract")
    if run_metadata.get("schema_version") != STAGE2_ATTEMPT_SCHEMA:
        errors.append("attempt metadata uses an unsupported schema")
    for field in (
        "task_bundle_sha256",
        "contract_sha256",
        "prompt_sha256",
        "system_prompt_sha256",
    ):
        if run_metadata.get(field) != artifact_hashes.get(field):
            errors.append(f"attempt {field} differs from authoring artifact")
    required_starts = public_pack.required_candidate_starts_per_observer_run
    if run_metadata.get("required_candidate_starts_per_observer_run") != required_starts:
        errors.append("attempt required candidate starts differ from task contract")
    golden_starts = golden_metadata.get("golden_candidate_starts")
    if not isinstance(golden_starts, Mapping) or (
        golden_starts.get("declared") != required_starts
        or golden_starts.get("observed") != [required_starts, required_starts]
        or golden_starts.get("admission_proven") is not True
    ):
        errors.append("golden candidate-start admission is invalid")

    attempt_dir = Path(str(attempt.get("attempt_dir", ""))).resolve()
    run_metadata_path = attempt_dir / "run_metadata.json"
    if not attempt.get("run_metadata") or Path(
        str(attempt["run_metadata"])
    ).resolve() != run_metadata_path.resolve():
        errors.append("attempt metadata path is invalid")
    if run_metadata.get("trajectory_path") and Path(
        str(run_metadata["trajectory_path"])
    ).resolve() != (attempt_dir / "trajectory.json").resolve():
        errors.append("attempt trajectory path is invalid")
    # v5 persistent output allowlist: no Stage1/workspace copies or old v4
    # output trees may be present in an attempt generation.
    forbidden_names = {
        "frozen_stage1", "prepared_stage1", "replay_stage1", "preload",
        "preload_workspace", "workspace", "output", "replay_workspace",
    }
    if attempt_dir.is_dir():
        for path in attempt_dir.rglob("*"):
            relative = path.relative_to(attempt_dir)
            if relative.parts and relative.parts[0] in {"submission", "sealed_harness"}:
                continue
            if path.name in forbidden_names:
                errors.append(f"attempt contains forbidden v4 artifact: {path.name}")
                break

    def _verify_attempt_ledger(
        path: Path,
        *,
        limit: int,
        label: str,
        expected_accepted: int | None = None,
        expected_rejected: int | None = None,
    ) -> None:
        try:
            ledger = verify_ledger_seal(path)
        except Exception as exc:
            errors.append(f"{label} ledger is invalid: {exc}")
            return
        if ledger.get("stage1_id") != stage1_manifest.get("stage1_id"):
            errors.append(f"{label} ledger Stage1 id differs")
        if ledger.get("executable_sha256") != expected_identity.get("executable_sha256"):
            errors.append(f"{label} ledger executable hash differs")
        if ledger.get("limit") != limit:
            errors.append(f"{label} ledger budget differs")
        if ledger.get("clean_shutdown") is not True:
            errors.append(f"{label} ledger did not shut down cleanly")
        if expected_accepted is not None and ledger.get("accepted") != expected_accepted:
            errors.append(f"{label} ledger accepted-start count differs")
        if expected_rejected is not None and ledger.get("rejected") != expected_rejected:
            errors.append(f"{label} ledger rejected-start count differs")
        events = ledger.get("events")
        if not isinstance(events, list):
            errors.append(f"{label} ledger events are invalid")
            return
        failed_statuses = sorted(
            {
                str(event.get("status"))
                for event in events
                if isinstance(event, Mapping)
                and event.get("accepted") is True
                and (
                    event.get("status") in _INFRASTRUCTURE_EVENT_STATUSES
                    or event.get("status")
                    not in {"completed", "timed_out", "request_invalid"}
                )
            }
        )
        if failed_statuses:
            errors.append(
                f"{label} ledger contains infrastructure failure status: "
                + ", ".join(failed_statuses)
            )

    runtime = run_metadata.get("runtime")
    if not isinstance(runtime, Mapping) or runtime.get("schema_version") != RUNTIME_SCHEMA:
        errors.append("attempt runtime uses an unsupported schema")
    authoring_ledger = attempt_dir / "ledgers" / "authoring.json"
    if isinstance(runtime, Mapping) and runtime.get("ledger"):
        if Path(str(runtime["ledger"])).resolve() != authoring_ledger.resolve():
            errors.append("attempt runtime ledger path is invalid")
    _verify_attempt_ledger(authoring_ledger, limit=int(budget["authoring_limit"]), label="authoring")
    cleanup = run_metadata.get("cleanup")
    cleanup_path = attempt_dir / "cleanup_authoring.json"
    if not cleanup_path.is_file():
        errors.append("attempt cleanup receipt is missing")
    else:
        try:
            cleanup_value = load_json_object(cleanup_path)
            if cleanup_value.get("schema_version") != CLEANUP_SCHEMA:
                errors.append("attempt cleanup receipt uses an unsupported schema")
            if cleanup_value.get("status") != "completed" or cleanup_value.get(
                "zero_residual_containers"
            ) is not True:
                errors.append("attempt cleanup receipt is incomplete")
            if not isinstance(cleanup, Mapping) or dict(cleanup) != cleanup_value:
                errors.append("attempt cleanup metadata differs from its receipt")
        except (OSError, ValueError):
            errors.append("attempt cleanup receipt is invalid")

    if attempt.get("clean_replay_ok") is True:
        try:
            seal_path = (attempt_dir / "sealed_harness").resolve()
            seal = verify_sealed_harness(seal_path)
            submission_path = (attempt_dir / "submission").resolve()
            if seal.get("source_workspace") and Path(str(seal["source_workspace"])).resolve() != submission_path:
                errors.append("sealed harness was not created from the submission")
            if attempt.get("sealed_harness_tree_sha256") != seal.get("tree_sha256"):
                errors.append("sealed harness hash differs from attempt record")
            provenance_path = (attempt_dir / "replay" / "replay_provenance.json").resolve()
            result_path = (attempt_dir / "replay" / "scored_result.json").resolve()
            if not attempt.get("replay_provenance") or Path(
                str(attempt["replay_provenance"])
            ).resolve() != provenance_path:
                errors.append("attempt replay provenance path differs")
            provenance = load_json_object(provenance_path)
            result_hash = sha256_file(result_path)
            expected_replay = {
                "schema_version": "pb-testability-replay-v3",
                "status": "completed",
                "model_invocations": 0,
                "agent_result_used": False,
                "byte_identical": True,
                "task_image": task_record.get("task_image"),
                "image_id": image_id,
                "canonical_stage1_path": str(canonical_path),
                "canonical_stage1_identity": dict(expected_identity),
                "stage1_id": stage1_manifest.get("stage1_id"),
                "support_bundle": str(Path(str(task_record["replay_support_bundle"])).resolve()),
                "support_bundle_snapshot_sha256": task_record.get("replay_support_bundle_sha256"),
                "executable_sha256": expected_identity.get("executable_sha256"),
                "sealed_harness": str(seal_path),
                "sealed_harness_tree_sha256": seal.get("tree_sha256"),
                "result_file": replay_pack.result_file,
                "scored_result": str(result_path),
                "scored_result_sha256": result_hash,
            }
            for field, expected in expected_replay.items():
                if provenance.get(field) != expected:
                    errors.append(f"replay provenance {field} differs")
            if attempt.get("replay_result") and Path(str(attempt["replay_result"])).resolve() != result_path:
                errors.append("attempt replay result path differs")
            if attempt.get("replay_result_sha256") != result_hash:
                errors.append("replay result hash differs from attempt record")
            expected_sandbox = {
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
                "cpus": replay_limits()["cpus"],
                "memory": replay_limits()["memory"],
                "pids_limit": replay_limits()["pids_limit"],
                "tmpfs_size": replay_limits()["tmpfs_size"],
                "timeout_seconds": replay_limits()["timeout_seconds"],
                "max_log_bytes": replay_limits()["max_log_bytes"],
            }
            if provenance.get("sandbox") != expected_sandbox:
                errors.append("replay sandbox differs from official limits")
            if provenance.get("executor_security") != executor_security():
                errors.append("replay executor security differs from official policy")
            replay_runs = provenance.get("replays")
            if not isinstance(replay_runs, list) or len(replay_runs) != 2:
                errors.append("replay provenance does not contain two runs")
            elif [item.get("repetition") for item in replay_runs if isinstance(item, Mapping)] != [1, 2]:
                errors.append("replay provenance repetition ids differ")
            else:
                for repetition, replay_run in enumerate(replay_runs, 1):
                    if not isinstance(replay_run, Mapping):
                        errors.append("replay provenance contains a non-object run")
                        continue
                    if replay_run.get("status") != "completed" or replay_run.get("exit_code") != 0:
                        errors.append("replay provenance contains a failed run")
                    replay_result = Path(str(replay_run.get("result_path", ""))).resolve()
                    expected_result = (attempt_dir / "replay" / f"replay-{repetition}" / "result.json").resolve()
                    if replay_result != expected_result:
                        errors.append("replay run result path differs")
                    if not replay_result.is_file() or sha256_file(replay_result) != result_hash:
                        errors.append("replay run artifact differs from scored result")
                    if replay_run.get("result_sha256") != result_hash:
                        errors.append("replay run result hash differs")
                    if replay_run.get("result_bytes") != result_path.stat().st_size:
                        errors.append("replay run result size differs")
                    budget_status = replay_run.get("candidate_budget")
                    if not isinstance(budget_status, Mapping):
                        errors.append("replay candidate budget is missing")
                    else:
                        try:
                            replay_limit = int(budget["replay_limit"])
                            replay_used = int(budget_status.get("used", -1))
                            replay_declared_limit = int(
                                budget_status.get("limit", -1)
                            )
                            replay_rejected = int(
                                budget_status.get("rejected", 0)
                            )
                        except (TypeError, ValueError, OverflowError):
                            errors.append("replay candidate budget is invalid")
                        else:
                            if replay_declared_limit != replay_limit:
                                errors.append(
                                    "replay candidate budget limit differs"
                                )
                            if replay_used != replay_limit:
                                errors.append(
                                    "replay did not consume exactly its candidate budget"
                                )
                            if replay_rejected != 0:
                                errors.append(
                                    "replay candidate budget contains rejected starts"
                                )
                    ledger_path = (attempt_dir / "replay" / f"replay-{repetition}" / "ledgers" / "replay.json").resolve()
                    _verify_attempt_ledger(
                        ledger_path,
                        limit=int(budget["replay_limit"]),
                        label=f"replay-{repetition}",
                        expected_accepted=int(budget["replay_limit"]),
                        expected_rejected=0,
                    )
                    cleanup_path = attempt_dir / "replay" / f"replay-{repetition}" / "cleanup_replay.json"
                    if not cleanup_path.is_file():
                        errors.append(f"replay-{repetition} cleanup receipt is missing")
                    else:
                        try:
                            cleanup_value = load_json_object(cleanup_path)
                            if cleanup_value.get("schema_version") != CLEANUP_SCHEMA:
                                errors.append(
                                    f"replay-{repetition} cleanup schema differs"
                                )
                            if cleanup_value.get("status") != "completed":
                                errors.append(f"replay-{repetition} cleanup is incomplete")
                        except (OSError, ValueError):
                            errors.append(f"replay-{repetition} cleanup receipt is invalid")
                    replay_runtime = replay_run.get("runtime")
                    if not isinstance(replay_runtime, Mapping) or replay_runtime.get(
                        "schema_version"
                    ) != RUNTIME_SCHEMA:
                        errors.append(f"replay-{repetition} runtime schema differs")
                    if replay_run.get("source_visible") is not False or replay_run.get("real_executable_visible") is not False:
                        errors.append(f"replay-{repetition} is not source-blind")
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"cannot verify replay artifacts: {exc}")
    return sorted(set(errors))


def _actual_observation(path: Path) -> tuple[dict[str, Any], str | None]:
    if not path.is_file():
        return {}, f"missing Stage2 result: {path}"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {}, f"invalid Stage2 result JSON: {exc}"
    if not isinstance(value, dict):
        return {}, "Stage2 result is not a JSON object"
    return value, None


def _write_attempt_metrics(
    *,
    attempt_dir: Path,
    attempt: dict[str, Any],
    run_metadata: Mapping[str, Any],
    manifest: dict[str, Any],
    manifest_path: Path,
) -> None:
    """Persist secondary metrics without changing semantic score admission."""

    metrics_path = attempt_dir / "quality_metrics.json"
    try:
        metrics = build_attempt_metrics(
            attempt_dir,
            attempt,
            run_metadata=run_metadata,
        )
    except Exception as exc:
        # A secondary collector must never turn a valid semantic replay into
        # an infrastructure failure. Preserve the failure for audit instead.
        metrics = {
            "schema_version": SCORING_SCHEMA,
            "status": "collector_error",
            "error": f"{type(exc).__name__}: {exc}",
        }
    atomic_write_json(metrics_path, metrics)
    attempt["quality_metrics"] = str(metrics_path)
    attempt["quality_metrics_schema_version"] = SCORING_SCHEMA
    attempt["quality_metrics_sha256"] = sha256_file(metrics_path)
    attempt["quality_metrics_bytes"] = metrics_path.stat().st_size
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)


def _capture_current_stage1_identity(
    manifest: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, str | None, bool]:
    """Re-authenticate the one canonical Stage1 tree once before evaluation."""

    stage1 = manifest.get("stage1")
    tasks = manifest.get("tasks")
    if not isinstance(stage1, Mapping) or not isinstance(tasks, list) or not tasks:
        return None, "manifest has no canonical Stage1/task identity", False
    canonical_value = stage1.get("canonical_path")
    image_value = tasks[0].get("task_image_id") if isinstance(tasks[0], Mapping) else None
    if not isinstance(canonical_value, str) or not isinstance(image_value, str):
        return None, "manifest canonical Stage1 path or task image is missing", False
    canonical = Path(canonical_value).expanduser().resolve()
    try:
        with Stage1Reference(
            canonical,
            executable_sha256_provider=lambda: docker_executable_sha256(
                canonical, image_value
            ),
        ) as reference:
            return reference.identity.to_dict(), None, False
    except Exception as exc:
        # Do not expose host paths in model-facing errors; this is persisted
        # only as evaluator provenance and is intentionally concise.
        return None, f"{type(exc).__name__}: {exc}", True


def _has_legacy_retryable_identity_failure(manifest: Mapping[str, Any]) -> bool:
    """Recognize eval results written before identity-helper failures were retryable."""

    completed_phases = set(manifest.get("completed_phases", []))
    if (
        manifest.get("status") != "evaluated"
        or "eval" not in completed_phases
        or "report" in completed_phases
    ):
        return False
    prefix = "canonical Stage1 identity verification failed: Stage1ReferenceError: "
    retryable_messages = {
        "Stage1 identity helper could not reap prior managed resources",
        "Stage1 executable identity helper failed",
    }
    matched = False
    for task in manifest.get("tasks", []):
        if not isinstance(task, Mapping):
            continue
        for attempt in task.get("attempts", []):
            if not isinstance(attempt, Mapping):
                continue
            errors = attempt.get("provenance_errors")
            if attempt.get("score_status") != "provenance_invalid":
                continue
            exact_capture_failure = (
                isinstance(errors, list)
                and len(errors) == 1
                and isinstance(errors[0], str)
                and errors[0].startswith(prefix)
                and errors[0][len(prefix) :] in retryable_messages
            )
            if not (
                exact_capture_failure
                and attempt.get("clean_replay_ok") is True
                and not attempt.get("comparison")
                and attempt.get("replay_result")
                and attempt.get("replay_provenance")
            ):
                return False
            matched = True
    return matched


def _mark_eval_identity_infrastructure_failure(
    manifest_path: Path,
    manifest: dict[str, Any],
    error: str,
) -> None:
    """Leave eval resumable when canonical identity cannot be authenticated."""

    failure = _failure(
        kind="infrastructure",
        code="stage1_identity_verification_unavailable",
        phase="eval",
        error=RuntimeError(error),
        retryable=True,
    )
    manifest["completed_phases"] = [
        phase
        for phase in manifest.get("completed_phases", [])
        if phase not in {"eval", "report"}
    ]
    manifest["status"] = "eval_incomplete"
    manifest["last_failure"] = failure
    manifest["updated_at"] = utc_now()
    atomic_write_json(manifest_path, manifest)


def _zero_primary_scores(comparison: dict[str, Any]) -> None:
    """Apply the same failure gate to both official semantic metrics.

    ``compare_observations`` gates on the observer's completion status.  A
    replay or authoring failure is a separate protocol failure and can happen
    even when the emitted JSON says ``status=completed``; in that case the
    evaluator must not leave either primary metric with partial credit.
    """

    progress = comparison.get("testability_progress")
    if isinstance(progress, Mapping):
        progress = dict(progress)
        progress.update(
            {
                "score": 0.0,
                "matched_requirements": 0,
                "recall": 0.0,
                "precision": 0.0,
                "f1": 0.0,
            }
        )
        comparison["testability_progress"] = progress
    comparison["testability_progress_score"] = 0.0

    fields = comparison.get("observation_fields")
    if isinstance(fields, Mapping):
        fields = dict(fields)
        fields.update(
            {
                "score": 0.0,
                "f1": 0.0,
                "matched": 0,
                "recall": 0.0,
                "precision": 0.0,
            }
        )
        comparison["observation_fields"] = fields
    comparison["observation_field_f1"] = 0.0


def evaluate(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    """Score only provenance-valid model-free clean replay observations."""

    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return evaluate(config_path, _acquire_lock=False)

    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "replay"):
        raise RuntimeError("eval requires a completed replay phase")
    legacy_identity_failure = _has_legacy_retryable_identity_failure(manifest)
    if _phase_done(manifest, "eval") and not legacy_identity_failure:
        return manifest

    manifest["status"] = "evaluating"
    atomic_write_json(manifest_path, manifest)
    (
        current_stage1_identity,
        current_stage1_error,
        identity_verification_unavailable,
    ) = _capture_current_stage1_identity(manifest)
    if identity_verification_unavailable:
        assert current_stage1_error is not None
        _mark_eval_identity_infrastructure_failure(
            manifest_path, manifest, current_stage1_error
        )
        raise RuntimeError(
            "canonical Stage1 identity verification infrastructure is unavailable; "
            "rerun eval after restoring it"
        )
    for task_record in manifest["tasks"]:
        pack = load_task_pack(task_record["task_bundle"])
        golden = load_json_object(task_record["golden"])
        golden_metadata = load_json_object(task_record["golden_metadata"])
        for attempt in task_record.get("attempts", []):
            if attempt.get("comparison"):
                # Older evaluated manifests predate the secondary metric
                # artifact. Enrich them once when the attempt directory is
                # still available; never recompute the semantic comparison.
                if not attempt.get("quality_metrics") and attempt.get("attempt_dir"):
                    old_attempt_dir = Path(str(attempt["attempt_dir"]))
                    old_metadata = _load_attempt_metadata(old_attempt_dir)
                    _write_attempt_metrics(
                        attempt_dir=old_attempt_dir,
                        attempt=attempt,
                        run_metadata=old_metadata,
                        manifest=manifest,
                        manifest_path=manifest_path,
                    )
                continue
            attempt_dir = Path(str(attempt["attempt_dir"]))
            run_metadata = _load_attempt_metadata(attempt_dir)
            attempt["diagnostics"] = _attempt_diagnostics(attempt_dir, run_metadata)
            provenance_errors = _provenance_errors(
                config=config,
                manifest=manifest,
                task_record=task_record,
                golden_metadata=golden_metadata,
                run_metadata=run_metadata,
                attempt=attempt,
                current_stage1_identity=current_stage1_identity,
                current_stage1_error=current_stage1_error,
            )
            started = bool(run_metadata.get("started_at"))
            if provenance_errors:
                attempt.update(
                    {
                        "provenance_valid": False,
                        "counted_in_denominator": False,
                        "attempt_completed": False,
                        "score_status": "provenance_invalid",
                        "replay_protocol_valid": False,
                        "testability_progress_score": None,
                        "observation_field_f1": None,
                        "official_protocol_valid": False,
                        "provenance_errors": provenance_errors,
                    }
                )
                _write_attempt_metrics(
                    attempt_dir=attempt_dir,
                    attempt=attempt,
                    run_metadata=run_metadata,
                    manifest=manifest,
                    manifest_path=manifest_path,
                )
                atomic_write_json(manifest_path, manifest)
                continue
            attempt.pop("provenance_errors", None)
            if not started:
                attempt.update(
                    {
                        "provenance_valid": True,
                        "counted_in_denominator": False,
                        "attempt_completed": False,
                        "score_status": "orchestration_failure_before_start",
                        "replay_protocol_valid": False,
                        "testability_progress_score": None,
                        "observation_field_f1": None,
                        "official_protocol_valid": False,
                    }
                )
                _write_attempt_metrics(
                    attempt_dir=attempt_dir,
                    attempt=attempt,
                    run_metadata=run_metadata,
                    manifest=manifest,
                    manifest_path=manifest_path,
                )
                atomic_write_json(manifest_path, manifest)
                continue

            attempt_failures: list[str] = []
            if run_metadata.get("status") != "completed":
                attempt_failures.append(
                    str(run_metadata.get("error") or "Stage2 authoring did not complete")
                )
            if run_metadata.get("submission_contract_checked") is not True:
                attempt_failures.append("submission contract check did not complete")
            elif run_metadata.get("submission_contract_ok") is not True:
                attempt_failures.append("Stage2 submission contract is invalid")
            cleanup = run_metadata.get("cleanup")
            if not isinstance(cleanup, Mapping) or cleanup.get("status") != "completed":
                attempt_failures.append("attempt runtime cleanup did not complete")
            if attempt.get("clean_replay_ok") is not True:
                attempt_failures.append(
                    str(attempt.get("replay_error") or "clean replay failed")
                )

            actual_path = Path(str(attempt.get("replay_result", "")))
            actual, observation_error = _actual_observation(actual_path)
            comparison = compare_observations(golden, actual)
            result_schema_valid = (
                set(actual) == pack.required_fields
                and actual.get("status") == "completed"
            )
            # The public top-level result contract remains an execution gate.
            # Recursive schema equality is diagnostic only: nested differences
            # are scored by their affected requirement groups and fields.
            attempt_completed = (
                comparison["harness_completed"] is True
                and result_schema_valid
                and not attempt_failures
            )
            if attempt_failures:
                _zero_primary_scores(comparison)
                score_status = "attempt_failure_scored_zero"
            elif not comparison["harness_completed"]:
                score_status = "observer_incomplete_scored_zero"
            elif not result_schema_valid:
                # A missing or extra public top-level field is still a result
                # contract failure. Do not couple this gate to nested schema
                # equality, which remains a diagnostic.
                _zero_primary_scores(comparison)
                score_status = "schema_mismatch_scored_zero"
            else:
                score_status = "scored"
            primary_recall = float(comparison["testability_progress_score"])
            comparison["stage2_run_contract"] = {
                "attempt_completed": attempt_completed,
                "counted_in_denominator": True,
                "provenance_valid": True,
                # Keep this separate from ``official_protocol_valid``.  The
                # latter controls denominator admission; replay failures must
                # remain counted as zero rather than disappearing from the
                # benchmark, while this field makes the failure explicit.
                "replay_protocol_valid": not attempt_failures,
                "official_protocol_valid": True,
                "clean_replay_ok": not attempt_failures,
                "scored_observation_source": "model_free_clean_replay",
                "agent_result_used_for_scoring": False,
                "primary_group_recall": primary_recall,
                "primary_observation_field_f1": float(
                    comparison["observation_field_f1"]
                ),
                "score_status": score_status,
                "attempt_failures": sorted(set(attempt_failures)),
            }
            comparison_path = attempt_dir / "comparison.json"
            atomic_write_json(comparison_path, comparison)
            requirements = comparison["requirement_groups"]
            scored_requirements = comparison["testability_progress"]
            scored_requirement_matched = int(
                scored_requirements["matched_requirements"]
            )
            attempt.update(
                {
                    "comparison": str(comparison_path),
                    "provenance_valid": True,
                    "official_protocol_valid": True,
                    "counted_in_denominator": True,
                    "attempt_completed": attempt_completed,
                    "replay_protocol_valid": not attempt_failures,
                    "score_status": comparison["stage2_run_contract"]["score_status"],
                    "testability_progress_score": primary_recall,
                    "requirement_matched": scored_requirement_matched,
                    "requirement_total": requirements["total"],
                    "requirement_observed": requirements["observed_total"],
                    "raw_requirement_matched_diagnostic": requirements["matched"],
                    "observation_field_f1": float(
                        comparison["observation_field_f1"]
                    ),
                    "observation_field_matched": int(
                        comparison["observation_fields"]["matched"]
                    ),
                    "observation_field_total": int(
                        comparison["observation_fields"]["expected_total"]
                    ),
                    "observation_field_observed": int(
                        comparison["observation_fields"]["observed_total"]
                    ),
                    "raw_observation_field_matched_diagnostic": int(
                        comparison["observation_fields"][
                            "raw_matched_diagnostic"
                        ]
                    ),
                    "schema_exact": comparison["schema_exact"],
                    "whole_vector_exact": comparison["whole_vector_exact"],
                    "observation_error": observation_error,
                    "attempt_failures": sorted(set(attempt_failures)),
                    "scored_observation_source": "model_free_clean_replay",
                    "agent_result_used_for_scoring": False,
                }
            )
            _write_attempt_metrics(
                attempt_dir=attempt_dir,
                attempt=attempt,
                run_metadata=run_metadata,
                manifest=manifest,
                manifest_path=manifest_path,
            )
            manifest["updated_at"] = utc_now()
            atomic_write_json(manifest_path, manifest)

    last_failure = manifest.get("last_failure")
    if isinstance(last_failure, Mapping) and last_failure.get("code") == (
        "stage1_identity_verification_unavailable"
    ):
        manifest.pop("last_failure", None)
    _finish_phase(manifest_path, manifest, "eval", "evaluated")
    return manifest


def report(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    """Generate workflow reports atomically outside the exploratory analysis tree."""

    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return report(config_path, _acquire_lock=False)

    _, config, manifest_path, manifest = _manifest(config_path)
    if not _phase_done(manifest, "eval"):
        raise RuntimeError("report requires a completed eval phase")
    report_dir = experiment_paths(str(config["experiment_id"]))["report"]
    report_manifest = report_dir / "report_manifest.json"
    if report_manifest.is_file():
        payload = load_json_object(report_manifest)
        required_files = [report_dir / "report.md", report_dir / "task_scores.csv"]
        if any(not path.is_file() for path in required_files):
            raise RuntimeError("existing report directory is incomplete")
        expected_report = {
            "schema_version": REPORT_SCHEMA,
            "experiment_id": manifest["experiment_id"],
            "protocol_version": PROTOCOL_VERSION,
            "stage2_identity": manifest.get("stage2_identity"),
            "expected_attempts": len(manifest["tasks"])
            * int(manifest["repetitions"]),
            "run_status": "reported",
        }
        for field, expected in expected_report.items():
            if payload.get(field) != expected:
                raise RuntimeError(f"existing report {field} differs from the run")
        if payload.get("experiment_complete") is not True:
            raise RuntimeError("existing report is not a complete experiment")
        artifact_records = payload.get("artifacts")
        if not isinstance(artifact_records, Mapping):
            raise RuntimeError("existing report is missing artifact hashes")
        for path in required_files:
            record = artifact_records.get(path.name)
            if not isinstance(record, Mapping):
                raise RuntimeError(f"existing report is missing {path.name} provenance")
            if record.get("sha256") != sha256_file(path):
                raise RuntimeError(f"existing report {path.name} hash differs")
            if record.get("bytes") != path.stat().st_size:
                raise RuntimeError(f"existing report {path.name} size differs")
        if not _phase_done(manifest, "report"):
            _finish_phase(manifest_path, manifest, "report", "reported")
        return payload
    if _phase_done(manifest, "report"):
        raise RuntimeError("manifest says reported but report artifacts are missing")
    if report_dir.exists() and any(report_dir.iterdir()):
        raise FileExistsError(f"refusing to replace non-empty report directory: {report_dir}")

    report_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = report_dir.parent / f".{report_dir.name}.{uuid.uuid4().hex}.tmp"
    try:
        report_input = dict(manifest)
        report_input["status"] = "reported"
        payload = write_report(report_input, temporary)
        if payload.get("experiment_complete") is not True:
            raise RuntimeError(
                "refusing to publish an incomplete experiment report; "
                "infrastructure/provenance failures must be resolved first"
            )
        if report_dir.exists():
            report_dir.rmdir()
        temporary.replace(report_dir)
    finally:
        shutil.rmtree(temporary, ignore_errors=True)
    _finish_phase(manifest_path, manifest, "report", "reported")
    return payload


def run_all(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    """Resume the complete lifecycle from the first unfinished phase."""

    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return run_all(config_path, _acquire_lock=False)
    prepare_experiment(config_path, _acquire_lock=False)
    run_agent(config_path, _acquire_lock=False)
    replay(config_path, _acquire_lock=False)
    evaluate(config_path, _acquire_lock=False)
    report_payload = report(config_path, _acquire_lock=False)
    _, _, _, manifest = _manifest(config_path)
    return {"manifest": manifest, "report": report_payload}


__all__ = ["evaluate", "replay", "report", "run_agent", "run_all"]
