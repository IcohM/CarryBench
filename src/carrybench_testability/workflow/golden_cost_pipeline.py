"""End-to-end cost-based testability workflow with golden admission."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from .golden_cost_admission import GoldenSubmissionAdmission
from .golden_cost_budget import reserve_full_e2e, update_full_e2e
from .golden_cost_metrics import (
    construction_cost,
    measure_suite_complexity,
)
from .golden_cost_protocol import (
    CONFIG_SCHEMA,
    DEFAULT_AGENT_STEP_LIMIT,
    DEFAULT_CANDIDATE_START_LIMIT,
    DEFAULT_CONTINUATION_AGENT_STEP_LIMIT,
    DEFAULT_CONTINUATION_CANDIDATE_START_LIMIT,
    DEFAULT_CONTINUATION_HARNESS_RUN_LIMIT,
    DEFAULT_HARNESS_RUN_LIMIT,
    DEFAULT_INITIAL_AGENT_STEP_LIMIT,
    DEFAULT_SUBMISSION_CHECK_LIMIT,
    DEFAULT_RUNNER_IMAGE,
    MANIFEST_SCHEMA,
    PROTOCOL_MODE,
    PROTOCOL_VERSION,
    RESULT_SCHEMA,
    authoring_budget_metadata,
    build_golden_cost_prompt,
    build_golden_cost_system_prompt,
    protocol_metadata,
    task_budget_limits,
)
from .locking import experiment_lock_for_config
from .prepare import (
    _resolve_image_id,
    atomic_write_json,
    experiment_paths,
    load_config as load_base_config,
    load_json_object,
    make_launch_plan as make_base_launch_plan,
    prepare_experiment as prepare_base_experiment,
    sha256_file,
    utc_now,
    write_launch_config as write_base_launch_config,
)
from .runner import run_golden_cost_stage2_attempt
from .scoring import build_attempt_metrics
from .task import load_task_pack
from .task_view import (
    materialize_runtime_task_view,
    validate_runtime_task_view,
)


def make_launch_plan(
    *,
    experiment_id: str,
    st1_path: Path | str,
    task_id: str,
    model_profile: str,
    instance_id: str | None = None,
    agent_step_limit: int = DEFAULT_AGENT_STEP_LIMIT,
    initial_agent_step_limit: int = DEFAULT_INITIAL_AGENT_STEP_LIMIT,
    continuation_agent_step_limit: int = DEFAULT_CONTINUATION_AGENT_STEP_LIMIT,
    candidate_start_limit: int = DEFAULT_CANDIDATE_START_LIMIT,
    continuation_candidate_start_limit: int = (
        DEFAULT_CONTINUATION_CANDIDATE_START_LIMIT
    ),
    harness_run_limit: int = DEFAULT_HARNESS_RUN_LIMIT,
    continuation_harness_run_limit: int = (
        DEFAULT_CONTINUATION_HARNESS_RUN_LIMIT
    ),
    submission_check_limit: int = DEFAULT_SUBMISSION_CHECK_LIMIT,
    budget_ledger: Path | str | None = None,
    runner_image: str = DEFAULT_RUNNER_IMAGE,
) -> dict[str, Any]:
    for name, value in {
        "agent_step_limit": agent_step_limit,
        "initial_agent_step_limit": initial_agent_step_limit,
        "continuation_agent_step_limit": continuation_agent_step_limit,
        "candidate_start_limit": candidate_start_limit,
        "continuation_candidate_start_limit": continuation_candidate_start_limit,
        "harness_run_limit": harness_run_limit,
        "continuation_harness_run_limit": continuation_harness_run_limit,
        "submission_check_limit": submission_check_limit,
    }.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    if agent_step_limit != (
        initial_agent_step_limit + continuation_agent_step_limit
    ):
        raise ValueError(
            "agent_step_limit must equal initial plus continuation steps"
        )
    base = make_base_launch_plan(
        experiment_id=experiment_id,
        st1_path=st1_path,
        model_profile=model_profile,
        repetitions=1,
        instance_id=instance_id,
        requested_tasks=[task_id],
    )
    base["stage2_limits"] = {
        **dict(base["stage2_limits"]),
        "step_limit": initial_agent_step_limit,
    }
    inherited_limits = base["candidate_budget_limits"][task_id]
    required_replay_starts = int(
        inherited_limits["required_candidate_starts_per_observer_run"]
    )
    base["authoring_budget_policy"] = authoring_budget_metadata(
        candidate_start_limit=candidate_start_limit,
        continuation_candidate_start_limit=continuation_candidate_start_limit,
        harness_run_limit=harness_run_limit,
        continuation_harness_run_limit=continuation_harness_run_limit,
        submission_check_limit=submission_check_limit,
        initial_agent_step_limit=initial_agent_step_limit,
        continuation_agent_step_limit=continuation_agent_step_limit,
        agent_step_limit=agent_step_limit,
        required_replay_starts=required_replay_starts,
    )
    base["candidate_budget_limits"] = {
        task_id: task_budget_limits(
            candidate_start_limit=candidate_start_limit,
            continuation_candidate_start_limit=continuation_candidate_start_limit,
            harness_run_limit=harness_run_limit,
            continuation_harness_run_limit=continuation_harness_run_limit,
            submission_check_limit=submission_check_limit,
            required_replay_starts=required_replay_starts,
        )
    }
    identity = base["stage2_identity"]
    from carrybench_stage1.model_config import load_profiles

    profiles = load_profiles()
    profile = profiles[model_profile]
    policy_model = str(identity["resolved_model"])
    policy_endpoint = str(profile.api_base)
    endpoint_digest = hashlib.sha256(
        json.dumps(
            policy_endpoint,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    if endpoint_digest != identity.get("api_base_sha256"):
        raise ValueError("Stage2 endpoint differs from the frozen model identity")
    ledger = (
        str(Path(budget_ledger).expanduser().resolve(strict=True))
        if budget_ledger is not None
        else None
    )
    runner_id = _resolve_image_id(runner_image)
    base["golden_cost"] = {
        "schema_version": CONFIG_SCHEMA,
        "protocol": protocol_metadata(),
        "correctness_gate": {
            "static_python_contract": True,
            "hidden_replays": 2,
            "replay_stability_required": True,
            "golden_submission_projection_exact_required": True,
            "correctness_contributes_to_score": False,
            "feedback_loop": "same_agent_same_session",
        },
        "cost_target": "single_session_to_first_accepted_revision",
        "suite_complexity_target": "first_accepted_revision_only",
        "authoring_sessions": 1,
        "agent_step_limit": agent_step_limit,
        "initial_agent_step_limit": initial_agent_step_limit,
        "continuation_agent_step_limit": continuation_agent_step_limit,
        "candidate_start_limit": candidate_start_limit,
        "continuation_candidate_start_limit": continuation_candidate_start_limit,
        "harness_run_limit": harness_run_limit,
        "continuation_harness_run_limit": continuation_harness_run_limit,
        "submission_check_limit": submission_check_limit,
        "runner_image": runner_image,
        "runner_image_id": runner_id,
        "stage2_test_language": "python",
        "dependency_policy": "standard_library_and_submitted_modules_only",
        "authorized_endpoint": policy_endpoint,
        "authorized_resolved_model": policy_model,
        "e2e_budget_ledger": ledger,
        "sensitivity_model": False,
    }
    return base


def write_launch_config(plan: Mapping[str, Any]) -> Path:
    golden = plan.get("golden_cost")
    if not isinstance(golden, Mapping) or golden.get("schema_version") != CONFIG_SCHEMA:
        raise ValueError("launch plan lacks the golden-cost protocol")
    return write_base_launch_config(plan)


def _load(config_path: Path | str) -> tuple[Path, dict[str, Any]]:
    source, config = load_base_config(config_path)
    golden = config.get("golden_cost")
    if not isinstance(golden, dict) or golden.get("schema_version") != CONFIG_SCHEMA:
        raise ValueError("config is not a golden-cost v1 experiment")
    if golden.get("protocol") != protocol_metadata():
        raise ValueError("golden-cost protocol metadata changed")
    if golden.get("runner_image_id") != _resolve_image_id(
        str(golden.get("runner_image"))
    ):
        raise ValueError("fixed Python runner image changed after launch")
    expected_model = str(config["stage2_identity"].get("resolved_model"))
    expected_endpoint = str(golden.get("authorized_endpoint"))
    endpoint_digest = hashlib.sha256(
        json.dumps(
            expected_endpoint,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    if endpoint_digest != config["stage2_identity"].get("api_base_sha256"):
        raise ValueError("Stage2 endpoint differs from the frozen model identity")
    if (
        golden.get("authorized_endpoint") != expected_endpoint
        or golden.get("authorized_resolved_model") != expected_model
        or config["stage2_identity"].get("resolved_model") != expected_model
    ):
        raise ValueError("model or endpoint differs from the approved boundary")
    return source, config


def _manifest_path(config: Mapping[str, Any]) -> Path:
    return Path(str(config["paths"]["run"])) / "golden_cost_manifest.json"


def prepare_experiment(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return prepare_experiment(config_path, _acquire_lock=False)
    source, config = _load(config_path)
    base = prepare_base_experiment(source, _acquire_lock=False)
    path = _manifest_path(config)
    if path.is_file():
        manifest = load_json_object(path)
        if (
            manifest.get("schema_version") != MANIFEST_SCHEMA
            or manifest.get("config_sha256") != sha256_file(source)
        ):
            raise RuntimeError("golden-cost manifest differs from its config")
        for task in manifest.get("tasks", []):
            if not isinstance(task, Mapping):
                raise RuntimeError("golden-cost manifest contains an invalid task")
            for field in ("authoring_task_view", "replay_task_view"):
                view = task.get(field)
                if not isinstance(view, Mapping) or not isinstance(
                    view.get("root"), str
                ):
                    raise RuntimeError(
                        "golden-cost manifest predates unified task views"
                    )
                validate_runtime_task_view(view["root"])
        return manifest
    tasks = []
    for record in base["tasks"]:
        task_root = Path(str(config["paths"]["run"])) / "tasks" / record["task_id"]
        authoring_view_root = task_root / "golden_cost_views" / "authoring"
        replay_view_root = task_root / "golden_cost_views" / "replay"
        authoring_view = materialize_runtime_task_view(
            source_bundle=record["task_bundle"],
            target=authoring_view_root,
        )
        replay_view = materialize_runtime_task_view(
            source_bundle=record["replay_task_bundle"],
            target=replay_view_root,
        )
        authoring_bundle = authoring_view_root / "task_bundle"
        replay_bundle = replay_view_root / "task_bundle"
        authoring_support = authoring_view_root / "support_bundle"
        replay_support = replay_view_root / "support_bundle"
        authoring_pack = load_task_pack(authoring_bundle)
        replay_pack = load_task_pack(replay_bundle)
        tasks.append(
            {
                "task_id": record["task_id"],
                "task_bundle": str(authoring_bundle),
                "replay_task_bundle": str(replay_bundle),
                "authoring_support_bundle": str(authoring_support),
                "replay_support_bundle": str(replay_support),
                "authoring_task_view": {
                    "root": str(authoring_view_root),
                    "receipt": authoring_view,
                },
                "replay_task_view": {
                    "root": str(replay_view_root),
                    "receipt": replay_view,
                },
                "golden": record["golden"],
                "task_image_id": record["task_image_id"],
                "task_image_tag": record["task_image_tag"],
                "canonical_stage1_path": record["canonical_stage1_path"],
                "canonical_stage1_identity": record["canonical_stage1_identity"],
                "attempts": [],
                "accepted_attempt": None,
            }
        )
    manifest = {
        "schema_version": MANIFEST_SCHEMA,
        "experiment_id": config["experiment_id"],
        "config": str(source),
        "config_sha256": sha256_file(source),
        "protocol": protocol_metadata(),
        "status": "prepared",
        "created_at": utc_now(),
        "updated_at": utc_now(),
        "stage1": base["stage1"],
        "stage2_identity": config["stage2_identity"],
        "runner_image": config["golden_cost"]["runner_image"],
        "runner_image_id": config["golden_cost"]["runner_image_id"],
        "tasks": tasks,
    }
    atomic_write_json(path, manifest)
    return manifest


def _attempt_result(
    *,
    attempt_dir: Path,
    static_validation: Mapping[str, Any],
    comparison: Mapping[str, Any] | None,
    replay_provenance: Mapping[str, Any] | None,
) -> dict[str, Any]:
    accepted = bool(
        static_validation.get("accepted") is True
        and comparison is not None
        and comparison.get("submission_projection_exact") is True
        and replay_provenance is not None
        and replay_provenance.get("byte_identical") is True
    )
    attempt_flags = {
        "official_protocol_valid": True,
        "attempt_completed": comparison is not None,
        "clean_replay_ok": bool(
            replay_provenance and replay_provenance.get("byte_identical") is True
        ),
        "testability_progress_score": (
            comparison.get("testability_progress_score") if comparison else None
        ),
        "observation_field_f1": (
            comparison.get("observation_field_f1") if comparison else None
        ),
        "submission_projection_f1": (
            comparison.get("submission_projection_f1") if comparison else None
        ),
    }
    metadata = load_json_object(attempt_dir / "run_metadata.json")
    quality = build_attempt_metrics(
        attempt_dir, attempt_flags, run_metadata=metadata
    )
    atomic_write_json(attempt_dir / "quality_metrics.json", quality)
    cost = construction_cost(metadata, quality_metrics=quality)
    complexity = (
        measure_suite_complexity(attempt_dir / "submission")
        if accepted
        else None
    )
    result = {
        "schema_version": RESULT_SCHEMA,
        "status": "accepted" if accepted else "rejected",
        "accepted": accepted,
        "correctness": {
            "role": "admission_only",
            "static_python_contract": static_validation.get("accepted") is True,
            "hidden_replay_stable": bool(
                replay_provenance
                and replay_provenance.get("byte_identical") is True
            ),
            "golden_submission_projection_exact": bool(
                comparison
                and comparison.get("submission_projection_exact") is True
            ),
            "whole_vector_exact_diagnostic": bool(
                comparison and comparison.get("whole_vector_exact") is True
            ),
            "submission_field_recall": (
                comparison.get("submission_projection_fields", {}).get("recall")
                if comparison
                else None
            ),
            "submission_field_f1": (
                comparison.get("submission_projection_f1")
                if comparison
                else None
            ),
            "requirement_group_recall": (
                comparison.get("testability_progress_score")
                if comparison
                else None
            ),
            "observation_field_f1": (
                comparison.get("observation_field_f1") if comparison else None
            ),
        },
        "construction_cost": cost,
        "suite_complexity": complexity,
        "static_validation": dict(static_validation),
        "comparison": dict(comparison) if comparison is not None else None,
    }
    atomic_write_json(attempt_dir / "golden_cost_result.json", result)
    return result


def _authoring_failure_result(
    attempt_dir: Path,
    *,
    error: BaseException,
) -> dict[str, Any]:
    metadata_path = attempt_dir / "run_metadata.json"
    metadata = load_json_object(metadata_path) if metadata_path.is_file() else {}
    quality = build_attempt_metrics(
        attempt_dir if attempt_dir.exists() else None,
        {
            "official_protocol_valid": True,
            "attempt_completed": False,
            "clean_replay_ok": False,
            "testability_progress_score": None,
            "observation_field_f1": None,
        },
        run_metadata=metadata,
    )
    if attempt_dir.exists():
        atomic_write_json(attempt_dir / "quality_metrics.json", quality)
    result = {
        "schema_version": RESULT_SCHEMA,
        "status": "authoring_failed",
        "accepted": False,
        "correctness": {
            "role": "admission_only",
            "static_python_contract": False,
            "hidden_replay_stable": False,
            "golden_submission_projection_exact": False,
            "whole_vector_exact_diagnostic": False,
            "submission_field_recall": None,
            "submission_field_f1": None,
        },
        "construction_cost": construction_cost(
            metadata, quality_metrics=quality
        ),
        "suite_complexity": None,
        "static_validation": None,
        "comparison": None,
        "error": f"{type(error).__name__}: {error}",
    }
    if attempt_dir.exists():
        atomic_write_json(attempt_dir / "golden_cost_result.json", result)
    return result


def run_agent(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return run_agent(config_path, _acquire_lock=False)
    source, config = _load(config_path)
    manifest = prepare_experiment(source, _acquire_lock=False)
    path = _manifest_path(config)
    policy = config["golden_cost"]
    manifest["status"] = "running"
    manifest["updated_at"] = utc_now()
    atomic_write_json(path, manifest)

    for task_record in manifest["tasks"]:
        if task_record["attempts"]:
            continue
        authoring_pack = load_task_pack(task_record["task_bundle"])
        replay_pack = load_task_pack(task_record["replay_task_bundle"])
        attempt_number = 1
        attempt_dir = (
            Path(str(config["paths"]["run"]))
            / "tasks"
            / task_record["task_id"]
            / "golden_cost"
            / "a001"
        )
        if attempt_dir.exists():
            raise FileExistsError(f"refusing to replace attempt: {attempt_dir}")
        task_image_tag = task_record.get("task_image_tag")
        if not isinstance(task_image_tag, str) or not task_image_tag:
            raise RuntimeError("golden-cost task image tag is unavailable")
        admission = GoldenSubmissionAdmission(
            replay_pack=replay_pack,
            golden_path=task_record["golden"],
            canonical_stage1_path=task_record["canonical_stage1_path"],
            canonical_stage1_identity=task_record["canonical_stage1_identity"],
            stage1_id=str(manifest["stage1"]["stage1_id"]),
            task_image_tag=task_image_tag,
            task_image_id=str(task_record["task_image_id"]),
            runner_image_id=str(policy["runner_image_id"]),
            support_bundle=task_record["replay_support_bundle"],
            attempt_dir=attempt_dir,
            detailed_feedback_after_check=(
                int(policy["detailed_feedback_after_submission_check"])
                if policy.get("detailed_feedback_after_submission_check")
                is not None
                else None
            ),
        )
        reservation = None
        ledger_path = policy.get("e2e_budget_ledger")
        if ledger_path:
            reservation = reserve_full_e2e(
                ledger_path,
                experiment_id=str(config["experiment_id"]),
                task_id=str(task_record["task_id"]),
                attempt=attempt_number,
                model_profile=str(config["model_profile"]),
                resolved_model=str(config["stage2_identity"]["resolved_model"]),
                endpoint=str(policy["authorized_endpoint"]),
            )
            update_full_e2e(ledger_path, reservation, status="running")
        try:
            run_golden_cost_stage2_attempt(
                authoring_pack,
                stage1_id=str(manifest["stage1"]["stage1_id"]),
                canonical_stage1_path=task_record["canonical_stage1_path"],
                canonical_stage1_identity=task_record[
                    "canonical_stage1_identity"
                ],
                instance_id=str(config["instance_id"]),
                attempt_dir=attempt_dir,
                model_profile=str(config["model_profile"]),
                stage2_identity=config["stage2_identity"],
                task_image_id=str(task_record["task_image_id"]),
                task_image_tag=task_image_tag,
                runner_image_id=str(policy["runner_image_id"]),
                support_bundle=task_record["authoring_support_bundle"],
                prompt=build_golden_cost_prompt(
                    authoring_pack,
                    str(manifest["stage1"]["stage1_id"]),
                    candidate_start_limit=int(policy["candidate_start_limit"]),
                    harness_run_limit=int(policy["harness_run_limit"]),
                ),
                system_prompt=build_golden_cost_system_prompt(
                    authoring_pack,
                    candidate_start_limit=int(policy["candidate_start_limit"]),
                    harness_run_limit=int(policy["harness_run_limit"]),
                ),
                candidate_start_limit=int(policy["candidate_start_limit"]),
                continuation_candidate_start_limit=int(
                    policy["continuation_candidate_start_limit"]
                ),
                harness_run_limit=int(policy["harness_run_limit"]),
                continuation_harness_run_limit=int(
                    policy["continuation_harness_run_limit"]
                ),
                submission_check_limit=int(policy["submission_check_limit"]),
                initial_agent_step_limit=int(
                    policy["initial_agent_step_limit"]
                ),
                agent_step_limit=int(policy["agent_step_limit"]),
                submission_admission=admission,
                protocol=protocol_metadata(),
            )
            if reservation:
                update_full_e2e(
                    ledger_path,
                    reservation,
                    status="completed",
                    detail={
                        "attempt_dir": str(attempt_dir),
                        "submission_checks": len(admission.checks),
                        "accepted": any(
                            check["accepted"] for check in admission.checks
                        ),
                    },
                )
        except Exception as exc:
            if reservation:
                update_full_e2e(
                    ledger_path,
                    reservation,
                    status="failed",
                    detail={"error_type": type(exc).__name__},
                )
            _authoring_failure_result(attempt_dir, error=exc)
            result_path = attempt_dir / "golden_cost_result.json"
            task_record["attempts"].append(
                {
                    "attempt": attempt_number,
                    "attempt_dir": str(attempt_dir),
                    "status": "authoring_failed",
                    "accepted": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "result": (
                        str(result_path) if result_path.is_file() else None
                    ),
                    "budget_reservation": reservation,
                    "submission_check_count": len(admission.checks),
                }
            )
            atomic_write_json(path, manifest)
            continue

        if not admission.checks:
            raise RuntimeError(
                "golden-cost session completed without a submission check"
            )
        accepted_check = next(
            (check for check in admission.checks if check["accepted"]),
            None,
        )
        scored_check = accepted_check or admission.checks[-1]
        result = _attempt_result(
            attempt_dir=attempt_dir,
            static_validation=scored_check["static_validation"],
            comparison=scored_check["comparison"],
            replay_provenance=scored_check["replay_provenance"],
        )
        result["submission_checks"] = [
            {
                "check_index": check["check_index"],
                "accepted": check["accepted"],
                "snapshot_revision": check["snapshot_revision"],
                "snapshot_tree_sha256": check["snapshot_tree_sha256"],
                "public_feedback": check["public_feedback"],
                "artifact": str(
                    attempt_dir
                    / "submission_checks"
                    / f"s{int(check['check_index']):03d}"
                    / "submission_check.json"
                ),
            }
            for check in admission.checks
        ]
        result["accepted_submission_check"] = (
            accepted_check["check_index"] if accepted_check else None
        )
        atomic_write_json(attempt_dir / "golden_cost_result.json", result)
        task_record["attempts"].append(
            {
                "attempt": attempt_number,
                "attempt_dir": str(attempt_dir),
                "status": result["status"],
                "accepted": result["accepted"],
                "result": str(attempt_dir / "golden_cost_result.json"),
                "budget_reservation": reservation,
                "submission_check_count": len(admission.checks),
                "accepted_submission_check": result[
                    "accepted_submission_check"
                ],
            }
        )
        if result["accepted"]:
            task_record["accepted_attempt"] = attempt_number
            task_record["accepted_submission_check"] = result[
                "accepted_submission_check"
            ]
            task_record["status"] = "accepted"
        else:
            task_record["status"] = "no_valid_suite"
        atomic_write_json(path, manifest)

    accepted = sum(
        record.get("accepted_attempt") is not None for record in manifest["tasks"]
    )
    manifest["status"] = (
        "complete" if accepted == len(manifest["tasks"]) else "incomplete"
    )
    manifest["updated_at"] = utc_now()
    atomic_write_json(path, manifest)
    return manifest


def _report_data(config: Mapping[str, Any], manifest: Mapping[str, Any]) -> dict[str, Any]:
    tasks: list[dict[str, Any]] = []
    for task in manifest["tasks"]:
        attempts = []
        accepted_result = None
        for record in task["attempts"]:
            result_path = record.get("result")
            result = (
                load_json_object(result_path)
                if isinstance(result_path, str) and Path(result_path).is_file()
                else None
            )
            attempts.append({**dict(record), "metrics": result})
            if result and result.get("accepted") is True:
                accepted_result = result
        tasks.append(
            {
                "task_id": task["task_id"],
                "accepted": accepted_result is not None,
                "authoring_session_count": len(attempts),
                "accepted_submission_check": task.get(
                    "accepted_submission_check"
                ),
                "cost_to_first_valid": (
                    accepted_result.get("construction_cost")
                    if accepted_result is not None
                    else None
                ),
                "accepted_suite_complexity": (
                    accepted_result.get("suite_complexity")
                    if accepted_result is not None
                    else None
                ),
                "correctness_admission": (
                    accepted_result.get("correctness")
                    if accepted_result is not None
                    else None
                ),
                "submission_checks": (
                    accepted_result.get("submission_checks", [])
                    if accepted_result is not None
                    else []
                ),
                "attempts": attempts,
            }
        )
    return {
        "schema_version": RESULT_SCHEMA,
        "experiment_id": config["experiment_id"],
        "status": manifest["status"],
        "protocol": protocol_metadata(),
        "scoring": {
            "correctness": "admission_only",
            "reported_dimensions": [
                "cost_to_first_valid",
                "accepted_suite_complexity",
            ],
            "composite_score": None,
        },
        "runner": {
            "language": "python",
            "dependency_policy": config["golden_cost"]["dependency_policy"],
            "image": config["golden_cost"]["runner_image"],
            "image_id": config["golden_cost"]["runner_image_id"],
        },
        "tasks": tasks,
    }


def report(
    config_path: Path | str, *, _acquire_lock: bool = True
) -> dict[str, Any]:
    if _acquire_lock:
        with experiment_lock_for_config(config_path):
            return report(config_path, _acquire_lock=False)
    _, config = _load(config_path)
    manifest = load_json_object(_manifest_path(config))
    data = _report_data(config, manifest)
    root = Path(str(config["paths"]["report"]))
    root.mkdir(parents=True, exist_ok=True)
    atomic_write_json(root / "result.json", data)
    with (root / "tasks.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "task_id",
                "accepted",
                "submission_checks_to_first_valid",
                "api_calls",
                "total_tokens",
                "wall_seconds",
                "candidate_starts",
                "suite_sloc",
                "suite_cyclomatic_total",
                "suite_halstead_effort",
            ],
        )
        writer.writeheader()
        for task in data["tasks"]:
            cost = task.get("cost_to_first_valid") or {}
            suite = task.get("accepted_suite_complexity") or {}
            writer.writerow(
                {
                    "task_id": task["task_id"],
                    "accepted": task["accepted"],
                    "submission_checks_to_first_valid": task.get(
                        "accepted_submission_check"
                    ),
                    "api_calls": cost.get("api_calls"),
                    "total_tokens": cost.get("total_tokens"),
                    "wall_seconds": cost.get("wall_seconds"),
                    "candidate_starts": cost.get("candidate_starts"),
                    "suite_sloc": suite.get("source_lines_of_code"),
                    "suite_cyclomatic_total": (
                        suite.get("cyclomatic_complexity", {}).get("suite_total")
                    ),
                    "suite_halstead_effort": suite.get("halstead", {}).get("effort"),
                }
            )
    lines = [
        f"# Golden-Cost Testability: {config['experiment_id']}",
        "",
        f"Status: `{data['status']}`",
        "",
        "Correctness is an admission gate. It is not part of a composite score.",
        "The reported outcomes are single-session construction cost to the first",
        "golden projection-exact revision and the static complexity of that accepted suite.",
        "",
        "| task | accepted | submission checks | API calls | total tokens | wall s | candidate starts | SLOC | McCabe total | Halstead effort |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for task in data["tasks"]:
        cost = task.get("cost_to_first_valid") or {}
        suite = task.get("accepted_suite_complexity") or {}
        lines.append(
            "| {task} | {accepted} | {attempts} | {api} | {tokens} | {wall} | "
            "{starts} | {sloc} | {cc} | {halstead} |".format(
                task=task["task_id"],
                accepted="yes" if task["accepted"] else "no",
                attempts=task.get("accepted_submission_check", ""),
                api=cost.get("api_calls", ""),
                tokens=cost.get("total_tokens", ""),
                wall=cost.get("wall_seconds", ""),
                starts=cost.get("candidate_starts", ""),
                sloc=suite.get("source_lines_of_code", ""),
                cc=suite.get("cyclomatic_complexity", {}).get("suite_total", ""),
                halstead=suite.get("halstead", {}).get("effort", ""),
            )
        )
    (root / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return data


def run_all(config_path: Path | str) -> dict[str, Any]:
    with experiment_lock_for_config(config_path):
        prepare_experiment(config_path, _acquire_lock=False)
        manifest = run_agent(config_path, _acquire_lock=False)
        result = report(config_path, _acquire_lock=False)
    return {"manifest": manifest, "report": result}


__all__ = [
    "make_launch_plan",
    "prepare_experiment",
    "report",
    "run_agent",
    "run_all",
    "write_launch_config",
]
