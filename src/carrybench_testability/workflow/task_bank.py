"""Load and freeze an exact, versioned testability task-bank selection."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .models import TaskSpec
from .task import load_task_pack, task_bundle_sha256


TASK_BANK_SCHEMA_VERSION = 1
TASK_BANK_PROVENANCE_SCHEMA = "pb-testability-task-bank-v1"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
TASK_BANK_RUNNABLE_STATUS = "model_free_qualified_for_stage2"
TASK_BANK_PENDING_STATUS_MARKER = "pending_stage2"


def _json_sha256(value: Any) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _text(value: Any, *, field: str, source: Path) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{source}: {field} must be a non-empty string")
    return value.strip()


def _positive_int(value: Any, *, field: str, source: Path) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{source}: {field} must be a positive integer")
    return value


def _read_manifest(path: Path | str) -> tuple[Path, bytes, dict[str, Any]]:
    source = Path(path).expanduser().resolve()
    try:
        raw = source.read_bytes()
        value = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load testability task bank {source}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{source}: task bank must be a JSON object")
    return source, raw, value


def load_task_bank(
    path: Path | str,
    *,
    registry: Mapping[str, TaskSpec],
) -> dict[str, Any]:
    """Validate one whole bank and return canonical metadata plus case membership."""

    source, raw, manifest = _read_manifest(path)
    if manifest.get("schema_version") != TASK_BANK_SCHEMA_VERSION:
        raise ValueError(f"{source}: unsupported task-bank schema_version")
    manifest_id = _text(manifest.get("manifest_id"), field="manifest_id", source=source)
    revision = _text(
        manifest.get("task_bank_revision"), field="task_bank_revision", source=source
    )
    status = _text(manifest.get("status"), field="status", source=source)
    stage2_policy = manifest.get("stage2_policy")
    if stage2_policy is not None:
        if not isinstance(stage2_policy, dict):
            raise ValueError(f"{source}: stage2_policy must be an object")
        allowed_policy_fields = {
            "profile_name",
            "resolved_model",
            "api_base",
            "identity_schema_version",
            "behavior_sha256",
            "runtime_combined_sha256",
            "identity_sha256",
        }
        if set(stage2_policy) - allowed_policy_fields:
            raise ValueError(
                f"{source}: stage2_policy has unknown fields: "
                f"{sorted(set(stage2_policy) - allowed_policy_fields)}"
            )
        stage2_policy = {
            key: _text(stage2_policy.get(key), field=f"stage2_policy.{key}", source=source)
            for key in sorted(stage2_policy)
        }
        for key in (
            "behavior_sha256",
            "runtime_combined_sha256",
            "identity_sha256",
        ):
            if key in stage2_policy and not _SHA256.fullmatch(str(stage2_policy[key])):
                raise ValueError(f"{source}: stage2_policy.{key} must be a SHA-256")
    requires_frozen_bundles = status == TASK_BANK_RUNNABLE_STATUS
    required_policy = {
        "profile_name", "resolved_model", "api_base", "identity_schema_version",
        "behavior_sha256", "runtime_combined_sha256", "identity_sha256",
    }
    if status == TASK_BANK_RUNNABLE_STATUS and set(stage2_policy or {}) != required_policy:
        raise ValueError(
            f"{source}: a runnable task bank must freeze the complete Stage2 identity"
        )
    if TASK_BANK_PENDING_STATUS_MARKER in status and stage2_policy is not None:
        # Pending banks may describe a future identity without constraining it
        # to a benchmark-owned profile or endpoint.
        allowed_pending = {"resolved_model", "api_base"}
        if set(stage2_policy) - allowed_pending:
            raise ValueError(
                f"{source}: pending task bank may only declare model and API endpoint"
            )
    raw_cases = manifest.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ValueError(f"{source}: cases must be a non-empty list")

    case_tasks: dict[str, list[str]] = {}
    task_bundle_hashes: dict[str, str] = {}
    all_task_ids: list[str] = []
    seen_task_ids: set[str] = set()
    scenario_count = 0
    candidate_starts = 0
    relation_count = 0
    for case_index, raw_case in enumerate(raw_cases):
        if not isinstance(raw_case, dict):
            raise ValueError(f"{source}: cases[{case_index}] must be an object")
        case_id = _text(
            raw_case.get("case_id"), field=f"cases[{case_index}].case_id", source=source
        )
        if case_id in case_tasks:
            raise ValueError(f"{source}: duplicate case_id {case_id!r}")
        case_image = _text(
            raw_case.get("task_image"),
            field=f"cases[{case_index}].task_image",
            source=source,
        )
        raw_tasks = raw_case.get("tasks")
        if not isinstance(raw_tasks, list) or not raw_tasks:
            raise ValueError(f"{source}: case {case_id!r} has no tasks")
        selected: list[str] = []
        for task_index, raw_task in enumerate(raw_tasks):
            if not isinstance(raw_task, dict):
                raise ValueError(
                    f"{source}: cases[{case_index}].tasks[{task_index}] must be an object"
                )
            task_id = _text(
                raw_task.get("task_id"),
                field=f"cases[{case_index}].tasks[{task_index}].task_id",
                source=source,
            )
            if task_id in seen_task_ids:
                raise ValueError(f"{source}: duplicate task_id {task_id!r}")
            spec = registry.get(task_id)
            if spec is None:
                raise ValueError(f"{source}: unregistered task-bank member {task_id!r}")
            if spec.instance_id != case_id:
                raise ValueError(
                    f"{source}: task {task_id!r} belongs to {spec.instance_id!r}, "
                    f"not manifest case {case_id!r}"
                )
            if spec.task_image != case_image:
                raise ValueError(
                    f"{source}: task image for {task_id!r} differs from the registry"
                )
            pack = load_task_pack(spec.task_dir)
            if pack.task_id != task_id:
                raise ValueError(
                    f"{source}: task pack at {spec.task_dir} identifies as {pack.task_id!r}, "
                    f"not {task_id!r}"
                )
            declared_bundle_hash = raw_task.get("task_bundle_sha256")
            if requires_frozen_bundles and declared_bundle_hash is None:
                raise ValueError(
                    f"{source}: formal task {task_id!r} must freeze task_bundle_sha256"
                )
            if declared_bundle_hash is not None:
                if not isinstance(declared_bundle_hash, str) or not _SHA256.fullmatch(
                    declared_bundle_hash
                ):
                    raise ValueError(
                        f"{source}: task {task_id!r} task_bundle_sha256 must be a SHA-256"
                    )
                actual_bundle_hash = task_bundle_sha256(pack)
                if actual_bundle_hash != declared_bundle_hash:
                    raise ValueError(
                        f"{source}: task {task_id!r} bundle differs from its frozen hash"
                    )
                task_bundle_hashes[task_id] = declared_bundle_hash
            scenarios = _positive_int(
                raw_task.get("scenarios"),
                field=f"task {task_id!r} scenarios",
                source=source,
            )
            starts = _positive_int(
                raw_task.get("required_candidate_starts_per_replay"),
                field=f"task {task_id!r} required_candidate_starts_per_replay",
                source=source,
            )
            relations = raw_task.get("relations", 0)
            if isinstance(relations, bool) or not isinstance(relations, int) or relations < 0:
                raise ValueError(f"{source}: task {task_id!r} relations must be non-negative")
            actual_scenarios = pack.spec.get("scenarios")
            if not isinstance(actual_scenarios, list) or len(actual_scenarios) != scenarios:
                raise ValueError(
                    f"{source}: task {task_id!r} scenario count differs from its task pack"
                )
            actual_relations = pack.spec.get("relations", [])
            if not isinstance(actual_relations, list) or len(actual_relations) != relations:
                raise ValueError(
                    f"{source}: task {task_id!r} relation count differs from its task pack"
                )
            if pack.required_candidate_starts_per_observer_run != starts:
                raise ValueError(
                    f"{source}: task {task_id!r} candidate starts differ from its contract"
                )
            selected.append(task_id)
            all_task_ids.append(task_id)
            seen_task_ids.add(task_id)
            scenario_count += scenarios
            candidate_starts += starts
            relation_count += relations
        case_tasks[case_id] = sorted(selected)

    expected_counts = {
        "task_count": len(all_task_ids),
        "case_count": len(case_tasks),
        "scenario_count": scenario_count,
        "candidate_starts_per_full_replay": candidate_starts,
        "relation_count": relation_count,
    }
    for field, expected in expected_counts.items():
        if manifest.get(field) != expected:
            raise ValueError(
                f"{source}: {field}={manifest.get(field)!r} differs from computed {expected}"
            )

    return {
        "schema_version": TASK_BANK_PROVENANCE_SCHEMA,
        "source_path": str(source),
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "manifest_id": manifest_id,
        "task_bank_revision": revision,
        "status": status,
        "stage2_policy": stage2_policy,
        "all_task_ids": sorted(all_task_ids),
        "case_tasks": case_tasks,
        "task_bundle_sha256": dict(sorted(task_bundle_hashes.items())),
    }


def select_task_bank_case(
    bank: Mapping[str, Any],
    *,
    instance_id: str,
    requested_tasks: Iterable[str] | None,
) -> dict[str, Any]:
    """Freeze one case's exact bank members and reject manual subset selection."""

    raw_case_tasks = bank.get("case_tasks")
    if not isinstance(raw_case_tasks, Mapping):
        raise ValueError("invalid task-bank case membership")
    raw_selected = raw_case_tasks.get(instance_id)
    if not isinstance(raw_selected, list) or not raw_selected:
        raise ValueError(
            f"task bank {bank.get('manifest_id')!r} has no tasks for {instance_id!r}"
        )
    selected = sorted(str(value) for value in raw_selected)
    raw_bundle_hashes = bank.get("task_bundle_sha256", {})
    if not isinstance(raw_bundle_hashes, Mapping):
        raise ValueError("invalid task-bank bundle-hash mapping")
    selected_bundle_hashes = {
        task_id: str(raw_bundle_hashes[task_id])
        for task_id in selected
        if task_id in raw_bundle_hashes
    }
    if requested_tasks is not None:
        requested = [str(value) for value in requested_tasks]
        if len(requested) != len(set(requested)):
            raise ValueError("--task contains duplicate task ids")
        if sorted(requested) != selected:
            raise ValueError(
                "--task conflicts with the exact task-bank selection for "
                f"{instance_id}: expected {selected}, got {sorted(requested)}"
            )
    return {
        "schema_version": bank["schema_version"],
        "source_path": bank["source_path"],
        "manifest_sha256": bank["manifest_sha256"],
        "manifest_id": bank["manifest_id"],
        "task_bank_revision": bank["task_bank_revision"],
        "status": bank["status"],
        "stage2_policy": bank.get("stage2_policy"),
        "instance_id": instance_id,
        "task_ids": selected,
        "task_bundle_sha256": selected_bundle_hashes,
    }


def require_current_task_bank(
    frozen: Mapping[str, Any],
    *,
    registry: Mapping[str, TaskSpec],
) -> dict[str, Any]:
    """Re-read a frozen bank and reject content, metadata, or membership drift."""

    source_path = frozen.get("source_path")
    if not isinstance(source_path, str) or not Path(source_path).is_absolute():
        raise ValueError("task_bank.source_path must be an absolute path")
    digest = frozen.get("manifest_sha256")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ValueError("task_bank.manifest_sha256 must be a lowercase SHA-256")
    instance_id = frozen.get("instance_id")
    if not isinstance(instance_id, str) or not instance_id:
        raise ValueError("task_bank.instance_id must be non-empty text")
    current = select_task_bank_case(
        load_task_bank(source_path, registry=registry),
        instance_id=instance_id,
        requested_tasks=None,
    )
    if dict(frozen) != current:
        raise ValueError("task-bank manifest or selected membership changed after launch")
    return current


def require_task_bank_stage2_identity(
    frozen: Mapping[str, Any], identity: Mapping[str, Any]
) -> None:
    """Enforce a bank-declared non-secret Stage2 model and endpoint policy."""

    status = frozen.get("status")
    if isinstance(status, str) and TASK_BANK_PENDING_STATUS_MARKER in status:
        raise ValueError(
            "task bank is not runnable until model-free Stage2 qualification is complete"
        )
    policy = frozen.get("stage2_policy")
    if policy is None:
        if status == TASK_BANK_RUNNABLE_STATUS:
            raise ValueError("runnable task bank does not freeze a complete Stage2 identity")
        return
    if not isinstance(policy, Mapping):
        raise ValueError("task_bank.stage2_policy must be an object or null")
    if status == TASK_BANK_RUNNABLE_STATUS:
        required = {
            "profile_name",
            "resolved_model",
            "api_base",
            "identity_schema_version",
            "behavior_sha256",
            "runtime_combined_sha256",
            "identity_sha256",
        }
        if set(policy) != required:
            raise ValueError("runnable task bank does not freeze a complete Stage2 identity")
        if identity.get("profile_name") != policy.get("profile_name"):
            raise ValueError(
                f"task-bank Stage2 policy requires profile_name {policy.get('profile_name')!r}"
            )
        # ``identity.py`` calls the top-level schema field ``schema_version``;
        # the manifest uses the explicit ``identity_schema_version`` label to
        # avoid confusing it with the task-bank schema.
        if identity.get("schema_version") != policy.get("identity_schema_version"):
            raise ValueError(
                "task-bank Stage2 policy requires identity schema "
                f"{policy.get('identity_schema_version')!r}"
            )
        if identity.get("behavior_sha256") != policy.get("behavior_sha256"):
            raise ValueError("task-bank Stage2 policy behavior identity differs")
        runtime = identity.get("runtime")
        if not isinstance(runtime, Mapping) or runtime.get("combined_sha256") != policy.get(
            "runtime_combined_sha256"
        ):
            raise ValueError("task-bank Stage2 policy runtime identity differs")
        if identity.get("identity_sha256") != policy.get("identity_sha256"):
            raise ValueError("task-bank Stage2 policy identity digest differs")
    if identity.get("resolved_model") != policy.get("resolved_model"):
        raise ValueError(
            "task-bank Stage2 policy requires resolved model "
            f"{policy.get('resolved_model')!r}"
        )
    expected_api_base_hash = _json_sha256(policy.get("api_base"))
    if identity.get("api_base_sha256") != expected_api_base_hash:
        raise ValueError(
            "task-bank Stage2 policy requires API base "
            f"{policy.get('api_base')!r}"
        )


__all__ = [
    "TASK_BANK_RUNNABLE_STATUS",
    "TASK_BANK_PENDING_STATUS_MARKER",
    "TASK_BANK_PROVENANCE_SCHEMA",
    "TASK_BANK_SCHEMA_VERSION",
    "load_task_bank",
    "require_current_task_bank",
    "require_task_bank_stage2_identity",
    "select_task_bank_case",
]
