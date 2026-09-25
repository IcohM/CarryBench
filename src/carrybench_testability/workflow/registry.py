"""Task registration and Stage1 artifact discovery.

This module deliberately does not inspect or execute the Stage1 program.  It
only resolves a workspace path and identifies its ProgramBench instance from
registered metadata, standard manifests, path components, or an explicit
caller-supplied instance id.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .models import TaskSpec


DEFAULT_REGISTRY_PATH = Path(__file__).resolve().parents[1] / "tasks" / "index.json"
MANIFEST_NAMES = (
    "run_manifest.json",
    ".programbench_eval_job.json",
    "stage_manifest.json",
)
MANIFEST_INSTANCE_KEYS = (
    "instance_id",
    "task_id",
    "case_id",
    "task_image",
)


def _require_text(value: Any, *, field: str, source: Path) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{source}: {field} must be a non-empty string")
    return value.strip()


def _derived_task_image(instance_id: str) -> str:
    image_id = instance_id.replace("__", "_1776_", 1)
    return f"programbench/{image_id}:task_cleanroom"


def load_registry(index_path: Path | str | None = None) -> dict[str, TaskSpec]:
    """Load and validate the stable task registry.

    Task directories are resolved relative to the index file.  They are not
    required to exist at registry-load time, which keeps discovery usable while
    a task pack is being materialized or validated independently.
    """

    source = Path(index_path or DEFAULT_REGISTRY_PATH).expanduser().resolve()
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load testability task registry {source}: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError(f"{source}: registry must be a JSON object")
    if payload.get("schema_version") != 1:
        raise ValueError(f"{source}: unsupported schema_version")
    entries = payload.get("tasks")
    if not isinstance(entries, list):
        raise ValueError(f"{source}: tasks must be a list")

    registry: dict[str, TaskSpec] = {}
    for position, raw_entry in enumerate(entries):
        if not isinstance(raw_entry, dict):
            raise ValueError(f"{source}: tasks[{position}] must be an object")
        task_id = _require_text(
            raw_entry.get("task_id"), field=f"tasks[{position}].task_id", source=source
        )
        instance_id = _require_text(
            raw_entry.get("instance_id"),
            field=f"tasks[{position}].instance_id",
            source=source,
        )
        relative_dir = _require_text(
            raw_entry.get("task_dir", task_id),
            field=f"tasks[{position}].task_dir",
            source=source,
        )
        task_dir_value = Path(relative_dir)
        if task_dir_value.is_absolute() or ".." in task_dir_value.parts:
            raise ValueError(
                f"{source}: tasks[{position}].task_dir must stay below the task registry"
            )
        task_image = _require_text(
            raw_entry.get("task_image", _derived_task_image(instance_id)),
            field=f"tasks[{position}].task_image",
            source=source,
        )
        if task_id in registry:
            raise ValueError(f"{source}: duplicate task_id {task_id!r}")
        registry[task_id] = TaskSpec(
            task_id=task_id,
            instance_id=instance_id,
            task_dir=(source.parent / task_dir_value).resolve(),
            task_image=task_image,
        )
    return registry


def _registry_or_default(
    registry: Mapping[str, TaskSpec] | None,
) -> Mapping[str, TaskSpec]:
    return load_registry() if registry is None else registry


def canonical_instance(
    value: str,
    registry: Mapping[str, TaskSpec] | None = None,
) -> str | None:
    """Return a registered raw instance id for a raw id or image-form id."""

    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate:
        return None
    if "/" in candidate:
        candidate = candidate.rsplit("/", 1)[-1]
    if ":" in candidate:
        candidate = candidate.split(":", 1)[0]

    known = {spec.instance_id for spec in _registry_or_default(registry).values()}
    for instance_id in known:
        if candidate in {
            instance_id,
            instance_id.replace("__", "_1776_", 1),
        }:
            return instance_id
    return None


def default_task_image(
    instance_id: str,
    registry: Mapping[str, TaskSpec] | None = None,
) -> str:
    """Return the single registered default runtime image for an instance."""

    task_registry = _registry_or_default(registry)
    normalized = canonical_instance(instance_id, task_registry)
    if normalized is None:
        raise ValueError(f"unregistered testability instance: {instance_id!r}")
    images = {
        spec.task_image
        for spec in task_registry.values()
        if spec.instance_id == normalized
    }
    if len(images) != 1:
        raise ValueError(
            f"registered tasks for {normalized} do not share one default task image"
        )
    return next(iter(images))


def resolve_workspace_path(raw_path: Path | str) -> Path:
    """Resolve an executable, workspace, or standard Stage1 wrapper directory."""

    raw = Path(raw_path).expanduser().resolve()
    if not raw.exists():
        raise ValueError(f"Stage1 path does not exist: {raw}")
    if raw.is_file():
        if raw.name != "executable":
            raise ValueError(
                "Stage1 path must name executable or a workspace/stage directory"
            )
        return raw.parent

    if (raw / "executable").is_file():
        return raw

    candidates: set[Path] = set()
    for pattern in (
        "output/workspace/executable",
        "workspace/executable",
        "*_stage/output/workspace/executable",
        "*/output/workspace/executable",
    ):
        for executable in raw.glob(pattern):
            if executable.is_file():
                candidates.add(executable.parent.resolve())

    if len(candidates) == 1:
        return next(iter(candidates))
    if len(candidates) > 1:
        rendered = ", ".join(str(path) for path in sorted(candidates))
        raise ValueError(
            "Stage1 path resolves to multiple workspaces; pass the exact workspace "
            f"or executable path: {rendered}"
        )
    raise ValueError(
        f"cannot find a Stage1 executable below {raw}; expected executable or "
        "output/workspace/executable"
    )


def _manifest_candidates(
    manifest: Path,
    registry: Mapping[str, TaskSpec],
) -> set[str]:
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid Stage1 manifest {manifest}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"invalid Stage1 manifest {manifest}: expected a JSON object")

    candidates: set[str] = set()
    identifiers: list[str] = []
    for key in MANIFEST_INSTANCE_KEYS:
        value = payload.get(key)
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"invalid Stage1 manifest {manifest}: {key} is not text")
        identifier = value.strip()
        identifiers.append(f"{key}={identifier!r}")
        normalized = canonical_instance(identifier, registry)
        if normalized is None and identifier in registry:
            normalized = registry[identifier].instance_id
        if normalized is not None:
            candidates.add(normalized)

    if identifiers and not candidates:
        raise ValueError(
            f"Stage1 manifest {manifest} identifies no registered testability "
            f"instance ({', '.join(identifiers)})"
        )
    return candidates


def _ancestor_chain(path: Path) -> Iterable[Path]:
    current = path
    while True:
        yield current
        if current.parent == current:
            return
        current = current.parent


def discover_instance(
    st1_path: Path | str,
    explicit: str | None = None,
    registry: Mapping[str, TaskSpec] | None = None,
) -> str:
    """Identify the registered ProgramBench instance behind one Stage1 artifact."""

    task_registry = _registry_or_default(registry)
    workspace = resolve_workspace_path(st1_path)

    explicit_instance: str | None = None
    if explicit is not None:
        explicit_instance = canonical_instance(explicit, task_registry)
        if explicit_instance is None:
            known = sorted({spec.instance_id for spec in task_registry.values()})
            raise ValueError(
                f"unknown explicit instance {explicit!r}; registered instances: {known}"
            )

    candidates: set[str] = set()
    for part in workspace.parts:
        normalized = canonical_instance(part, task_registry)
        if normalized is not None:
            candidates.add(normalized)
    for directory in _ancestor_chain(workspace):
        for name in MANIFEST_NAMES:
            manifest = directory / name
            if manifest.is_file():
                candidates.update(_manifest_candidates(manifest, task_registry))

    if len(candidates) > 1:
        raise ValueError(
            "Stage1 path and manifests identify multiple registered instances: "
            + ", ".join(sorted(candidates))
        )
    discovered = next(iter(candidates)) if candidates else None
    if explicit_instance is not None and discovered not in (None, explicit_instance):
        raise ValueError(
            f"explicit instance {explicit_instance!r} conflicts with Stage1 "
            f"instance {discovered!r}"
        )
    if discovered is not None:
        return discovered
    if explicit_instance is not None:
        return explicit_instance
    raise ValueError(
        "cannot identify the ProgramBench instance from this bare Stage1 workspace; "
        "pass an explicit registered instance id"
    )


def compatible_tasks(
    instance_id: str,
    requested: Iterable[str] | None = None,
    registry: Mapping[str, TaskSpec] | None = None,
) -> list[TaskSpec]:
    """Return registered tasks for an instance, optionally filtered by task id."""

    task_registry = _registry_or_default(registry)
    normalized = canonical_instance(instance_id, task_registry)
    if normalized is None:
        raise ValueError(f"unregistered testability instance: {instance_id!r}")

    compatible = {
        task_id: spec
        for task_id, spec in task_registry.items()
        if spec.instance_id == normalized
    }
    if requested is not None:
        selected = set(requested)
        unknown = sorted(selected - set(task_registry))
        if unknown:
            raise ValueError(f"unknown testability tasks: {unknown}")
        incompatible = sorted(selected - set(compatible))
        if incompatible:
            raise ValueError(
                f"tasks do not belong to {normalized}: {incompatible}"
            )
        compatible = {
            task_id: spec
            for task_id, spec in compatible.items()
            if task_id in selected
        }

    if not compatible:
        raise ValueError(f"no registered testability task matches {normalized}")
    return [compatible[task_id] for task_id in sorted(compatible)]
