"""Protocol-specific public task views derived from audited task packs."""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any, Mapping

from carrybench_testability.tasks.design_quality import audit_task_design

from .hidden import validate_workspace_support_spec
from .task import (
    TaskPack,
    load_task_pack,
    public_specification,
    snapshot_sha256,
    snapshot_workspace,
    task_bundle_sha256,
)


RUNTIME_RECIPE_VIEW = "golden_cost_runtime_v1"
TASK_VIEW_SCHEMA = "pb-testability-protocol-task-view-v1"
TASK_VIEW_RECEIPT = "task_view_receipt.json"
_GENERATED_TASK_DIRS = frozenset(
    {"analysis", "runs", "__pycache__", ".pytest_cache"}
)


def _canonical_bytes(value: Mapping[str, Any]) -> bytes:
    return (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _write_preserving_mode(path: Path, data: bytes) -> None:
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IWUSR)
    try:
        path.write_bytes(data)
    finally:
        path.chmod(mode)


def _make_readable(root: Path) -> None:
    for path in [root, *sorted(root.rglob("*"))]:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            continue
        mode = stat.S_IMODE(info.st_mode)
        if stat.S_ISDIR(info.st_mode):
            path.chmod(mode | 0o555)
        elif stat.S_ISREG(info.st_mode):
            path.chmod(mode | (0o555 if mode & 0o111 else 0o444))


def _contract_path(pack: TaskPack, target_bundle: Path) -> Path:
    return target_bundle / pack.contract_path.relative_to(pack.task_dir)


def _support_path(pack: TaskPack, root: Path, name: str) -> Path:
    direct = root / name
    if direct.is_file():
        return direct
    nested = root / "requirements" / name
    if nested.is_file():
        return nested
    raise FileNotFoundError(f"declared support file is missing: {name}")


def runtime_recipe_specification(pack: TaskPack) -> dict[str, Any]:
    """Return a semantic public view with exact runtime invocation inputs."""

    contract = dict(pack.contract)
    contract["public_spec_policy"] = "semantic_with_args"
    recipe = public_specification(pack.spec, contract)
    commands = [
        (str(scenario.get("id")), command)
        for scenario in recipe.get("scenarios", [])
        if isinstance(scenario, Mapping)
        for command in scenario.get("commands", [])
        if isinstance(command, Mapping)
    ]
    if not commands:
        raise ValueError(f"runtime recipe has no commands: {pack.task_id}")
    for scenario_id, command in commands:
        command_id = str(command.get("id"))
        args = command.get("args")
        if not isinstance(args, list) or any(
            not isinstance(value, str) for value in args
        ):
            raise ValueError(
                "runtime recipe lacks string args for "
                f"{pack.task_id}:{scenario_id}/{command_id}"
            )
        cwd = command.get("cwd")
        if cwd is not None and not isinstance(cwd, str):
            raise ValueError(
                f"runtime recipe cwd is not a string for "
                f"{pack.task_id}:{scenario_id}/{command_id}"
            )
        env = command.get("env")
        if env is not None and (
            not isinstance(env, Mapping)
            or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in env.items()
            )
        ):
            raise ValueError(
                f"runtime recipe env is not string-to-string for "
                f"{pack.task_id}:{scenario_id}/{command_id}"
            )
        timeout = command.get("timeout")
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
        ):
            raise ValueError(
                f"runtime recipe timeout is not positive for "
                f"{pack.task_id}:{scenario_id}/{command_id}"
            )
        if (
            "invocation_policy" in command
            or "semantic_arg_values" in command
        ):
            raise ValueError(
                f"runtime recipe retained semantic invocation metadata for "
                f"{pack.task_id}:{scenario_id}/{command_id}"
            )
    return recipe


def _design_receipt(pack: TaskPack) -> dict[str, Any]:
    policy = pack.contract.get("design_quality_policy")
    if not isinstance(policy, str):
        return {"policy": None, "status": "not_required"}
    report = audit_task_design(
        pack.task_id,
        pack.spec,
        require_semantic_independence=(policy == "independent_pressure_v2"),
    )
    if report.get("passed") is not True:
        raise ValueError(f"source task failed its design gate: {pack.task_id}")
    report_bytes = _canonical_bytes(report)
    return {
        "policy": policy,
        "status": "passed",
        "report_sha256": _sha256_bytes(report_bytes),
    }


def _receipt_for(
    *,
    source_pack: TaskPack,
    task_bundle: Path,
    support_bundle: Path,
    recipe_bytes: bytes,
) -> dict[str, Any]:
    derived = load_task_pack(task_bundle)
    validate_workspace_support_spec(derived, support_bundle)
    if public_specification(derived) != json.loads(recipe_bytes):
        raise RuntimeError("derived task view differs from its frozen recipe")
    return {
        "schema_version": TASK_VIEW_SCHEMA,
        "view": RUNTIME_RECIPE_VIEW,
        "task_id": source_pack.task_id,
        "source_task_bundle": str(source_pack.task_dir),
        "source_task_bundle_sha256": task_bundle_sha256(source_pack),
        "source_contract_sha256": _sha256_file(source_pack.contract_path),
        "source_design_gate": _design_receipt(source_pack),
        "runtime_recipe_sha256": _sha256_bytes(recipe_bytes),
        "task_bundle": "task_bundle",
        "task_bundle_sha256": task_bundle_sha256(derived),
        "support_bundle": "support_bundle",
        "support_bundle_sha256": snapshot_sha256(
            snapshot_workspace(support_bundle)
        ),
    }


def validate_runtime_task_view(
    view_root: Path | str,
    *,
    expected_source_bundle: Path | str | None = None,
) -> dict[str, Any]:
    """Validate a frozen task/support pair and its source provenance."""

    root = Path(view_root).expanduser().resolve(strict=True)
    receipt_path = root / TASK_VIEW_RECEIPT
    value = json.loads(receipt_path.read_text(encoding="utf-8"))
    if (
        not isinstance(value, dict)
        or value.get("schema_version") != TASK_VIEW_SCHEMA
        or value.get("view") != RUNTIME_RECIPE_VIEW
    ):
        raise RuntimeError(f"invalid task-view receipt: {receipt_path}")
    source_path = Path(str(value.get("source_task_bundle"))).resolve(strict=True)
    if (
        expected_source_bundle is not None
        and source_path
        != Path(expected_source_bundle).expanduser().resolve(strict=True)
    ):
        raise RuntimeError(f"task-view source changed: {root}")
    source_pack = load_task_pack(source_path)
    task_bundle = root / "task_bundle"
    support_bundle = root / "support_bundle"
    recipe_bytes = _canonical_bytes(runtime_recipe_specification(source_pack))
    actual = _receipt_for(
        source_pack=source_pack,
        task_bundle=task_bundle,
        support_bundle=support_bundle,
        recipe_bytes=recipe_bytes,
    )
    if actual != value:
        raise RuntimeError(f"task-view receipt drifted: {root}")
    return value


def materialize_runtime_task_view(
    *,
    source_bundle: Path | str,
    target: Path | str,
) -> dict[str, Any]:
    """Atomically derive one exact-runtime task/support view."""

    source_pack = load_task_pack(source_bundle)
    if len(source_pack.support_files) != 1:
        raise ValueError(
            "runtime task views require exactly one support specification: "
            f"{source_pack.task_id}"
        )
    target_path = Path(target).expanduser().resolve()
    if target_path.exists():
        return validate_runtime_task_view(
            target_path,
            expected_source_bundle=source_pack.task_dir,
        )
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_root = Path(
        tempfile.mkdtemp(
            dir=target_path.parent,
            prefix=f".{target_path.name}.",
            suffix=".tmp",
        )
    )
    view = temporary_root / "view"
    task_bundle = view / "task_bundle"
    support_bundle = view / "support_bundle"
    recipe_bytes = _canonical_bytes(runtime_recipe_specification(source_pack))
    try:
        shutil.copytree(
            source_pack.task_dir,
            task_bundle,
            symlinks=True,
            ignore=shutil.ignore_patterns(*_GENERATED_TASK_DIRS),
        )
        contract_path = _contract_path(source_pack, task_bundle)
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        contract["public_spec_policy"] = "semantic_with_args"
        contract["protocol_task_view"] = {
            "schema_version": TASK_VIEW_SCHEMA,
            "view": RUNTIME_RECIPE_VIEW,
        }
        _write_preserving_mode(contract_path, _canonical_bytes(contract))
        for name in source_pack.support_files:
            _write_preserving_mode(
                _support_path(source_pack, task_bundle, name),
                recipe_bytes,
            )
            destination = support_bundle / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(recipe_bytes)
        _make_readable(task_bundle)
        _make_readable(support_bundle)
        receipt = _receipt_for(
            source_pack=source_pack,
            task_bundle=task_bundle,
            support_bundle=support_bundle,
            recipe_bytes=recipe_bytes,
        )
        (view / TASK_VIEW_RECEIPT).write_bytes(_canonical_bytes(receipt))
        _make_readable(view)
        view.replace(target_path)
    finally:
        shutil.rmtree(temporary_root, ignore_errors=True)
    return validate_runtime_task_view(
        target_path,
        expected_source_bundle=source_pack.task_dir,
    )


__all__ = [
    "RUNTIME_RECIPE_VIEW",
    "TASK_VIEW_RECEIPT",
    "TASK_VIEW_SCHEMA",
    "materialize_runtime_task_view",
    "runtime_recipe_specification",
    "validate_runtime_task_view",
]
