"""One model-free golden-observer health check for curated coverage tasks.

This module intentionally does not import the retired correctness evaluator.
It runs a trusted observer once, validates only structural completion, and
returns a diagnostic 1/0 receipt.  It never compares observed values with a
reference answer and never changes the coverage score.
"""

from __future__ import annotations

import base64
import json
import shlex
import stat
import uuid
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from .attempt_runtime import AttemptRuntime
from .coverage_storage import atomic_write_json, sha256_file, utc_now
from .coverage_task import GOLDEN_SANITY_TASK_SCHEMA, TASK_ROOT
from .harness_seal import seal_harness
from .resource_pool import GLOBAL_RESOURCE_POOL
from .stage1_reference import Stage1Reference, docker_executable_sha256


GOLDEN_SANITY_SCHEMA = "pb-testability-golden-sanity-v1"
PASSED = "passed"
FAILED = "failed"
NOT_APPLICABLE = "not_applicable"


def _safe_relative(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise ValueError(f"{label} must be a safe relative POSIX path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path == PurePosixPath(".")
        or path.as_posix() != value
        or ".." in path.parts
    ):
        raise ValueError(f"{label} must be a safe relative POSIX path")
    return value


def _regular_asset(relative: str) -> Path:
    safe = _safe_relative(relative, "golden asset")
    source = TASK_ROOT.joinpath(*PurePosixPath(safe).parts)
    current = TASK_ROOT
    for component in PurePosixPath(safe).parts:
        current = current / component
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"golden asset contains a symlink: {safe}")
        if current == source:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f"golden asset is not a private regular file: {safe}")
        elif not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"golden asset parent is not a directory: {safe}")
    return source


def _validated_assets(descriptor: Mapping[str, Any]) -> dict[str, Path]:
    if descriptor.get("schema_version") != GOLDEN_SANITY_TASK_SCHEMA:
        raise ValueError("golden observer descriptor uses an unsupported schema")
    hashes = descriptor.get("asset_sha256")
    if not isinstance(hashes, Mapping):
        raise ValueError("golden observer descriptor lacks asset hashes")
    assets: dict[str, Path] = {}
    for relative, expected in hashes.items():
        source = _regular_asset(str(relative))
        actual = sha256_file(source)
        if actual != expected:
            raise ValueError(f"golden observer asset changed: {relative}")
        assets[str(relative)] = source
    return assets


def _decode_stream(value: Any) -> bytes:
    if not isinstance(value, Mapping):
        raise ValueError("golden observer result stream is missing")
    data = value.get("data")
    if not isinstance(data, str):
        raise ValueError("golden observer result stream has invalid data")
    encoding = value.get("encoding")
    if encoding == "utf-8":
        return data.encode("utf-8")
    if encoding == "base64":
        return base64.b64decode(data, validate=True)
    raise ValueError("golden observer result stream has invalid encoding")


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"golden observer {label} must be an object")
    return value


def _array(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"golden observer {label} must be an array")
    return value


def _structural_summary(
    *,
    spec: Mapping[str, Any],
    result: Mapping[str, Any],
) -> dict[str, int]:
    """Validate declared IDs and count execution/observation health only."""

    if result.get("status") != "completed":
        raise ValueError("golden observer did not report status='completed'")
    scenario_specs = _array(spec.get("scenarios"), "spec scenarios")
    scenario_ids = []
    expected_commands = 0
    expected_observations = 0
    for scenario in scenario_specs:
        scenario_value = _mapping(scenario, "spec scenario")
        scenario_id = scenario_value.get("id")
        if not isinstance(scenario_id, str) or not scenario_id:
            raise ValueError("golden observer spec has an invalid scenario id")
        scenario_ids.append(scenario_id)
        commands = _array(scenario_value.get("commands"), "spec commands")
        expected_commands += len(commands)
        for command in commands:
            command_value = _mapping(command, "spec command")
            expected_observations += len(
                _array(command_value.get("observations"), "spec observations")
            )
    if result.get("scenario_order") != scenario_ids:
        raise ValueError("golden observer scenario order differs from its spec")
    scenario_results = _mapping(result.get("scenarios"), "scenarios")
    if set(scenario_results) != set(scenario_ids):
        raise ValueError("golden observer scenario IDs differ from its spec")

    commands_seen = 0
    observations_seen = 0
    candidate_failures = 0
    observation_errors = 0
    for scenario in scenario_specs:
        scenario_value = _mapping(scenario, "spec scenario")
        scenario_id = str(scenario_value["id"])
        commands = _array(scenario_value.get("commands"), "spec commands")
        command_ids = []
        for command in commands:
            command_value = _mapping(command, "spec command")
            command_id = command_value.get("id")
            if not isinstance(command_id, str) or not command_id:
                raise ValueError("golden observer spec has an invalid command id")
            command_ids.append(command_id)
        scenario_result = _mapping(
            scenario_results[scenario_id], f"scenario {scenario_id}"
        )
        if scenario_result.get("command_order") != command_ids:
            raise ValueError(
                f"golden observer command order differs in scenario {scenario_id}"
            )
        command_results = _mapping(
            scenario_result.get("commands"), f"scenario {scenario_id} commands"
        )
        if set(command_results) != set(command_ids):
            raise ValueError(
                f"golden observer command IDs differ in scenario {scenario_id}"
            )
        for command in commands:
            command_value = _mapping(command, "spec command")
            command_id = str(command_value["id"])
            command_result = _mapping(
                command_results[command_id],
                f"scenario {scenario_id} command {command_id}",
            )
            commands_seen += 1
            if command_result.get("outcome") != "exited":
                candidate_failures += 1
            observations = _array(
                command_value.get("observations"), "spec observations"
            )
            observation_ids = []
            for observation in observations:
                observation_value = _mapping(observation, "spec observation")
                observation_id = observation_value.get("id")
                if not isinstance(observation_id, str) or not observation_id:
                    raise ValueError(
                        "golden observer spec has an invalid observation id"
                    )
                observation_ids.append(observation_id)
            observation_results = _mapping(
                command_result.get("observations"),
                f"scenario {scenario_id} command {command_id} observations",
            )
            if set(observation_results) != set(observation_ids):
                raise ValueError(
                    "golden observer observation IDs differ in "
                    f"scenario {scenario_id} command {command_id}"
                )
            for observation_id in observation_ids:
                observations_seen += 1
                observation_result = _mapping(
                    observation_results[observation_id],
                    f"observation {observation_id}",
                )
                if observation_result.get("status") != "ok":
                    observation_errors += 1

    relations = spec.get("relations", [])
    relation_specs = _array(relations, "spec relations")
    relation_ids = []
    for relation in relation_specs:
        relation_value = _mapping(relation, "spec relation")
        relation_id = relation_value.get("id")
        if not isinstance(relation_id, str) or not relation_id:
            raise ValueError("golden observer spec has an invalid relation id")
        relation_ids.append(relation_id)
    relation_results = _mapping(result.get("relations"), "relations")
    if set(relation_results) != set(relation_ids):
        raise ValueError("golden observer relation IDs differ from its spec")
    relation_errors = sum(
        _mapping(relation_results[relation_id], f"relation {relation_id}").get(
            "status"
        )
        != "ok"
        for relation_id in relation_ids
    )
    if commands_seen != expected_commands or observations_seen != expected_observations:
        raise ValueError("golden observer omitted declared work")
    return {
        "scenario_count": len(scenario_ids),
        "command_count": commands_seen,
        "observation_count": observations_seen,
        "relation_count": len(relation_ids),
        "candidate_failures": candidate_failures,
        "observation_errors": observation_errors,
        "relation_errors": relation_errors,
    }


def _health_failure_reason(summary: Mapping[str, Any]) -> str | None:
    failures = {
        key: int(summary[key])
        for key in (
            "candidate_failures",
            "observation_errors",
            "relation_errors",
        )
        if int(summary[key]) > 0
    }
    if not failures:
        return None
    details = ", ".join(f"{key}={value}" for key, value in failures.items())
    return f"golden observer health check failed: {details}"


def _materialize_harness(
    *,
    root: Path,
    descriptor: Mapping[str, Any],
    assets: Mapping[str, Path],
) -> tuple[Path, dict[str, Any]]:
    source = root / "harness_source"
    tests = source / "stage2_tests"
    golden = tests / "golden"
    golden.mkdir(parents=True)

    observer_relative = str(descriptor["observer_path"])
    spec_relative = str(descriptor["spec_path"])
    observer = assets[observer_relative]
    spec = assets[spec_relative]
    shared_observer = assets["declarative_observer.py"]
    shared_support = assets["golden_observer_support.py"]
    observer_destination = golden / observer.name
    observer_destination.write_bytes(observer.read_bytes())
    (golden / "declarative_observer.py").write_bytes(shared_observer.read_bytes())
    (golden / "golden_observer_support.py").write_bytes(shared_support.read_bytes())
    (tests / "spec.json").write_bytes(spec.read_bytes())

    result_file = str(descriptor["result_file"])
    script = source / "run_stage2_tests.sh"
    script.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        f"exec python3 {shlex.quote('/tests/stage2_tests/golden/' + observer.name)} "
        f"/workspace/executable --output "
        f"{shlex.quote('/workspace/' + result_file)}\n",
        encoding="utf-8",
    )
    script.chmod(0o700)
    seal_dir = root / "sealed_harness"
    return seal_dir, seal_harness(source, seal_dir)


def not_applicable_sanity() -> dict[str, Any]:
    return {
        "schema_version": GOLDEN_SANITY_SCHEMA,
        "status": NOT_APPLICABLE,
        "value": None,
        "expected_value": 1,
        "reason": "the generic development task has no trusted observer",
        "scored": False,
    }


def failed_sanity(reason: str, *, task_id: str | None = None) -> dict[str, Any]:
    value: dict[str, Any] = {
        "schema_version": GOLDEN_SANITY_SCHEMA,
        "status": FAILED,
        "value": 0,
        "expected_value": 1,
        "reason": reason[:4096],
        "scored": False,
    }
    if task_id:
        value["task_id"] = task_id
    return value


def run_golden_observer_sanity(
    *,
    descriptor: Mapping[str, Any],
    task_id: str,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    stage1_id: str,
    task_image_id: str,
    attempt_root: Path | str,
) -> dict[str, Any]:
    """Run one trusted observer and return a non-scoring diagnostic receipt."""

    started_at = utc_now()
    root = Path(attempt_root).expanduser().absolute()
    try:
        root.mkdir(parents=True, exist_ok=False)
        assets = _validated_assets(descriptor)
        spec = json.loads(
            assets[str(descriptor["spec_path"])].read_text(encoding="utf-8")
        )
        if not isinstance(spec, Mapping):
            raise ValueError("golden observer spec must be an object")
        seal_dir, seal = _materialize_harness(
            root=root, descriptor=descriptor, assets=assets
        )
        source = Path(canonical_stage1_path).expanduser().resolve(strict=True)
        with Stage1Reference(
            source,
            executable_sha256_provider=lambda: docker_executable_sha256(
                source,
                task_image_id,
                resource_pool=GLOBAL_RESOURCE_POOL,
            ),
        ) as reference:
            if reference.identity.to_dict() != dict(canonical_stage1_identity):
                raise RuntimeError("canonical Stage1 changed before golden sanity")
            runtime = AttemptRuntime(
                stage1_reference=reference,
                stage1_id=stage1_id,
                task_image_id=task_image_id,
                support_bundle=TASK_ROOT / "coverage_only",
                support_files=(),
                result_file=str(descriptor["result_file"]),
                candidate_limit=int(descriptor["candidate_start_limit"]),
                attempt_dir=root / "runtime",
                phase="measurement",
                harness_mode="observer",
            )
            with runtime:
                observed = dict(
                    runtime.run_sealed_harness(
                        seal_dir,
                        seal_metadata=seal,
                    )
                )
            runtime_snapshot = dict(runtime.serialize())
            cleanup = json.loads(
                runtime.cleanup_receipt_path.read_text(encoding="utf-8")
            )
            reference.verify_identity(full_tree=True)

        if int(observed.get("exit_code", 1)) != 0:
            raise RuntimeError(
                f"golden observer harness exited {observed.get('exit_code')}"
            )
        if observed.get("result_available") is not True:
            raise RuntimeError("golden observer did not produce a result")
        raw = _decode_stream(observed.get("result"))
        parsed = json.loads(raw)
        if not isinstance(parsed, Mapping):
            raise ValueError("golden observer result must be an object")
        summary = _structural_summary(spec=spec, result=parsed)
        budget = _mapping(observed.get("candidate_budget"), "candidate budget")
        used = budget.get("used")
        if isinstance(used, bool) or not isinstance(used, int):
            raise ValueError("golden observer candidate usage is invalid")
        if used != summary["command_count"]:
            raise ValueError(
                "golden observer candidate starts differ from declared commands"
            )
        health_failure = _health_failure_reason(summary)
        if health_failure is not None:
            raise RuntimeError(health_failure)
        diagnostic_path = (
            root / "runtime" / "diagnostic" / str(descriptor["result_file"])
        )
        receipt = {
            "schema_version": GOLDEN_SANITY_SCHEMA,
            "task_id": task_id,
            "source_task_id": descriptor["source_task_id"],
            "status": PASSED,
            "value": 1,
            "expected_value": 1,
            "reason": None,
            "scored": False,
            "started_at": started_at,
            "finished_at": utc_now(),
            "summary": summary,
            "candidate_budget": dict(budget),
            "elapsed_seconds": observed.get("elapsed_seconds"),
            "harness_exit_code": observed.get("exit_code"),
            "result_sha256": sha256_file(diagnostic_path),
            "seal_tree_sha256": seal["tree_sha256"],
            "runtime_schema": runtime_snapshot.get("schema_version"),
            "cleanup_complete": cleanup.get("status") == "completed",
            "cleanup_receipt_sha256": sha256_file(runtime.cleanup_receipt_path),
            "stage1_tree_sha256": canonical_stage1_identity["tree_sha256"],
            "stage1_executable_sha256": canonical_stage1_identity[
                "executable_sha256"
            ],
        }
    except Exception as exc:
        receipt = failed_sanity(
            f"{type(exc).__name__}: {exc}",
            task_id=task_id,
        )
        receipt["started_at"] = started_at
        receipt["finished_at"] = utc_now()
    try:
        if root.is_dir():
            atomic_write_json(root / "receipt.json", receipt)
    except Exception as exc:
        receipt = failed_sanity(
            "golden diagnostic receipt could not be persisted: "
            f"{type(exc).__name__}: {exc}",
            task_id=task_id,
        )
        receipt["started_at"] = started_at
        receipt["finished_at"] = utc_now()
    return receipt


def next_sanity_attempt(root: Path | str) -> Path:
    """Return a fresh, deterministic workflow-owned diagnostic attempt path."""

    parent = Path(root).expanduser().absolute()
    parent.mkdir(parents=True, exist_ok=True)
    for sequence in range(1, 10_000):
        candidate = parent / f"run-{sequence:03d}"
        if not candidate.exists():
            return candidate
    return parent / f"run-{uuid.uuid4().hex}"


__all__ = [
    "FAILED",
    "GOLDEN_SANITY_SCHEMA",
    "NOT_APPLICABLE",
    "PASSED",
    "failed_sanity",
    "next_sanity_attempt",
    "not_applicable_sanity",
    "run_golden_observer_sanity",
]
