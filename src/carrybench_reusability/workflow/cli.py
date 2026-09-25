#!/usr/bin/env python3
"""Parameterized Stage1-to-Stage2 reusability workflow."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .costs import cell_identity, cumulative_construction_cost, trajectory_cost_file
from .oracle import (
    evaluate_consumer,
    evaluate_stage1_executable_dependency,
    load_json,
    load_task_package,
    public_correctness_feedback,
    run_admission,
    task_runtime,
)
from .provenance import classify_coverage_expanded, collect_and_score, snapshot_stage1


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
PROJECT_ROOT = WORKSPACE_ROOT / "src" / "carrybench_reusability"
PROGRAMBENCH_ROOT = WORKSPACE_ROOT
EXCLUDED_COPY_PARTS = {
    ".agents", ".codex", ".git", ".hg", ".svn", "__pycache__",
}
EXCLUDED_COPY_FILES = {
    ".git-credentials", ".netrc", ".npmrc", ".programbench_eval_job.json",
    ".pypirc", "auth.json", "cookies.json", "credentials.json",
    "run_manifest.json", "secrets.json", "stage_manifest.json", "token.json",
}
EXCLUDED_COPY_SUFFIXES = {".key", ".p12", ".pem", ".pfx", ".ppk"}
MAX_SUBMISSIONS = 3
SYSTEM_PROMPT = """You are implementing a downstream consumer in an existing ProgramBench workspace.
Inspect and modify the current workspace directly. Implement the user requirement exactly and reuse the
existing Stage1 implementation and its public interfaces wherever practical. You may refactor, import,
or invoke the existing executable as a subprocess. Do not replace working Stage1 capabilities with a
parallel implementation. Run focused checks, then run compile.sh. The workspace root must contain the
original executable and the new executable named reuse-consumer. Do not merely describe a patch.
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def resolve(path: str | Path) -> Path:
    value = Path(path)
    return value if value.is_absolute() else WORKSPACE_ROOT / value


def write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dict(value), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def load_config(path: Path) -> dict[str, Any]:
    value = load_json(path)
    if value.get("schema_version") != "pb-reusability-run-config-v2":
        raise ValueError("unsupported reusability run config schema")
    return value


def copy_workspace(source: Path, destination: Path) -> None:
    source_root = source.resolve()

    def excluded(path: Path) -> bool:
        name = path.name
        if path.is_symlink():
            try:
                target = path.readlink()
                if target.is_absolute():
                    return True
                (path.parent / target).resolve().relative_to(source_root)
            except (OSError, RuntimeError, ValueError):
                return True
        return (
            name in EXCLUDED_COPY_PARTS
            or name in EXCLUDED_COPY_FILES
            or name == ".env"
            or name.startswith(".env.")
            or Path(name).suffix.lower() in EXCLUDED_COPY_SUFFIXES
        )

    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    for child in sorted(source.iterdir()):
        if excluded(child):
            continue
        target = destination / child.name
        if child.is_dir():
            shutil.copytree(
                child,
                target,
                symlinks=True,
                ignore=lambda directory, names: {
                    name for name in names if excluded(Path(directory) / name)
                },
            )
        elif child.is_file():
            try:
                shutil.copy2(child, target)
            except PermissionError:
                if child.name != "executable":
                    raise


def normalize_container_workspace(workspace: Path) -> None:
    for directory in [workspace, *[path for path in workspace.rglob("*") if path.is_dir()]]:
        try:
            directory.chmod(0o777)
        except PermissionError:
            if not os.access(directory, os.R_OK | os.X_OK):
                raise
    for path in (path for path in workspace.rglob("*") if path.is_file()):
        try:
            path.chmod(path.stat().st_mode | 0o666)
        except PermissionError:
            if not os.access(path, os.R_OK):
                raise


def _docker_build_stage1(workspace: Path, image: str) -> None:
    normalize_container_workspace(workspace)
    completed = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{workspace.resolve()}:/workspace:rw",
            "--entrypoint", "/bin/sh", image,
            "-lc", "cd /workspace; bash ./compile.sh && chmod a+rx ./executable",
        ],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if completed.returncode:
        raise RuntimeError(f"Stage1 cleanroom build failed: {(completed.stderr or completed.stdout)[-2000:]}")
    if not (workspace / "executable").is_file():
        raise RuntimeError("Stage1 cleanroom build produced no executable")


def _profile(config: Mapping[str, Any]) -> tuple[Any, dict[str, Any]]:
    sys.path.insert(0, str(PROGRAMBENCH_ROOT / "src"))
    from carrybench_stage1.model_config import load_profiles

    profiles = load_profiles()
    name = str(config["stage2_profile"])
    if name not in profiles:
        raise ValueError(f"unknown Stage2 profile: {name}")
    profile = profiles[name]
    if not profile.api_key:
        raise ValueError(f"Stage2 profile {name!r} has no resolved API key")
    return profile, {
        "profile": name,
        "resolved_model": profile.model,
        "api_base_sha256": hashlib.sha256(profile.api_base.encode()).hexdigest(),
        "model_class": profile.model_class or "default",
    }


def _docker_image_id(image: str) -> str:
    completed = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    image_id = completed.stdout.strip().lower()
    if completed.returncode or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise RuntimeError(
            f"could not resolve pinned cleanroom image ID for Stage1 authentication: {image}"
        )
    return image_id


def _stage1_reference(
    workspace: Path, image: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    sys.path.insert(0, str(WORKSPACE_ROOT / "src"))
    from carrybench_testability.workflow.stage1_reference import (
        Stage1Reference,
        docker_executable_sha256,
    )

    with Stage1Reference(
        workspace,
        executable_sha256_provider=lambda: docker_executable_sha256(
            workspace, _docker_image_id(image)
        ),
    ) as reference:
        identity = reference.identity.to_dict()
        identity.pop("canonical_path", None)
        return identity, reference.admission_receipt


def run_paths(config: Mapping[str, Any]) -> dict[str, Path]:
    root = resolve(config["run_root"])
    return {
        "root": root,
        "log_root": resolve(config["log_root"]),
        "manifest": root / "run_manifest.json",
        "preload": root / "stage2" / "preload",
        "stage_dir": root / "stage2" / "attempt",
        "workspace": root / "stage2" / "attempt" / "output" / "workspace",
        "snapshot": root / "stage1_snapshot",
        "admission": root / "evaluation" / "stage1_admission.json",
        "acceptance": root / "evaluation" / "consumer_acceptance.json",
        "dependency": root / "evaluation" / "stage1_dependency.json",
        "coverage": root / "evaluation" / "coverage",
        "score": root / "evaluation" / "score.json",
    }


def maximum_submissions(config: Mapping[str, Any]) -> int:
    value = config.get("max_submissions", MAX_SUBMISSIONS)
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_SUBMISSIONS:
        raise ValueError(f"max_submissions must be an integer between 1 and {MAX_SUBMISSIONS}")
    return value


def submission_paths(paths: Mapping[str, Path], submission: int) -> tuple[Path, Path]:
    if submission < 1:
        raise ValueError("submission index must be positive")
    if submission == 1:
        return paths["stage_dir"], paths["workspace"]
    stage_dir = paths["root"] / "stage2" / "corrections" / f"submission-{submission:02d}"
    return stage_dir, stage_dir / "output" / "workspace"


def record_submission_cost(
    paths: Mapping[str, Path], submission: int, *, cell: Mapping[str, Any] | None = None
) -> tuple[dict[str, Any], Path, Path]:
    """Persist one agent session's Testability-compatible token accounting."""
    stage_dir, _workspace = submission_paths(paths, submission)
    trajectory = stage_dir / "output" / "reusability.traj.json"
    cost = trajectory_cost_file(trajectory)
    cost["trajectory"] = str(trajectory)
    cost["submission"] = submission
    if isinstance(cell, Mapping) and cell.get("cell_id"):
        cost["cell_id"] = str(cell["cell_id"])
        cost["cell"] = dict(cell)
    else:
        cost["cell_binding_status"] = "unbound"
        cost["cell_binding_reason"] = "run manifest has no cell identity"
    artifact = (
        paths["root"] / "evaluation" / "submissions"
        / f"submission-{submission:02d}" / "agent_cost.json"
    )
    write_json(artifact, cost)
    return cost, artifact, trajectory


def _package(config: Mapping[str, Any]) -> tuple[Path, dict[str, Any], dict[str, Any], dict[str, Any], Path]:
    task_root = resolve(config["task_pack"])
    contract = load_task_package(task_root)
    suite = load_json(task_root / str(contract["golden_suite"]))
    admission = load_json(task_root / str(contract["admission_suite"]))
    fixtures = task_root / str(contract.get("fixtures", "private/fixtures"))
    if not fixtures.is_dir():
        raise FileNotFoundError(fixtures)
    return task_root, contract, suite, admission, fixtures


def task_package_manifest_sha256(task_root: Path) -> str:
    """Return the identity of the already-validated frozen task package."""
    return hashlib.sha256((task_root / "package_manifest.json").read_bytes()).hexdigest()


def assert_task_package_unchanged(task_root: Path, run_manifest: Mapping[str, Any]) -> None:
    """Reject package drift between prepare, Stage2 launch, and evaluation."""
    expected = run_manifest.get("task_package_manifest_sha256")
    if expected is None:
        # Legacy run manifests predate package pinning and remain inspectable.
        return
    actual = task_package_manifest_sha256(task_root)
    if actual != expected:
        raise RuntimeError(
            "frozen task package changed after prepare: "
            f"expected {expected}, observed {actual}"
        )


def prepare(config: Mapping[str, Any]) -> dict[str, Any]:
    task_root, contract, _suite, admission_suite, fixtures = _package(config)
    stage1 = resolve(config["stage1_artifact"])
    if not stage1.is_dir() or not (stage1 / "compile.sh").is_file():
        raise FileNotFoundError(f"Stage1 artifact is not a buildable workspace: {stage1}")
    paths = run_paths(config)
    paths["root"].mkdir(parents=True, exist_ok=True)
    paths["log_root"].mkdir(parents=True, exist_ok=True)
    image = str(config.get("task_image_cleanroom", contract["task_image_cleanroom"]))
    identity, external_admission = _stage1_reference(stage1, image)
    copy_workspace(stage1, paths["preload"])
    _docker_build_stage1(paths["preload"], image)
    runtime = contract.get("runtime", {})
    network = "host" if isinstance(runtime, Mapping) and runtime.get("service") == "static-http" else "none"
    with task_runtime(contract, fixtures) as context:
        behavioral = run_admission(
            paths["preload"] / "executable",
            admission_suite,
            context,
            image=image,
            workspace=paths["preload"],
            scratch_root=paths["root"] / ".scratch",
            network=network,
        )
    if not behavioral["admission_pass"]:
        write_json(paths["admission"], behavioral)
        raise RuntimeError("Stage1 artifact failed the frozen task admission suite")

    snapshot_stage1(stage1, paths["snapshot"])
    input_dir = paths["stage_dir"] / "input"
    output_dir = paths["stage_dir"] / "output"
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    (input_dir / "system_prompt.txt").write_text(SYSTEM_PROMPT, encoding="utf-8")
    shutil.copy2(task_root / str(contract["public_requirement"]), input_dir / "prompt.txt")
    receipt = {
        "schema_version": "pb-reusability-admission-v2",
        "task_id": contract["task_id"],
        "stage1_identity": identity,
        "external_data_admission": external_admission,
        "behavior_admission": behavioral,
    }
    write_json(paths["admission"], receipt)
    stage2_identity = _profile(config)[1]
    package_manifest_sha256 = task_package_manifest_sha256(task_root)
    run_label = str(config.get("run_label", Path(str(config["run_root"])).name))
    cell = cell_identity(
        experiment_id=str(config["experiment_id"]),
        task_id=str(contract["task_id"]),
        instance_id=str(contract["instance_id"]),
        task_package_manifest_sha256=package_manifest_sha256,
        stage1_identity=identity,
        stage2_identity=stage2_identity,
        run_label=run_label,
    )
    manifest = {
        "schema_version": "pb-reusability-run-v3",
        "experiment_id": config["experiment_id"],
        "task_id": contract["task_id"],
        "instance_id": contract["instance_id"],
        "status": "prepared",
        "created_at": utc_now(),
        "stage1_artifact": str(stage1),
        "stage1_identity": identity,
        "stage2_identity": stage2_identity,
        "task_pack": str(task_root),
        "task_package_manifest_sha256": package_manifest_sha256,
        "cell_id": cell["cell_id"],
        "cell": cell,
    }
    write_json(paths["manifest"], manifest)
    return manifest


def _correction_prompt(requirement: str, feedback: Mapping[str, Any]) -> str:
    return (
        requirement.rstrip()
        + "\n\n## Correctness feedback from the previous submission\n\n"
        + "The previous workspace is preloaded. Modify it in place; do not restart the implementation.\n"
        + "The evaluator reports only behavioral categories and requirement-level guidance:\n\n"
        + "```json\n"
        + json.dumps(dict(feedback), ensure_ascii=False, indent=2)
        + "\n```\n"
    )


def run_agent(
    config: Mapping[str, Any],
    *,
    submission: int = 1,
    preload: Path | None = None,
    feedback: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    task_root, contract, _suite, _admission, _fixtures = _package(config)
    _profile(config)
    paths = run_paths(config)
    if not paths["manifest"].is_file():
        raise RuntimeError("run prepare before run-agent")
    manifest = load_json(paths["manifest"])
    assert_task_package_unchanged(task_root, manifest)
    stage_dir, workspace = submission_paths(paths, submission)
    if workspace.exists():
        raise FileExistsError(f"Stage2 output already exists: {workspace}")
    if submission == 1:
        if preload is not None or feedback is not None:
            raise ValueError("the first submission cannot have correction feedback")
        preload = paths["preload"]
    else:
        if preload is None or not preload.is_dir():
            raise FileNotFoundError("a correction submission needs the previous workspace as preload")
        if feedback is None:
            raise ValueError("a correction submission needs public correctness feedback")
        input_dir = stage_dir / "input"
        (stage_dir / "output").mkdir(parents=True, exist_ok=True)
        input_dir.mkdir(parents=True, exist_ok=True)
        (input_dir / "system_prompt.txt").write_text(SYSTEM_PROMPT, encoding="utf-8")
        requirement = (task_root / str(contract["public_requirement"])).read_text(encoding="utf-8")
        (input_dir / "prompt.txt").write_text(
            _correction_prompt(requirement, feedback), encoding="utf-8"
        )
        write_json(input_dir / "correctness_feedback.json", feedback)
    image = str(config.get("task_image_cleanroom", contract["task_image_cleanroom"]))
    limits = config.get("stage2_limits", {})
    env_updates = {
        "PB_STAGE": "reusability",
        "PB_INSTANCE_ID": str(contract["instance_id"]),
        "PB_TASK_IMAGE": image,
        "PB_STAGE_DIR": str(stage_dir),
        "PB_SYSTEM_PROMPT_FILE": str(stage_dir / "input" / "system_prompt.txt"),
        "PB_PROMPT_FILE": str(stage_dir / "input" / "prompt.txt"),
        "PB_OUTPUT_DIR": str(stage_dir / "output"),
        "PB_WORKSPACE_OUT": str(workspace),
        "PB_DESIGN_BUNDLE_OUT": str(stage_dir / "output" / "unused_design_bundle"),
        "PB_PRELOAD_DIR": str(preload),
        "PROGRAMBENCH_AGENT_STEP_LIMIT": str(limits.get("step_limit", 80)),
        "PROGRAMBENCH_MODEL_REQUEST_TIMEOUT": str(limits.get("model_request_timeout_seconds", 600)),
        "PROGRAMBENCH_AGENT_NONINTERACTIVE": "1",
    }
    write_json(stage_dir / "runner_env.json", env_updates)
    before = dict(os.environ)
    try:
        os.environ.update(env_updates)
        sys.path.insert(0, str(PROGRAMBENCH_ROOT / "src"))
        from minisweagent.exceptions import LimitsExceeded
        from carrybench_stage1.agent.stage import run_stage

        try:
            run_stage(str(config["stage2_profile"]))
        except LimitsExceeded:
            if not workspace.is_dir():
                raise
            manifest["agent_limit_reached"] = True
    finally:
        os.environ.clear()
        os.environ.update(before)
    if not workspace.is_dir():
        raise RuntimeError("Stage2 agent did not produce a workspace")
    agent_cost, cost_artifact, trajectory = record_submission_cost(
        paths, submission, cell=manifest.get("cell")
    )
    history = list(manifest.get("submissions", []))
    history.append({
        "submission": submission,
        "status": "agent_completed",
        "workspace": str(workspace),
        "completed_at": utc_now(),
        "agent_cost": agent_cost,
        "cost_artifact": str(cost_artifact),
        "trajectory": str(trajectory),
    })
    manifest.update({
        "status": "agent_completed",
        "agent_completed_at": utc_now(),
        "active_workspace": str(workspace),
        "submissions": history,
    })
    write_json(paths["manifest"], manifest)
    return manifest


def _docker_build(workspace: Path, image: str) -> None:
    normalize_container_workspace(workspace)
    completed = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{workspace.resolve()}:/workspace:rw",
            "--entrypoint", "/bin/sh", image, "-lc",
            "cd /workspace; bash ./compile.sh && chmod a+rx ./executable ./reuse-consumer",
        ],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if completed.returncode:
        raise RuntimeError(f"final build failed: {(completed.stderr or completed.stdout)[-2000:]}")
    for name in ("executable", "reuse-consumer"):
        path = workspace / name
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError(f"build did not produce executable {name}")


def _build_failure_acceptance(suite: Mapping[str, Any], error: Exception) -> dict[str, Any]:
    total = len(suite.get("cases", []))
    message = str(error)[-1600:]
    return {
        "consumer_acceptance_pass": False,
        "consumer_acceptance_cases_passed": 0,
        "consumer_acceptance_cases_total": total,
        "consumer_acceptance_rate": 0.0,
        "cases": [{
            "case_id": "",
            "passed": False,
            "failure_kind": "build_failed",
            "detail": message,
            "returncode": None,
            "stderr_tail": "",
            "public_feedback": (
                "The clean build failed before behavioral checks. Fix compile.sh and ensure it "
                f"produces executable and reuse-consumer. Build diagnostic: {message}"
            ),
        }],
    }


def evaluate_correctness(
    config: Mapping[str, Any], workspace: Path, *, submission: int
) -> dict[str, Any]:
    task_root, contract, suite, _admission, fixtures = _package(config)
    paths = run_paths(config)
    if not paths["manifest"].is_file():
        raise RuntimeError("run prepare before evaluation")
    assert_task_package_unchanged(task_root, load_json(paths["manifest"]))
    if not workspace.is_dir():
        raise RuntimeError("run Stage2 agent before evaluation")
    image = str(config.get("task_image_cleanroom", contract["task_image_cleanroom"]))
    try:
        _docker_build(workspace, image)
    except RuntimeError as exc:
        acceptance = _build_failure_acceptance(suite, exc)
    else:
        runtime = contract.get("runtime", {})
        network = "host" if isinstance(runtime, Mapping) and runtime.get("service") == "static-http" else "none"
        with task_runtime(contract, fixtures) as context:
            acceptance = evaluate_consumer(
                workspace / "reuse-consumer",
                suite,
                context,
                timeout_seconds=int(contract.get("case_timeout_seconds", 90)),
                image=image,
                workspace=workspace,
                fixtures=fixtures,
                network=network,
            )
    submission_root = paths["root"] / "evaluation" / "submissions" / f"submission-{submission:02d}"
    write_json(submission_root / "consumer_acceptance.json", acceptance)
    return acceptance


def correctness_process(
    config: Mapping[str, Any],
    acceptance: Mapping[str, Any],
    submission_records: list[dict[str, Any]],
) -> dict[str, Any]:
    limit = maximum_submissions(config)
    used = len(submission_records)
    passed = bool(acceptance["consumer_acceptance_pass"])
    return {
        "maximum_submissions": limit,
        "submissions_used": used,
        "feedback_rounds_used": max(0, used - 1),
        "first_correct_submission": used if passed else None,
        "submission_budget_exhausted": bool(not passed and used >= limit),
        "submissions": submission_records,
    }


def _finalize_evaluation(
    config: Mapping[str, Any],
    workspace: Path,
    acceptance: Mapping[str, Any],
    submission_records: list[dict[str, Any]],
) -> dict[str, Any]:
    task_root, contract, suite, _admission, fixtures = _package(config)
    paths = run_paths(config)
    assert_task_package_unchanged(task_root, load_json(paths["manifest"]))
    image = str(config.get("task_image_cleanroom", contract["task_image_cleanroom"]))
    runtime = contract.get("runtime", {})
    network = "host" if isinstance(runtime, Mapping) and runtime.get("service") == "static-http" else "none"
    write_json(paths["acceptance"], acceptance)
    with task_runtime(contract, fixtures) as context:
        coverage: dict[str, Any]
        dependency: dict[str, Any]
        if acceptance["consumer_acceptance_pass"]:
            dependency = evaluate_stage1_executable_dependency(
                workspace,
                suite,
                context,
                timeout_seconds=int(contract.get("case_timeout_seconds", 90)),
                image=image,
                fixtures=fixtures,
                network=network,
            )
            coverage = collect_and_score(
                final_workspace=workspace,
                stage1_snapshot=paths["snapshot"] / "source",
                suite=suite,
                fixtures=fixtures,
                output=paths["coverage"],
                image=image,
                trace_hook=PROJECT_ROOT / "workflow" / "runtime_assets",
                context=context,
                network=network,
            )
            coverage_policy = str(
                config.get("coverage_policy")
                or contract.get("scoring", {}).get("coverage_policy", "")
            )
            if coverage_policy == "logical-expanded-v1":
                expanded = classify_coverage_expanded(
                    paths["snapshot"] / "source",
                    workspace,
                    coverage.get("executed_lines", {}),
                )
                # Keep collector evidence and the physical executed-line map
                # alongside the explicitly selected logical-unit score.
                expanded["executed_lines"] = coverage.get("executed_lines", {})
                expanded["languages"] = coverage.get("languages", [])
                expanded["collector_admission"] = coverage.get(
                    "collector_admission"
                )
                expanded["coverage_policy"] = coverage_policy
                coverage = expanded
        else:
            dependency = {
                "schema_version": "pb-reusability-stage1-dependency-v1",
                "dependency_observed_for_all_valid_cases": None,
                "reason": "correctness_not_qualified",
            }
            coverage = {
                "effective_covered_statement_count": 0,
                "provenance_mapping_confidence": None,
                "counts": None,
                "direct_reuse_share": None,
                "adapted_reuse_share": None,
                "new_code_share": None,
                "source_reuse_share": None,
                "executed_source_intersection_share": None,
                "reason": "correctness_not_qualified",
            }
    write_json(paths["dependency"], dependency)

    minimum = int(contract.get("scoring", {}).get("minimum_effective_covered_statements", 1))
    minimum_confidence = float(
        contract.get("scoring", {}).get("provenance_mapping_confidence_threshold", 0.9)
    )
    require_dependency = bool(
        contract.get("scoring", {}).get("require_stage1_executable_dependency", True)
    )
    qualified = bool(
        acceptance["consumer_acceptance_pass"]
        and coverage.get("effective_covered_statement_count", 0) >= minimum
        and coverage.get("provenance_mapping_confidence", 0) >= minimum_confidence
        and (
            not require_dependency
            or dependency.get("dependency_observed_for_all_valid_cases") is True
        )
    )
    if acceptance["consumer_acceptance_pass"] and not qualified:
        for field in (
            "direct_reuse_share",
            "adapted_reuse_share",
            "new_code_share",
            "source_reuse_share",
            "executed_source_intersection_share",
        ):
            coverage[field] = None
    if "covered_lines" in coverage or "executed_lines" in coverage:
        write_json(paths["coverage"] / "score_details.json", coverage)
    process = correctness_process(config, acceptance, submission_records)
    manifest = load_json(paths["manifest"])
    cell = manifest.get("cell")
    if not isinstance(cell, Mapping) or not cell.get("cell_id"):
        raise RuntimeError(
            "run manifest has no cell identity; prepare with the current workflow before evaluation"
        )
    construction_cost = cumulative_construction_cost(
        [
            record["agent_cost"]
            for record in submission_records
            if isinstance(record.get("agent_cost"), Mapping)
        ],
        correctness_passed=bool(acceptance["consumer_acceptance_pass"]),
        submission_budget_exhausted=bool(process["submission_budget_exhausted"]),
        cell=cell,
    )
    score = {
        "schema_version": "pb-reusability-score-v6",
        "experiment_id": config["experiment_id"],
        "task_id": contract["task_id"],
        "cell_id": manifest.get("cell_id"),
        "cell": cell,
        "correctness_qualified": acceptance["consumer_acceptance_pass"],
        "reuse_qualified": qualified,
        "correctness_process": process,
        "construction_cost": construction_cost,
        "consumer": {key: value for key, value in acceptance.items() if key != "cases"},
        "stage1_dependency": {
            key: value for key, value in dependency.items() if key != "cases"
        },
        "reuse_qualification_policy": {
            "minimum_effective_covered_source_lines": minimum,
            "minimum_provenance_mapping_confidence": minimum_confidence,
            "require_stage1_executable_dependency": require_dependency,
        },
        "reusability": {
            key: value for key, value in coverage.items()
            if key not in {"covered_lines", "executed_lines"}
        },
        "artifacts": {
            "acceptance": str(paths["acceptance"]),
            "stage1_dependency": str(paths["dependency"]),
            "coverage": str(paths["coverage"]),
            "workspace": str(workspace),
        },
    }
    write_json(paths["score"], score)
    manifest.update({
        "status": "evaluated",
        "evaluated_at": utc_now(),
        "score": str(paths["score"]),
        "active_workspace": str(workspace),
        "construction_cost": construction_cost,
    })
    write_json(paths["manifest"], manifest)
    return score


def evaluate(config: Mapping[str, Any]) -> dict[str, Any]:
    paths = run_paths(config)
    if not paths["manifest"].is_file():
        raise RuntimeError("run prepare before evaluation")
    manifest = load_json(paths["manifest"])
    workspace = Path(str(manifest.get("active_workspace", paths["workspace"])))
    submissions = list(manifest.get("submissions", []))
    submission = int(submissions[-1]["submission"]) if submissions else 1
    acceptance = evaluate_correctness(config, workspace, submission=submission)
    agent_cost, cost_artifact, trajectory = record_submission_cost(
        paths, submission, cell=manifest.get("cell")
    )
    records = [{
        "submission": submission,
        "workspace": str(workspace),
        "correctness_passed": bool(acceptance["consumer_acceptance_pass"]),
        "acceptance": str(
            paths["root"] / "evaluation" / "submissions"
            / f"submission-{submission:02d}" / "consumer_acceptance.json"
        ),
        "agent_cost": agent_cost,
        "cost_artifact": str(cost_artifact),
        "trajectory": str(trajectory),
    }]
    return _finalize_evaluation(config, workspace, acceptance, records)


def run_after_prepare(config: Mapping[str, Any]) -> dict[str, Any]:
    paths = run_paths(config)
    limit = maximum_submissions(config)
    previous_workspace: Path | None = None
    feedback: dict[str, Any] | None = None
    records: list[dict[str, Any]] = []
    final_workspace: Path | None = None
    final_acceptance: dict[str, Any] | None = None
    for submission in range(1, limit + 1):
        agent_manifest = run_agent(
            config,
            submission=submission,
            preload=previous_workspace,
            feedback=feedback,
        )
        agent_history = list(agent_manifest.get("submissions", []))
        agent_record = agent_history[-1] if agent_history else {}
        _stage_dir, workspace = submission_paths(paths, submission)
        acceptance = evaluate_correctness(config, workspace, submission=submission)
        feedback = public_correctness_feedback(
            acceptance,
            submission=submission,
            maximum_submissions=limit,
        )
        submission_root = (
            paths["root"] / "evaluation" / "submissions" / f"submission-{submission:02d}"
        )
        if not acceptance["consumer_acceptance_pass"]:
            write_json(submission_root / "public_feedback.json", feedback)
        records.append({
            "submission": submission,
            "workspace": str(workspace),
            "correctness_passed": bool(acceptance["consumer_acceptance_pass"]),
            "acceptance": str(submission_root / "consumer_acceptance.json"),
            "feedback": (
                str(submission_root / "public_feedback.json")
                if not acceptance["consumer_acceptance_pass"] else None
            ),
            "agent_cost": agent_record.get("agent_cost"),
            "cost_artifact": agent_record.get("cost_artifact"),
            "trajectory": agent_record.get("trajectory"),
        })
        manifest = load_json(paths["manifest"])
        history = list(manifest.get("submissions", []))
        if history and int(history[-1].get("submission", 0)) == submission:
            history[-1].update({
                "status": (
                    "correctness_passed"
                    if acceptance["consumer_acceptance_pass"] else "correctness_failed"
                ),
                "acceptance": str(submission_root / "consumer_acceptance.json"),
                "feedback": (
                    str(submission_root / "public_feedback.json")
                    if not acceptance["consumer_acceptance_pass"] else None
                ),
            })
            manifest["submissions"] = history
            manifest["status"] = history[-1]["status"]
            write_json(paths["manifest"], manifest)
        final_workspace = workspace
        final_acceptance = acceptance
        if acceptance["consumer_acceptance_pass"]:
            break
        previous_workspace = workspace
    if final_workspace is None or final_acceptance is None:
        raise RuntimeError("submission loop produced no candidate workspace")
    return _finalize_evaluation(
        config, final_workspace, final_acceptance, records
    )


def run(config: Mapping[str, Any]) -> dict[str, Any]:
    prepare(config)
    return run_after_prepare(config)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("prepare", "run-agent", "evaluate", "run"):
        subparsers.add_parser(name)
    args = parser.parse_args()
    config = load_config(args.config.resolve())
    result = globals()[args.command.replace("-", "_")](config)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
