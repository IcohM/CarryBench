"""Native coverage adapters shared by the reusability provenance workflow."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any, Mapping, Sequence

from carrybench_testability.workflow.coverage_collectors import probe_adapter_in_image
from carrybench_testability.workflow.native_c_coverage import (
    CNativeCoverageBuild,
    CNativeCoverageError,
    merge_gcov_reports,
    pair_gcno_gcda,
    prepare_c_coverage_build,
)

from .oracle import RuntimeContext, consumer_input


class NativeCoverageError(RuntimeError):
    """A native collector cannot produce an auditable executed-line map."""


def docker_image_id(image: str) -> str:
    completed = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    value = completed.stdout.strip()
    if completed.returncode or not value.startswith("sha256:") or len(value) != 71:
        raise NativeCoverageError(f"coverage requires a pinned local image ID: {image}")
    return value


def admit_collectors(image: str, languages: Sequence[str]) -> dict[str, Any]:
    """Probe every selected adapter in one immutable task image."""
    image_id = docker_image_id(image)
    receipts: dict[str, Any] = {}
    for language in languages:
        receipt = probe_adapter_in_image(image_id, language)
        receipts[language] = receipt
        if receipt.get("available") is not True:
            reason = receipt.get("reason") or receipt.get("status") or "unavailable"
            raise NativeCoverageError(
                f"{language} coverage adapter is unavailable: {reason}"
            )
    return {
        "schema_version": "pb-reusability-collector-admission-v1",
        "task_image_id": image_id,
        "languages": list(languages),
        "collectors": receipts,
    }


def _rust_tools(admission: Mapping[str, Any]) -> tuple[str, str, str]:
    receipt = admission.get("collectors", {}).get("rust", {})
    details = receipt.get("details") if isinstance(receipt, Mapping) else None
    if not isinstance(details, Mapping):
        raise NativeCoverageError("Rust collector admission has no toolchain pair")
    image_id = details.get("tools_image_id")
    tools = details.get("tools")
    if not isinstance(image_id, str) or not isinstance(tools, Mapping):
        raise NativeCoverageError("Rust collector admission is incomplete")
    profdata = tools.get("llvm_profdata")
    cov = tools.get("llvm_cov")
    if not isinstance(profdata, Mapping) or not isinstance(cov, Mapping):
        raise NativeCoverageError("Rust collector admission has no LLVM tools")
    profdata_path = profdata.get("path")
    cov_path = cov.get("path")
    if not isinstance(profdata_path, str) or not isinstance(cov_path, str):
        raise NativeCoverageError("Rust collector admission has invalid LLVM paths")
    return image_id, profdata_path, cov_path


def _run_rust_tool(
    *,
    image_id: str,
    tool: str,
    workspace: Path,
    profiles: Path,
    output: Path,
    arguments: Sequence[str],
) -> subprocess.CompletedProcess[str]:
    argv = [
        "docker", "run", "--rm", "--pull=never", "--network", "none",
        "--read-only", "--cap-drop=ALL", "--pids-limit=32", "--memory=512m",
        "--cpus=0.5", "--user", f"{os.getuid()}:{os.getgid()}",
        "--mount", f"type=bind,src={workspace.resolve()},dst=/workspace,readonly",
        "--mount", f"type=bind,src={profiles.resolve()},dst=/profiles,readonly",
        "--mount", f"type=bind,src={output.resolve()},dst=/out",
        "--entrypoint", tool, image_id, *arguments,
    ]
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=180, check=False,
    )


def _parse_rust_report(
    report: Mapping[str, Any], workspace: Path
) -> dict[str, set[int]]:
    result: dict[str, set[int]] = {}
    data_items = report.get("data", [])
    if not isinstance(data_items, list):
        raise NativeCoverageError("Rust llvm-cov export has no data array")
    for data in data_items:
        if not isinstance(data, Mapping):
            continue
        raw_files = data.get("files", [])
        if not isinstance(raw_files, list):
            continue
        for raw_file in raw_files:
            if not isinstance(raw_file, Mapping):
                continue
            filename = str(raw_file.get("filename", ""))
            if not filename.startswith("/workspace/"):
                continue
            relative = filename.removeprefix("/workspace/")
            source = workspace / relative
            if not source.is_file() or source.suffix.lower() != ".rs":
                continue
            segments = raw_file.get("segments", [])
            if not isinstance(segments, list):
                continue
            for segment in segments:
                if not isinstance(segment, list) or len(segment) < 3:
                    continue
                line, count = segment[0], segment[2]
                if (
                    isinstance(line, int) and not isinstance(line, bool)
                    and isinstance(count, int) and not isinstance(count, bool)
                    and line > 0 and count > 0
                ):
                    result.setdefault(relative, set()).add(line)
    return result


def _rust_coverage_objects(workspace: Path) -> list[str]:
    """Return only entrypoints that contain LLVM coverage instrumentation."""
    result = []
    markers = (b"__llvm_covmap", b"__llvm_prf_cnts", b"__llvm_prf_data")
    for name in ("reuse-consumer", "executable"):
        path = workspace / name
        try:
            payload = path.read_bytes()
        except OSError:
            continue
        if payload.startswith(b"\x7fELF") and all(marker in payload for marker in markers):
            result.append(f"/workspace/{name}")
    return result


def export_rust_lines(
    *,
    raw_dir: Path,
    workspace: Path,
    output: Path,
    admission: Mapping[str, Any],
) -> dict[str, set[int]]:
    profiles = sorted(raw_dir.glob("*.profraw"))
    if not profiles:
        return {}
    output.mkdir(parents=True, exist_ok=True)
    output.chmod(0o777)
    image_id, profdata, cov = _rust_tools(admission)
    merge = _run_rust_tool(
        image_id=image_id,
        tool=profdata,
        workspace=workspace,
        profiles=raw_dir,
        output=output,
        arguments=[
            "merge", "-sparse",
            *(f"/profiles/{item.name}" for item in profiles),
            "-o", "/out/coverage.profdata",
        ],
    )
    if merge.returncode:
        raise NativeCoverageError(
            f"Rust llvm-profdata failed: {merge.stderr[-1000:]}"
        )
    objects = _rust_coverage_objects(workspace)
    if not objects:
        raise NativeCoverageError(
            "Rust profiles exist but neither executable entrypoint contains "
            "LLVM coverage instrumentation"
        )
    object_arguments = [objects[0]]
    for item in objects[1:]:
        object_arguments.extend(("--object", item))
    export = _run_rust_tool(
        image_id=image_id,
        tool=cov,
        workspace=workspace,
        profiles=raw_dir,
        output=output,
        arguments=[
            "export", "--format=text", "--instr-profile=/out/coverage.profdata",
            *object_arguments,
        ],
    )
    if export.returncode:
        raise NativeCoverageError(f"Rust llvm-cov failed: {export.stderr[-1000:]}")
    try:
        report = json.loads(export.stdout)
    except json.JSONDecodeError as exc:
        raise NativeCoverageError("Rust llvm-cov export was not valid JSON") from exc
    (output / "coverage.json").write_text(export.stdout, encoding="utf-8")
    return _parse_rust_report(report, workspace)


def _run_c_candidate(
    *,
    build: CNativeCoverageBuild,
    profile_dir: Path,
    fixtures: Path,
    input_text: str,
    network: str,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    owner = build.workspace.stat()
    argv = [
        "docker", "run", "--rm", "-i", "--pull=never", "--network", network,
        "--cap-drop=ALL", "--pids-limit=128", "--memory=1g", "--cpus=1",
        "--user", f"{owner.st_uid}:{owner.st_gid}",
        "--mount", f"type=bind,src={build.workspace.resolve()},dst=/workspace",
        "--mount", f"type=bind,src={fixtures.resolve()},dst=/fixtures,readonly",
        "--mount", f"type=bind,src={profile_dir.resolve()},dst=/pb_coverage",
        "--env", "GCOV_PREFIX=/pb_coverage", "--env", "GCOV_PREFIX_STRIP=1",
        "--workdir", "/workspace", "--entrypoint", "/bin/sh",
        build.image_id, "-lc", "umask 000; exec ./reuse-consumer",
    ]
    return subprocess.run(
        argv, input=input_text, capture_output=True, text=True,
        timeout=timeout, check=False,
    )


def _read_gcov_json(path: Path, maximum_bytes: int = 128 * 1024 * 1024) -> Mapping[str, Any]:
    try:
        with gzip.open(path, "rb") as handle:
            payload = handle.read(maximum_bytes + 1)
    except (OSError, EOFError) as exc:
        raise NativeCoverageError("gcov output is not a valid gzip JSON file") from exc
    if len(payload) > maximum_bytes:
        raise NativeCoverageError("gcov JSON exceeds the configured byte bound")
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NativeCoverageError("gcov output is not valid JSON") from exc
    if not isinstance(value, Mapping):
        raise NativeCoverageError("gcov JSON root is not an object")
    return value


def _finalize_c_lines(
    *, build: CNativeCoverageBuild, raw_dir: Path, output: Path
) -> dict[str, set[int]]:
    gcda_files = tuple(sorted(raw_dir.rglob("*.gcda")))
    pairs = pair_gcno_gcda(
        build.gcno_files,
        gcda_files,
        workspace=build.workspace,
        raw_profile_dir=raw_dir,
    )
    reports: list[Mapping[str, Any]] = []
    output.mkdir(parents=True, exist_ok=True)
    for index, gcno in enumerate(build.gcno_files):
        unit = output / f"unit-{index:05d}"
        unit.mkdir(mode=0o700)
        shutil.copyfile(gcno, unit / "unit.gcno")
        gcda = pairs.get(gcno)
        if gcda is not None:
            shutil.copyfile(gcda, unit / "unit.gcda")
        completed = subprocess.run(
            [
                "docker", "run", "--rm", "--pull=never", "--network", "none",
                "--read-only", "--cap-drop=ALL", "--pids-limit=32", "--memory=1g",
                "--cpus=0.5", "--user", f"{os.getuid()}:{os.getgid()}",
                "--mount", f"type=bind,src={build.workspace.resolve()},dst=/work,readonly",
                "--mount", f"type=bind,src={unit.resolve()},dst=/pb_finalize",
                "--workdir", "/pb_finalize", "--entrypoint", "gcov", build.image_id,
                "--json-format", "--branch-probabilities", "--branch-counts",
                "/pb_finalize/unit.gcno",
            ],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=60, check=False,
        )
        if completed.returncode:
            raise NativeCoverageError(f"gcov finalize failed: {completed.stderr[-1000:]}")
        outputs = sorted(unit.glob("*.gcov.json.gz"))
        if not outputs:
            raise NativeCoverageError("gcov produced no JSON output")
        reports.extend(_read_gcov_json(path) for path in outputs)
    try:
        merged = merge_gcov_reports(
            reports,
            build.source_manifest,
            allow_branch_topology_variance=True,
        )
    except CNativeCoverageError as exc:
        raise NativeCoverageError(f"gcov canonical merge failed ({exc.code}): {exc}") from exc
    (output / "coverage.json").write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    result: dict[str, set[int]] = {}
    for raw_file in merged.get("files", []):
        if not isinstance(raw_file, Mapping):
            continue
        relative = raw_file.get("file")
        if not isinstance(relative, str):
            continue
        for raw_line in raw_file.get("lines", []):
            if not isinstance(raw_line, Mapping):
                continue
            line, count = raw_line.get("line_number"), raw_line.get("count")
            if (
                isinstance(line, int) and not isinstance(line, bool)
                and isinstance(count, int) and not isinstance(count, bool)
                and line > 0 and count > 0
            ):
                result.setdefault(relative, set()).add(line)
    return result


def collect_c_process_tree_lines(
    *,
    workspace: Path,
    suite: Mapping[str, Any],
    fixtures: Path,
    context: RuntimeContext,
    output: Path,
    admission: Mapping[str, Any],
    network: str,
    timeout: int = 180,
) -> dict[str, set[int]]:
    """Collect startup-subtracted C/C++ lines with the testability facade."""
    image_id = admission.get("task_image_id")
    if not isinstance(image_id, str):
        raise NativeCoverageError("C collector admission has no task image ID")
    output.mkdir(parents=True, exist_ok=True)
    scratch = output / "builds"
    try:
        with prepare_c_coverage_build(
            workspace, image_id, scratch_parent=scratch, timeout_seconds=600
        ) as build:
            def ensure_candidate_modes() -> None:
                try:
                    for name in ("executable", "reuse-consumer"):
                        binary = build.workspace / name
                        binary.chmod(
                            binary.stat().st_mode
                            | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
                        )
                except OSError as exc:
                    raise NativeCoverageError(
                        "instrumented C build did not produce both executable binaries"
                    ) from exc

            phase_lines: dict[str, dict[str, set[int]]] = {}
            for phase in ("startup", "workload"):
                raw_dir = output / phase / "c"
                raw_dir.mkdir(parents=True, exist_ok=True)
                raw_dir.chmod(0o777)
                ensure_candidate_modes()
                if phase == "startup":
                    case = next(item for item in suite["cases"] if "invalid_raw" in item)
                    completed = _run_c_candidate(
                        build=build, profile_dir=raw_dir, fixtures=fixtures,
                        input_text=consumer_input(case, context, container=True),
                        network=network, timeout=timeout,
                    )
                    if completed.returncode in {126, 127}:
                        raise NativeCoverageError(
                            f"instrumented C startup failed to execute: {completed.stderr[:700]}"
                        )
                    if completed.returncode == 0:
                        raise NativeCoverageError("C startup control was unexpectedly accepted")
                else:
                    for case in suite["cases"]:
                        if "expected" not in case:
                            continue
                        ensure_candidate_modes()
                        completed = _run_c_candidate(
                            build=build, profile_dir=raw_dir, fixtures=fixtures,
                            input_text=consumer_input(case, context, container=True),
                            network=network, timeout=timeout,
                        )
                        if completed.returncode:
                            raise NativeCoverageError(
                                f"instrumented C consumer failed for {case['id']}: "
                                f"{completed.stderr[:700]}"
                            )
                phase_lines[phase] = _finalize_c_lines(
                    build=build,
                    raw_dir=raw_dir,
                    output=output / f"{phase}-c",
                )
    except CNativeCoverageError as exc:
        raise NativeCoverageError(f"C coverage failed ({exc.code}): {exc}") from exc
    startup = phase_lines.get("startup", {})
    workload = phase_lines.get("workload", {})
    return {
        path: lines - startup.get(path, set())
        for path, lines in workload.items()
        if lines - startup.get(path, set())
    }


__all__ = [
    "NativeCoverageError",
    "admit_collectors",
    "collect_c_process_tree_lines",
    "docker_image_id",
    "export_rust_lines",
]
