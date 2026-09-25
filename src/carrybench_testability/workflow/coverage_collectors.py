"""Trusted native-tool capabilities for coverage-only measurement.

The Stage2 harness never invokes these commands and never receives the raw
profile directory. Every native runtime remains fail-closed until its pinned
tool probe and real Stage1 preflight have both succeeded.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .coverage_adapters import (
    CoverageParseError,
    build_coverage_artifact,
    get_adapter_capability,
    parse_gcov_json,
    parse_go_coverprofile,
    parse_llvm_cov_json,
    parse_python_coverage_json,
    parse_python_trace_json,
)


COLLECTOR_PLAN_SCHEMA = "pb-testability-coverage-collector-plan-v1"
PROBE_SCHEMA = "pb-testability-coverage-tool-probe-v1"
RUNTIME_ENABLED = "enabled"
RUNTIME_PLAN_ONLY = "plan_only"


@dataclass(frozen=True, slots=True)
class NativeCommand:
    """One argv-safe trusted command; no shell interpolation is implied."""

    argv: tuple[str, ...]
    cwd: str
    env: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "argv": list(self.argv),
            "cwd": self.cwd,
            "env": dict(self.env),
        }


@dataclass(frozen=True, slots=True)
class CoverageCollectorPlan:
    """Language-specific build, runtime injection, and report plan."""

    language: str
    adapter: str
    runtime_status: str
    requires_temporary_build_copy: bool
    build: tuple[NativeCommand, ...]
    candidate_argv_prefix: tuple[str, ...]
    candidate_env: tuple[tuple[str, str], ...]
    finalize: tuple[NativeCommand, ...]
    native_report: str
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": COLLECTOR_PLAN_SCHEMA,
            "language": self.language,
            "adapter": self.adapter,
            "runtime_status": self.runtime_status,
            "requires_temporary_build_copy": self.requires_temporary_build_copy,
            "build": [command.to_dict() for command in self.build],
            "candidate_argv_prefix": list(self.candidate_argv_prefix),
            "candidate_env": dict(self.candidate_env),
            "finalize": [command.to_dict() for command in self.finalize],
            "native_report": self.native_report,
            "notes": list(self.notes),
        }


def collector_plan(language: str) -> CoverageCollectorPlan:
    """Return the frozen runtime capability for one supported language."""

    capability = get_adapter_capability(language)
    if capability.language == "python":
        return CoverageCollectorPlan(
            language="python",
            adapter=capability.adapter,
            runtime_status=RUNTIME_ENABLED,
            requires_temporary_build_copy=False,
            build=(),
            candidate_argv_prefix=("/workspace/executable",),
            candidate_env=(("PB_COVERAGE_OUTPUT_ROOT", "/pb_coverage"),),
            finalize=(),
            native_report="/pb_coverage/raw/trace-*.json",
            notes=(
                "the trusted wrapper injects a standard-library sitecustomize tracer",
                "the original executable and any shell-to-Python launch path are preserved",
                "the raw directory is executor-only and is never mounted into the harness runner",
            ),
        )
    if capability.language == "go":
        return CoverageCollectorPlan(
            language="go",
            adapter=capability.adapter,
            runtime_status=RUNTIME_ENABLED,
            requires_temporary_build_copy=True,
            build=(),
            candidate_argv_prefix=("/workspace/executable",),
            candidate_env=(
                ("PB_COVERAGE_OUTPUT_ROOT", "/pb_coverage"),
                ("GOCOVERDIR", "/pb_coverage"),
            ),
            finalize=(),
            native_report="/pb_coverage/covmeta.*",
            notes=(
                "uses a bounded temporary /workspace build copy and verifies the instrumented binary",
                "module builds use an exact -coverpkg scope and reject ambiguous module topology",
                "GOMAXPROCS and Go build parallelism are bounded",
            ),
        )
    if capability.language == "c":
        return CoverageCollectorPlan(
            language="c",
            adapter=capability.adapter,
            runtime_status=RUNTIME_ENABLED,
            requires_temporary_build_copy=True,
            build=(),
            candidate_argv_prefix=("/workspace/executable",),
            candidate_env=(
                ("PB_COVERAGE_OUTPUT_ROOT", "/pb_coverage"),
                ("GCOV_PREFIX", "/pb_coverage"),
                ("GCOV_PREFIX_STRIP", "1"),
            ),
            finalize=(),
            native_report="/pb_coverage/**/*.gcda",
            notes=(
                "uses a trusted compiler facade because compile scripts commonly ignore CFLAGS",
                "every gcda is paired with its exact gcno and source path before JSON merging",
                "image-specific development libraries are admitted during the preflight build",
            ),
        )
    if capability.language == "rust":
        return CoverageCollectorPlan(
            language="rust",
            adapter=capability.adapter,
            runtime_status=RUNTIME_ENABLED,
            requires_temporary_build_copy=True,
            build=(),
            candidate_argv_prefix=("/workspace/executable",),
            candidate_env=(
                ("PB_COVERAGE_OUTPUT_ROOT", "/pb_coverage"),
                (
                    "LLVM_PROFILE_FILE",
                    "/pb_coverage/rust-%m-%p.profraw",
                ),
            ),
            finalize=(),
            native_report="/pb_coverage/rust-*.profraw",
            notes=(
                "resolves one pinned LLVM tools image by the task rustc fingerprint",
                "Cargo and direct-rustc builds use one trusted compiler facade",
                "profraw merge/export and exact production-source filtering are evaluator-owned",
            ),
        )
    raise AssertionError(f"unhandled coverage language: {language}")


def probe_commands(language: str) -> tuple[NativeCommand, ...]:
    """Return version/provisioning checks to run in the pinned image."""

    if language == "python":
        return (
            NativeCommand(("python3", "--version"), "/tmp"),
        )
    if language == "go":
        return (NativeCommand(("go", "version"), "/tmp"),)
    if language == "c":
        return (
            NativeCommand(("gcc", "--version"), "/tmp"),
            NativeCommand(("gcov", "--version"), "/tmp"),
        )
    if language == "rust":
        return (
            NativeCommand(("rustc", "-vV"), "/tmp"),
            NativeCommand(("cargo", "--version"), "/tmp"),
        )
    get_adapter_capability(language)
    raise AssertionError("unreachable")


def probe_adapter_in_image(
    image_id: str,
    language: str,
    *,
    docker_executable: str = "docker",
    timeout_seconds: float = 30.0,
) -> dict[str, Any]:
    """Run bounded, networkless read-only tool probes in a pinned image."""

    if language == "rust":
        from .coverage_errors import CoverageToolUnavailable
        from .native_rust_coverage import (
            RustCoverageToolUnavailable,
            probe_rust_coverage_pair,
        )

        plan = collector_plan(language)
        try:
            receipt = probe_rust_coverage_pair(
                image_id,
                docker_executable=docker_executable,
                timeout_seconds=timeout_seconds,
            )
        except CoverageToolUnavailable as exc:
            return {
                "schema_version": PROBE_SCHEMA,
                "language": language,
                "adapter": plan.adapter,
                "image_id": image_id,
                "available": False,
                "status": "tool_unavailable",
                "reason": str(exc),
                "reason_code": (
                    exc.reason_code
                    if isinstance(exc, RustCoverageToolUnavailable)
                    else "rust_probe_failed"
                ),
                "details": None,
                "commands": [],
            }
        return {
            "schema_version": PROBE_SCHEMA,
            "language": language,
            "adapter": plan.adapter,
            "image_id": image_id,
            "available": True,
            "status": "available",
            "reason": None,
            "reason_code": None,
            "details": receipt,
            "commands": [],
        }

    results: list[dict[str, Any]] = []
    available = True
    for command in probe_commands(language):
        completed = subprocess.run(
            [
                docker_executable,
                "run",
                "--rm",
                "--pull=never",
                "--network=none",
                "--read-only",
                "--cap-drop=ALL",
                "--pids-limit=32",
                "--memory=256m",
                "--cpus=0.25",
                image_id,
                *command.argv,
            ],
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_seconds,
            check=False,
        )
        ok = completed.returncode == 0
        available = available and ok
        results.append(
            {
                "argv": list(command.argv),
                "returncode": completed.returncode,
                "ok": ok,
                "stdout": completed.stdout[-4096:].decode("utf-8", errors="replace"),
                "stderr": completed.stderr[-4096:].decode("utf-8", errors="replace"),
            }
        )
    plan = collector_plan(language)
    return {
        "schema_version": PROBE_SCHEMA,
        "language": language,
        "adapter": plan.adapter,
        "image_id": image_id,
        "available": available,
        "status": "available" if available else "tool_unavailable",
        "commands": results,
    }


def parse_native_report(
    *,
    language: str,
    report: Mapping[str, Any] | str | bytes,
    workload_sha256: str,
    include_files: tuple[str, ...] | list[str] | None = None,
    function_report: str | None = None,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Parse a native report and emit the common evaluator artifact."""

    if language == "python":
        if isinstance(report, Mapping) and report.get("format") == "pb-python-trace-v1":
            dimensions = parse_python_trace_json(report, include_files=include_files)
        else:
            dimensions = parse_python_coverage_json(report, include_files=include_files)
    elif language == "go":
        if not isinstance(report, str):
            if isinstance(report, bytes):
                report = report.decode("utf-8")
            else:
                raise CoverageParseError("Go coverprofile must be text")
        dimensions = parse_go_coverprofile(
            report,
            function_report=function_report,
            include_files=include_files,
        )
    elif language == "c":
        dimensions = parse_gcov_json(report, include_files=include_files)
    elif language == "rust":
        dimensions = parse_llvm_cov_json(report, include_files=include_files)
    else:
        get_adapter_capability(language)
        raise AssertionError("unreachable")
    capability = get_adapter_capability(language)
    files = sorted(set(str(item).replace("\\", "/") for item in (include_files or ())))
    manifest = hashlib.sha256(
        json.dumps(files, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return build_coverage_artifact(
        language=language,
        adapter=capability.adapter,
        tool=capability.tool,
        tool_version=tool_version,
        dimensions=dimensions,
        workload_sha256=workload_sha256,
        source_scope={
            "kind": "instrumented_build_target_production_source",
            "selection_rule": "explicit_native_report_allowlist",
            "source_manifest_sha256": manifest,
            "eligible_source_files": files,
            "denominator_source_files": files,
        },
        metadata={
            "collector_plan_schema": COLLECTOR_PLAN_SCHEMA,
            "primary_dimension_selected_by_workflow": "statement",
        },
    )


def load_and_parse_native_report(
    *,
    language: str,
    report_path: Path | str,
    workload_sha256: str,
    include_files: tuple[str, ...] | list[str] | None = None,
    function_report_path: Path | str | None = None,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Read an evaluator-owned native report and parse it by language."""

    path = Path(report_path)
    data: Mapping[str, Any] | str | bytes
    if language in {"python", "rust"}:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(parsed, Mapping):
            raise CoverageParseError("native JSON report must be an object")
        data = parsed
    elif language == "go":
        data = path.read_text(encoding="utf-8")
    else:
        data = path.read_bytes()
    function_report = (
        Path(function_report_path).read_text(encoding="utf-8")
        if function_report_path is not None
        else None
    )
    return parse_native_report(
        language=language,
        report=data,
        workload_sha256=workload_sha256,
        include_files=include_files,
        function_report=function_report,
        tool_version=tool_version,
    )


__all__ = [
    "COLLECTOR_PLAN_SCHEMA",
    "PROBE_SCHEMA",
    "CoverageCollectorPlan",
    "NativeCommand",
    "collector_plan",
    "load_and_parse_native_report",
    "parse_native_report",
    "probe_adapter_in_image",
    "probe_commands",
]
