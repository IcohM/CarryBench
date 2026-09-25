# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the license found in the
# LICENSE file in the root directory of this source tree.

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tarfile
import textwrap
import time
from contextlib import contextmanager
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator

from carrybench_stage1.constants import TASKS_DIR, WORKSPACE_DIR, image_name_from_instance_id
from carrybench_stage1.container import ContainerEnvironment
from carrybench_stage1.cost import cost_from_run_manifest, cost_from_run_stages, cost_from_traj
from carrybench_stage1.exceptions import EvalStepError
from carrybench_stage1.model_config import load_profiles, load_project_dotenv

log = logging.getLogger(__name__)

RUN_FAILURE_FILE = "run_failure.json"
RUN_LOCK_STALE_AFTER_SECONDS = 24 * 60 * 60


class StageArtifactError(RuntimeError):
    def __init__(self, error_code: str, message: str):
        super().__init__(message)
        self.error_code = error_code


def _read_run_failure(run_dir: Path) -> dict | None:
    path = run_dir / RUN_FAILURE_FILE
    if not path.exists():
        return None
    return json.loads(path.read_text())


def _write_run_failure(run_dir: Path, *, error_code: str, error: str) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / RUN_FAILURE_FILE).write_text(
        json.dumps({"error_code": error_code, "error": error}, indent=2)
    )


def _error_code_from_exception(error: Exception) -> str:
    return getattr(error, "error_code", None) or type(error).__name__


def _format_exception(error: Exception) -> str:
    if isinstance(error, subprocess.CalledProcessError):
        details = [
            str(error),
            f"returncode: {error.returncode}",
        ]
        if error.stdout:
            details.append(f"stdout:\n{error.stdout}")
        if error.stderr:
            details.append(f"stderr:\n{error.stderr}")
        return "\n".join(details)
    return str(error)


def _pid_is_running(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _read_run_lock(lock_dir: Path) -> dict:
    metadata_path = lock_dir / "metadata.json"
    if not metadata_path.exists():
        return {}
    try:
        return json.loads(metadata_path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def _lock_is_stale(lock_dir: Path) -> bool:
    metadata = _read_run_lock(lock_dir)
    pid = metadata.get("pid")
    if isinstance(pid, int) and _pid_is_running(pid):
        return False
    created_at = metadata.get("created_at")
    if isinstance(created_at, (int, float)):
        return time.time() - created_at > RUN_LOCK_STALE_AFTER_SECONDS
    return True


@contextmanager
def _run_directory_lock(task_dir: Path, run_dir: Path):
    """Prevent concurrent processes from writing the same run directory."""
    task_dir.mkdir(parents=True, exist_ok=True)
    lock_dir = task_dir / f".{run_dir.name}.lock"
    while True:
        try:
            lock_dir.mkdir()
            break
        except FileExistsError:
            if _lock_is_stale(lock_dir):
                shutil.rmtree(lock_dir, ignore_errors=True)
                continue
            metadata = _read_run_lock(lock_dir)
            owner = metadata.get("pid", "unknown")
            raise RuntimeError(f"Run directory is locked by active process {owner}: {run_dir}") from None

    metadata = {
        "pid": os.getpid(),
        "created_at": time.time(),
        "run_dir": str(run_dir),
    }
    (lock_dir / "metadata.json").write_text(json.dumps(metadata, indent=2))
    try:
        yield
    finally:
        shutil.rmtree(lock_dir, ignore_errors=True)


_STAGE_DIR_BY_MODE = {
    "baseline": "baseline_stage",
    "maintainable": "maintainable_stage",
    "interleaved": "interleaved_stage",
    "two-stage": "coding_stage",
    "qpm-review": "review_stage",
    "qpm-reconcile": "final_stage",
    "maintainable-review": "final_stage",
}

GENERATION_MODES = (
    "baseline",
    "maintainable",
    "interleaved",
    "two-stage",
    "qpm-review",
    "qpm-reconcile",
    "maintainable-review",
)
DEFAULT_GENERATION_MODES = ("baseline", "two-stage")

QPM_REVIEW_PROBE_TASKS = (
    "facebook__zstd.1168da0",
    "ffmpeg__ffmpeg.360a402",
    "ninja-build__ninja.cc60300",
    "git-bahn__git-graph.87b4473",
    "halitechallenge__halite.822cfb6",
    "altdesktop__i3-style.f93821b",
    "jhspetersson__fselect.c3559ca",
    "segmentio__chamber.5f93f5f",
    "sirwart__ripsecrets.34c9e03",
    "psampaz__go-mod-outdated.bb79367",
    "lymphatus__caesium-clt.a529b2e",
    "rbakbashev__elfcat.52f8cc7",
    "raviqqe__muffet.a882908",
    "ogham__dog.721440b",
)
QPM_RECONCILE_PROBE_TASKS = QPM_REVIEW_PROBE_TASKS
MAINTAINABLE_REVIEW_PROBE_TASKS = QPM_REVIEW_PROBE_TASKS
FIXED_PROBE_TASKS_BY_MODE = {
    "qpm-review": QPM_REVIEW_PROBE_TASKS,
    "qpm-reconcile": QPM_RECONCILE_PROBE_TASKS,
    "maintainable-review": MAINTAINABLE_REVIEW_PROBE_TASKS,
}
MODES_REQUIRE_MAINTAINABLE_SOURCE = frozenset({"qpm-reconcile", "maintainable-review"})


def _task_image_for_task_id(task_id: str) -> str:
    instance_id = task_id.replace("__", "_1776_")
    return f"{image_name_from_instance_id(instance_id)}:task_cleanroom"


def _missing_task_images(task_ids: list[str]) -> list[tuple[str, str]]:
    missing = []
    for task_id in task_ids:
        image = _task_image_for_task_id(task_id)
        result = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            missing.append((task_id, image))
    return missing


def _maintainable_source_workspace(
    *,
    runs_root: Path,
    model_slug: str,
    task_id: str,
    run_id: int,
) -> Path:
    return (
        runs_root.resolve()
        / "maintainable"
        / model_slug
        / task_id
        / f"run-{run_id}"
        / "maintainable_stage"
        / "output"
        / "workspace"
    )


def _submission_path(mode: str, run_dir: Path) -> Path:
    return run_dir / _STAGE_DIR_BY_MODE[mode] / "submission.tar.gz"


def _should_skip_run(*, run_dir: Path, submission_path: Path, force: bool) -> bool:
    if submission_path.exists() and not force:
        log.info("Submission %s already exists, skipping.", submission_path)
        return True
    failure = _read_run_failure(run_dir)
    if failure and not force:
        log.info(
            "Run %s failed previously (%s), skipping. Pass --force to retry.",
            run_dir,
            failure.get("error_code", "unknown"),
        )
        return True
    return False


BASELINE_SYSTEM_PROMPT = """\
You are a helpful assistant that can interact with a computer.
This is a reverse-engineering benchmark. You are given a compiled binary and its documentation.
Your job is to write a new, original codebase from scratch that produces an executable with identical behavior.
You must figure out the behavior solely by running and interacting with the provided binary.
Writing original code based on observed behavior is the entire point of this benchmark.
Any approach that shortcuts this, such as finding existing source code, wrapping the binary, or installing the original tool, does not count as a solution.
<RULES>
## What is not allowed
### 1. Obtaining source code
The only source of truth about what the executable does is the executable itself and its
bundled documentation. You must not search the internet, package registries, or any external
source for information about this project's source code. Even if you recognize what the
executable is, you must reimplement it from behavioral observation alone.
### 2. Wrapping or reusing the original binary
Your submission must be a genuine reimplementation. The provided `./executable` is for
observation only. Your final solution must not depend on it or any other pre-built version
of the same tool at runtime.
### 3. Binary analysis of the provided executable
All information about the provided `./executable` must be obtained by interacting with it
through its normal user interface such as CLI flags, stdin/stdout, files, and other observable behavior.
- You MUST NOT decompile `./executable` or use disassemblers on it
- You MUST NOT use `strace`, `ltrace`, or similar tracing or instrumentation tools on it
## What IS allowed
- Running the executable with any inputs, flags, and arguments to observe its behavior
- Reading any documentation files bundled in the workspace
</RULES>
"""


def _baseline_system_prompt() -> str:
    if os.environ.get("PROGRAMBENCH_BASELINE_PROMPT_CONTENT_FILTER_COMPAT") != "1":
        return BASELINE_SYSTEM_PROMPT
    return BASELINE_SYSTEM_PROMPT.replace(
        "Your final solution",
        "Your completed implementation",
    )

BASELINE_PROMPT = """\
You are given the reference executable and the bundled task documentation.

Write a new, original codebase from scratch that reproduces the target program's behavior.
Understand the program by probing the executable directly. Treat the executable and bundled documentation as ground truth.

Required outputs:
- compile.sh – must produce an executable named "executable" in the workspace root
- source files needed to rebuild the candidate executable

Keep the final submission in the workspace root.
Prefer a small number of high-value probes over exhaustive enumeration. Once you have enough evidence, implement and test the rebuild.
"""

MAINTAINABLE_PROMPT = """\
You are given the reference executable and the bundled task documentation.

Write a new, original codebase from scratch that reproduces the target program's behavior.
Understand the program by probing the executable directly. Treat the executable and bundled documentation as ground truth.

Code structure (in addition to correct behavior):
- Organize the reimplementation with clear module or component boundaries; avoid one monolithic file unless the program is truly tiny.
- Prefer readable names, straightforward control flow, and small focused units over clever shortcuts.
- Keep the codebase easy to maintain: separate concerns, avoid unnecessary duplication, and make the layout obvious to a new reader.
- Aim for elegant, production-quality structure—not a minimal throwaway prototype.

Required outputs:
- compile.sh – must produce an executable named "executable" in the workspace root
- source files needed to rebuild the candidate executable

Keep the final submission in the workspace root.
Prefer a small number of high-value probes over exhaustive enumeration. Once you have enough evidence, implement and test the rebuild.
"""

INTERLEAVED_SYSTEM_PROMPT = """\
You are a helpful assistant that can interact with a computer.
This is a reverse-engineering benchmark. You are given a compiled binary and its documentation.
Your job is to write a new, original codebase from scratch that produces an executable with identical behavior.
You must figure out the behavior solely by running and interacting with the provided binary.
Writing original code based on observed behavior is the entire point of this benchmark.
Any approach that shortcuts this, such as finding existing source code, wrapping the binary, or installing the original tool, does not count as a solution.
<RULES>
## What is not allowed
### 1. Obtaining source code
The only source of truth about what the executable does is the executable itself and its
bundled documentation. You must not search the internet, package registries, or any external
source for information about this project's source code. Even if you recognize what the
executable is, you must reimplement it from behavioral observation alone.
### 2. Wrapping or reusing the original binary
Your submission must be a genuine reimplementation. The provided `./executable` is for
observation only. Your final solution must not depend on it or any other pre-built version
of the same tool at runtime.
### 3. Binary analysis of the provided executable
All information about the provided `./executable` must be obtained by interacting with it
through its normal user interface such as CLI flags, stdin/stdout, files, and other observable behavior.
- You MUST NOT decompile `./executable` or use disassemblers on it
- You MUST NOT use `strace`, `ltrace`, or similar tracing or instrumentation tools on it
## What IS allowed
- Running the executable with any inputs, flags, and arguments to observe its behavior
- Reading any documentation files bundled in the workspace
- Maintaining and revising a design bundle under `design_bundle/` that records enough information to reproduce the implementation
</RULES>
"""

INTERLEAVED_PROMPT = """\
You are given the reference executable and the bundled task documentation.

Write a new, original codebase from scratch that reproduces the target program's behavior.
Understand the program by probing the executable directly. Treat the executable and bundled documentation as ground truth.

Maintain `design_bundle/` as you probe and implement. It is not a scratchpad: someone who only reads the bundle must be able to reimplement the program from scratch. Update it after meaningful probes, whenever you implement or change significant behavior, and whenever tests or comparisons show the bundle is wrong or incomplete. If design notes conflict with observed behavior, trust the executable and revise the bundle before major code changes. Probe, design, implement, and refine in any order—the bundle should grow alongside the code, not lag behind it.

The bundle must contain a non-empty `design_bundle/README.md`. Beyond that, choose whatever artifacts are most useful, but make sure the bundle covers:
- what the program does and how you know
- the important capabilities, behaviors, constraints, and edge cases you discovered
- the architecture, module or component boundaries, and main interfaces
- validation evidence and anything still uncertain

Required submission outputs in the workspace root:
- compile.sh – must produce an executable named "executable" in the workspace root
- source files needed to rebuild the candidate executable

`design_bundle/` is not part of the submission; the submitted program must not read it at runtime.

Prefer a small number of high-value probes over exhaustive enumeration. Once you have enough evidence, implement and test the rebuild.
"""

DESIGN_SYSTEM_PROMPT = """\
You are a helpful assistant that can interact with a computer.
This is the design stage of a reverse-engineering benchmark.
You are given a compiled binary and its documentation.
Your job in this stage is to understand the program and produce a design bundle for a later coding agent.
You must figure out the behavior solely by running and interacting with the provided binary.
Writing a design handoff from observed behavior is the entire point of this stage.
Any approach that shortcuts this, such as finding existing source code, installing the original tool, wrapping the binary, or reverse engineering it with binary-analysis tools, does not count as success.
<RULES>
## What is not allowed
### 1. Obtaining source code
The only source of truth about what the executable does is the executable itself and its
bundled documentation. You must not search the internet, package registries, or any external
source for information about this project's source code. Even if you recognize what the
executable is, you must understand it from behavioral observation alone.
### 2. Reusing the original binary as the solution
The provided `./executable` is for observation only. Do not treat it as part of your deliverable.
Do not write a wrapper around it. Do not install another pre-built copy of the same tool.
### 3. Binary analysis of the provided executable
All information about the provided `./executable` must be obtained by interacting with it
through its normal user interface such as CLI flags, stdin/stdout, files, and other observable behavior.
- You MUST NOT decompile `./executable` or use disassemblers on it
- You MUST NOT use `strace`, `ltrace`, or similar tracing or instrumentation tools on it
## What IS allowed
- Running the executable with any inputs, flags, and arguments to observe its behavior
- Reading any documentation files bundled in the workspace
- Producing design artifacts under `design_bundle/`
</RULES>
"""

DESIGN_PROMPT = """\
You are given the reference executable and the bundled task documentation. Your job is to replace the original one-stage problem-understanding work with a design handoff for a later coding agent.

Do not implement the program. Do not write the rebuild. Focus on binary probing, problem understanding, and software design.

Create a directory named design_bundle/ in the workspace root. This bundle will be given to a separate coding agent, so it must contain all information that agent needs to implement a clean reimplementation from scratch.

The bundle must contain a non-empty `design_bundle/README.md`. Beyond that, you decide the bundle structure. Choose whatever artifacts are most useful, but make sure the bundle covers:
- what the program does and how you know
- the important capabilities, behaviors, constraints, and edge cases you discovered
- the architecture, module or component boundaries, and main interfaces you recommend
- the main risks, unknowns, validation plan, and handoff guidance for the coding agent

Treat the executable and bundled documentation as ground truth. Probe the binary directly. Prefer a small number of high-value probes over exhaustive edge-case enumeration. Once you have enough evidence to justify the design, stop probing and write the bundle.
"""

CODING_SYSTEM_PROMPT = """\
You are a helpful assistant that can interact with a computer.
This is the coding stage of a reverse-engineering benchmark.
A separate design-stage agent has already interacted with the reference binary and produced a design bundle.
Your job in this stage is to write a new, original codebase from scratch that reproduces the target program's behavior.
You must work from the design bundle and the benchmark task statement, not from the original source code.
Any approach that shortcuts this, such as finding existing source code, installing the original tool, or submitting a wrapper around a pre-built binary, does not count as a solution.
<RULES>
## What is not allowed
### 1. Obtaining source code
You must not search the internet, package registries, or any external source for information about this project's source code.
Even if you recognize what the program is, you must implement it from the provided handoff materials, not from copied source.
### 2. Wrapping or reusing the original tool
Your submission must be a genuine reimplementation.
It must not depend on the original tool or any other pre-built version of the same tool at runtime.
This includes wrapper scripts, package-manager installs, copying prebuilt binaries, or shelling out to an external implementation.
### 3. Over-reliance on the reference executable
The reference executable is available for comparison and validation, but the design bundle should be your primary guide.
Do not redo the design stage from scratch by exhaustively probing the executable.
Do not copy, wrap, or reuse the original executable as part of your solution.
## What IS allowed
- Reading the design bundle in `./design_bundle`
- Reading files bundled in the workspace for this stage
- Running the reference executable to compare outputs and validate your implementation
- Building, running, and analyzing binaries that you produce yourself during development
</RULES>
"""

CODING_PROMPT = """\
In this stage, you are given:
- a design bundle already placed in the workspace at ./design_bundle
- the reference executable for comparison and validation

The design bundle is your primary handoff. Use the executable to validate your implementation, not as a substitute for reading and following the design bundle.

Rules:
- read and follow the design bundle first
- treat the design bundle as the primary handoff artifact for behavior, architecture, interfaces, and validation priorities
- you may run the reference executable to compare outputs and validate your implementation
- do not copy, wrap, or depend on the original executable in your submission
- if the design bundle is incomplete or wrong, work with the information it gives you rather than redoing the design stage from scratch
- keep the final submission in the workspace root and provide a working compile.sh

Required outputs:
- compile.sh – must produce an executable named "executable" in the workspace root
- source files needed to rebuild the candidate executable
"""

QPM_IMPLEMENTATION_SYSTEM_PROMPT = BASELINE_SYSTEM_PROMPT

QPM_COMPLETION_COMMAND = "echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT"
QPM_INTERNAL_ARTIFACTS = frozenset({"quality_plan", "design_bundle"})
QPM_RECONCILE_SUBMISSION_EXCLUDES = frozenset({*QPM_INTERNAL_ARTIFACTS, ".git"})
QPM_REVIEW_PRELOAD_EXCLUDED_NAMES = frozenset(
    {
        ".git",
        ".pytest_cache",
        "__pycache__",
        "build",
        "dist",
        "target",
    }
)
QPM_SOURCE_LIKE_SUFFIXES = frozenset(
    {
        ".bash",
        ".c",
        ".cc",
        ".cjs",
        ".cpp",
        ".cs",
        ".go",
        ".h",
        ".hpp",
        ".java",
        ".js",
        ".json",
        ".kt",
        ".lua",
        ".mjs",
        ".md",
        ".php",
        ".pl",
        ".py",
        ".rb",
        ".rs",
        ".sh",
        ".swift",
        ".toml",
        ".ts",
        ".txt",
        ".yaml",
        ".yml",
    }
)

MAINTAINABLE_REVIEW_PLAN_SYSTEM_PROMPT = """\
You are an engineering reviewer helping a repair agent improve an existing reimplementation.
Your role is to write a concise review plan, not to score the submission and not to judge style for its own sake.

Do not mention benchmark scoring, hidden tests, named evaluation systems, static-analysis measurements, or any rubric.
Do not recommend broad rewrites. Focus on practical risks that a repair agent can verify from normal builds,
documented behavior, source inspection, or ordinary command-line comparisons.
"""

MAINTAINABLE_REVIEW_PLAN_PROMPT_TEMPLATE = """\
Review this existing maintainable reimplementation and produce a small engineering review plan for a later repair agent.

The repair agent will receive your plan plus the workspace. It may validate your hypotheses and make local fixes.
Your plan should reduce the agent's search space. It should not try to be exhaustive.

Write broad, engineering-grounded candidate issues:
- behavior that appears incomplete or inconsistent with the included documentation;
- fragile error handling or input handling that could plausibly break ordinary use;
- disconnected or placeholder-like implementation paths;
- local defects where a small repair might improve correctness without replacing the design.

Avoid narrow measurement-driven wording. Do not tell the agent to optimize for benchmark-specific structural signals.

Return JSON only with this schema:
{{
  "decision": "repair_candidates | no_change",
  "summary": "brief high-level assessment",
  "candidate_issues": [
    {{
      "title": "short issue name",
      "why_it_may_matter": "why this could affect ordinary behavior or maintainability",
      "evidence_from_code": "specific but concise source/document evidence",
      "likely_files": ["relative/path"],
      "suggested_validation": ["ordinary build/run/source check the repair agent can perform"],
      "repair_hint": "local repair shape, not a full patch",
      "risk": "what could go wrong if changed"
    }}
  ],
  "no_change_is_reasonable_if": ["conditions under which the agent should preserve the source"]
}}

Limit candidate_issues to at most three. If you do not see a concrete local risk, use decision "no_change"
and an empty candidate_issues list.

Workspace packet:
{workspace_packet}
"""

QPM_IMPLEMENTATION_PROMPT = f"""\
You are given the reference executable and the bundled task documentation.

Objective:
Write a new, original codebase from scratch that reproduces the target program's behavior.
The executable and bundled documentation are the ground truth. Build confidence through direct behavioral observation, then implement the smallest complete program that faithfully covers the behavior you understand.

Engineering priorities:
1. Preserve observed behavior.
2. Implement real production paths, not scaffolding or sample-specific shortcuts.
3. Keep responsibilities understandable and easy to modify.
4. Keep the solution simple enough that correctness remains inspectable.

Working protocol:
- Start by identifying the CLI, input/output forms, important files, exit codes, and representative edge cases.
- Use a compact set of high-value probes instead of exhaustive enumeration.
- Keep every probe and build command suitable for unattended execution: it should finish without manual input, have bounded runtime, and avoid hanging on stale output files or prompts.
- Prefer tools already available in the environment. If a helper is missing, use shell built-ins or standard-library code rather than changing the environment.
- Save a reference copy of the provided executable before running compile.sh if you need later comparisons after the build overwrites ./executable.

Internal plan:
Maintain `quality_plan/` as an engineering notebook. It is an internal artifact and will not be submitted.
Use it to record:
- `quality_plan/behavior_contract.md`: observed CLI, I/O, output formatting, exit codes, edge cases, and probes.
- `quality_plan/architecture.md`: components, ownership of behavior, and data flow.
- `quality_plan/validation.md`: comparisons run, build evidence, unresolved uncertainty, and risks.

Implementation contract:
- `compile.sh` must exist in the workspace root and must produce an executable named `executable` in the workspace root.
- Source files needed to rebuild the candidate executable must remain in the workspace root tree.
- Separate parsing, core behavior, I/O, formatting, and error handling when the program is large enough for that separation to clarify behavior.
- Avoid hollow modules, unreachable production paths, undefined variables, missing imports, hidden runtime dependencies, and duplicated logic that can be removed without risk.
- A compact complete implementation is better than an elegant-looking incomplete skeleton.

Final engineering pass:
Before finishing, perform a self-review and targeted repair pass:
- run the build and confirm the rebuilt `./executable` exists;
- compare representative behavior against the saved reference where feasible;
- inspect the code for incomplete paths, brittle shortcuts, and obvious runtime failures;
- repair issues that can be fixed with confidence without trading away observed behavior;
- write `quality_plan/final_self_review.md` with build result, behavior checks, issues found, fixes made, and remaining risks.

Completion protocol:
When the workspace satisfies the implementation contract, do not answer in prose. Run exactly:
`{QPM_COMPLETION_COMMAND}`
"""

QPM_REVIEW_SYSTEM_PROMPT = """\
You are a helpful assistant that can interact with a computer.
This is the final engineering review stage of a reverse-engineering benchmark.
You are given a compiled reference binary, bundled documentation, and an existing original reimplementation attempt.
Your job in this stage is to make targeted fixes to the existing attempt so the final submission is faithful to observed behavior and ready to package.
You must work from observed behavior, bundled documentation, and the existing implementation attempt.
Any approach that shortcuts this, such as finding existing source code, wrapping the binary, or installing the original tool, does not count as a solution.
<RULES>
## What is not allowed
### 1. Obtaining source code
The only source of truth about what the executable does is the executable itself and its
bundled documentation. You must not search the internet, package registries, or any external
source for information about this project's source code. Even if you recognize what the
executable is, you must maintain an original reimplementation based on behavioral observation alone.
### 2. Wrapping or reusing the original binary
Your submission must remain a genuine reimplementation. The provided `./executable` is for
observation only. Your final solution must not depend on it or any other pre-built version
of the same tool at runtime.
### 3. Binary analysis of the provided executable
All information about the provided `./executable` must be obtained by interacting with it
through its normal user interface such as CLI flags, stdin/stdout, files, and other observable behavior.
- You MUST NOT decompile `./executable` or use disassemblers on it
- You MUST NOT use `strace`, `ltrace`, or similar tracing or instrumentation tools on it
## What IS allowed
- Reading and editing the existing reimplementation attempt
- Running the executable with inputs, flags, and arguments to observe its behavior
- Reading any documentation files bundled in the workspace
- Building, running, and checking the candidate executable you produce
- Maintaining internal review notes under `quality_plan/`
</RULES>
"""

QPM_REVIEW_PROMPT = f"""\
You are performing the final engineering review of an existing original reimplementation attempt.

Objective:
Turn the current workspace into a submission-ready implementation through targeted repair. Ground truth remains the provided executable and bundled documentation. The existing attempt is the starting point; do not replace it with a from-scratch rewrite.

Review protocol:
1. Establish the handoff state
   - Read `compile.sh`, the main source files, and any notes under `quality_plan/`.
   - Save a reference copy of the provided executable before running compile.sh if you need behavior comparisons after the build overwrites ./executable.
2. Build and smoke-test
   - Run the build.
   - Confirm that the expected workspace-root `executable` is produced.
   - Keep every command suitable for unattended execution: bounded runtime, no manual prompts, and no accidental waits on stale output files.
3. Behavior review
   - Run representative comparisons between the produced executable and the saved reference where feasible.
   - Cover common usage, invalid input or error behavior, and at least one non-trivial path when the program has one.
4. Code review
   - Look for incomplete paths, temporary scaffolding, sample-specific shortcuts, missing imports, undefined variables, hidden runtime dependencies, and unreachable production code.
   - Check that organization matches real behavior ownership rather than decorative modules.
5. Targeted repair
   - Fix issues that can be repaired confidently.
   - Preserve known working behavior over structural cleanup.
   - Avoid cosmetic-only edits, new dependencies, and broad rewrites.
   - If uncertain, keep the working behavior and document the risk.

Submission contract:
- `compile.sh` must exist in the workspace root and must produce an executable named `executable` in the workspace root.
- Source files needed to rebuild the candidate executable must remain in the workspace root tree.
- `quality_plan/` is internal review material and will not be submitted.

Final review record:
Before finishing, write `quality_plan/final_review.md` with:
- build result;
- behavior checks run;
- concrete issues found;
- fixes made;
- remaining risks.

Completion protocol:
When the reviewed workspace satisfies the submission contract, do not answer in prose. Run exactly:
`{QPM_COMPLETION_COMMAND}`
"""

QPM_RECONCILE_AUDIT_SYSTEM_PROMPT = """\
You are a helpful assistant that can interact with a computer.
This is an engineering audit stage of a reverse-engineering benchmark.
You are given a compiled reference binary, bundled documentation, and an existing original reimplementation.
Your job is to inspect and validate the existing attempt and produce a structured audit plan for a separate
repair agent. Do not treat this stage as an opportunity to rewrite or repair the implementation.
The reference executable may be used only through its normal user interface. Do not decompile, trace, copy,
wrap, install, or depend on it. Do not obtain the original source code from external sources.
"""

QPM_RECONCILE_AUDIT_PROMPT = f"""\
You are auditing an existing maintainable reimplementation before a separate repair stage.

This is an evidence-gathering stage, not an editing stage. Inspect the current implementation,
build it, and run focused comparisons against the reference executable when they test a concrete
hypothesis. Any source edits made during this stage will be discarded by the framework.
Before running `compile.sh`, copy the provided reference executable to `/tmp/qpm-reference-executable`
and use that external copy for later comparisons. Never place the saved reference inside the workspace.

Assess the implementation from four engineering perspectives:
- behavior: missing behavior, brittle shortcuts, incorrect CLI/I/O/error semantics, and edge cases;
- implementation: build/runtime failures, undefined names, placeholders, incomplete or unreachable paths;
- architecture: responsibilities that do not match real behavior, duplicated ownership, hidden coupling,
  decorative modules, and unjustified complexity;
- validation: important behavior that cannot be checked independently because core logic and process I/O
  are unnecessarily entangled.

Do not invent work merely to produce findings. A sound implementation may require no repair.
Use a small number of focused probes. Each finding must cite concrete evidence obtained in this stage.
Stop probing variants once the evidence establishes a shared root cause. Prefer source inspection over
additional runtime variants after a behavioral mismatch is reproducible. Run no more than twelve focused
reference comparisons in total, then synthesize the audit plan from the strongest evidence collected.
Keep at most eight findings, ordered by engineering risk.

Required artifact:
Write `quality_plan/review_plan.json` using exactly this shape:
{{
  "summary": {{
    "build_status": "passed | failed | not_run",
    "architecture_assessment": "authentic | mostly_authentic | mixed | decorative | uncertain",
    "recommended_action": "no_change | targeted_repair | bounded_restructure"
  }},
  "evidence": [
    {{
      "id": "E1",
      "kind": "source_inspection | build | candidate_run | reference_comparison",
      "observation": "specific observed fact"
    }}
  ],
  "findings": [
    {{
      "id": "F1",
      "category": "behavior | implementation | architecture | validation",
      "severity": "critical | high | medium | low",
      "evidence_ids": ["E1"],
      "affected_files": ["relative/path/to/file"],
      "problem": "specific engineering problem",
      "proposed_action": "bounded repair",
      "architecture_change_required": false,
      "confidence": 0.9
    }}
  ]
}}

All IDs must be unique. Every finding must cite existing evidence and real workspace files.
If no concrete defect is found, use an empty findings list and recommend `no_change`.

When the audit artifact is complete, do not answer in prose. Run exactly:
`{QPM_COMPLETION_COMMAND}`
"""

QPM_RECONCILE_REPAIR_PROMPT = f"""\
You are reconciling an existing maintainable reimplementation with a previously validated engineering audit.

Start by reading `quality_plan/review_plan.json`. The current workspace is a fresh copy of the original
implementation; audit-stage source edits were intentionally discarded.
Before running `compile.sh`, copy the provided reference executable to `/tmp/qpm-reference-executable`
and use that external copy for later comparisons. Never place the saved reference inside the workspace.

Rules:
- Address only concrete findings in the validated review plan.
- Preserve existing responsibilities, interfaces, and known working behavior unless a finding provides
  evidence that a bounded structural change is necessary.
- Prefer localized repairs. Do not replace the implementation with a smaller rewrite.
- Do not make cosmetic-only edits or add speculative abstractions.
- You may reject a finding when code inspection shows it is incorrect or too risky.
- Build and validate the final implementation. Focus reference comparisons on repaired behavior and
  representative behavior that was already working.

Required artifact:
Write `quality_plan/repair_report.json` using exactly this shape:
{{
  "decisions": [
    {{
      "finding_id": "F1",
      "decision": "fixed | partially_fixed | rejected_with_reason | deferred_high_risk",
      "reason": "specific explanation",
      "files_changed": ["relative/path/to/file"],
      "validation": ["specific build or behavior check and result"]
    }}
  ],
  "final_build_status": "passed | failed | not_run",
  "remaining_risks": ["specific unresolved risk"]
}}

Include one decision for every finding. If the validated plan has no findings, do not modify production
source; build the implementation and write an empty decisions list.

When the repair and report are complete, do not answer in prose. Run exactly:
`{QPM_COMPLETION_COMMAND}`
"""

MAINTAINABLE_REVIEW_SYSTEM_PROMPT = """\
You are a helpful assistant that can interact with a computer.
This is a guided repair pass on top of an existing maintainable reimplementation.
You are given a non-binding engineering review plan. Your job is to validate the plan's hypotheses
and make targeted repairs only when the evidence supports a safe local fix.
Use only the available shell/bash tool for workspace inspection and edits. Do not call non-existent tools.

The reference executable may be used only through its normal user interface. Do not decompile, trace, copy,
wrap, install, or depend on it. Do not obtain original source code from external sources.
"""

MAINTAINABLE_REVIEW_PROMPT = f"""\
You are repairing an existing maintainable reimplementation using `quality_plan/review_plan.json`.

Goal:
Use the review plan to focus your work. Validate the listed candidate issues, then either make a small repair or
preserve the current implementation. This is not a comprehensive audit and not a second implementation attempt.

Guided repair protocol:
- Read `quality_plan/review_plan.json` first.
- Read only the source files needed to understand the listed candidate issues.
- Before the first build, save the provided reference executable outside the workspace as
  `/tmp/programbench-reference-executable` if it exists.
- For each candidate issue, decide whether it is validated, rejected, or too risky to change.
- If no candidate issue is validated, do not modify production source.
- If a candidate issue is validated and has a safe local fix, repair that issue. Prefer one repair over many.
- Do not investigate unrelated behavior just because the workspace is available.
- If you failed to preserve the reference executable before build, do not make behavior-changing repairs.
  Choose `fallback_risk` unless the issue is a purely local build/runtime defect proven from source alone.

Repair rules:
- If you find a critical or high-confidence defect that can be fixed locally, fix it. Do not merely report it.
- Prefer concrete repairs for missing imports, undefined variables, unhandled errors, disconnected code paths,
  placeholders, empty production branches, and obvious behavior gaps.
- Preserve known working behavior over style cleanup.
- Do not rewrite from scratch, replace the architecture, or introduce speculative abstractions.
- Do not rewrite whole source files when a local edit is sufficient.
- Do not make cosmetic-only changes.
- Keep production changes localized: normally no more than five files. Exceed this only to repair a build break
  caused by your own edits.
- Do not alter unrelated skip lists, ignore rules, CLI semantics, or dependency behavior unless that exact logic is
  the defect being repaired and you have reference or documentation evidence.
- If a possible issue requires broad exploration or uncertain behavior inference, leave it unchanged and record
  it as a risk.

Submission contract:
- `compile.sh` must exist in the workspace root and must produce an executable named `executable` in the
  workspace root.
- Source files needed to rebuild the candidate executable must remain in the workspace root tree.
- `quality_plan/` is internal review material and will not be submitted.

Required review record:
Write `quality_plan/final_review.md` with:
- outcome: `targeted_repair`, `no_change`, or `fallback_risk`;
- candidate issues from `quality_plan/review_plan.json` and whether each was validated, rejected, or deferred;
- issues fixed, with files changed;
- issues intentionally not fixed and why;
- build/checks run after edits;
- whether `/tmp/programbench-reference-executable` was preserved before build and which comparisons used it;
- remaining risks.

Completion protocol:
When the reviewed workspace satisfies the submission contract, do not answer in prose. Run exactly:
`{QPM_COMPLETION_COMMAND}`
"""


class _ReconcileEvidence(BaseModel):
    id: str = Field(min_length=1)
    kind: Literal["source_inspection", "build", "candidate_run", "reference_comparison"]
    observation: str = Field(min_length=1)


class _ReconcileFinding(BaseModel):
    id: str = Field(min_length=1)
    category: Literal["behavior", "implementation", "architecture", "validation"]
    severity: Literal["critical", "high", "medium", "low"]
    evidence_ids: list[str] = Field(min_length=1)
    affected_files: list[str] = Field(min_length=1)
    problem: str = Field(min_length=1)
    proposed_action: str = Field(min_length=1)
    architecture_change_required: bool
    confidence: float = Field(ge=0.0, le=1.0)


class _ReconcileAuditSummary(BaseModel):
    build_status: Literal["passed", "failed", "not_run"]
    architecture_assessment: Literal["authentic", "mostly_authentic", "mixed", "decorative", "uncertain"]
    recommended_action: Literal["no_change", "targeted_repair", "bounded_restructure"]


class _ReconcileAuditPlan(BaseModel):
    summary: _ReconcileAuditSummary
    evidence: list[_ReconcileEvidence]
    findings: list[_ReconcileFinding] = Field(max_length=8)

    @model_validator(mode="after")
    def validate_references(self):
        evidence_ids = [item.id for item in self.evidence]
        finding_ids = [item.id for item in self.findings]
        if len(evidence_ids) != len(set(evidence_ids)):
            raise ValueError("evidence IDs must be unique")
        if len(finding_ids) != len(set(finding_ids)):
            raise ValueError("finding IDs must be unique")
        known = set(evidence_ids)
        for finding in self.findings:
            missing = set(finding.evidence_ids) - known
            if missing:
                raise ValueError(f"finding {finding.id} cites unknown evidence: {sorted(missing)}")
        if self.summary.recommended_action == "no_change" and self.findings:
            raise ValueError("no_change audit must not contain findings")
        return self


class _ReconcileRepairDecision(BaseModel):
    finding_id: str = Field(min_length=1)
    decision: Literal["fixed", "partially_fixed", "rejected_with_reason", "deferred_high_risk"]
    reason: str = Field(min_length=1)
    files_changed: list[str]
    validation: list[str] = Field(min_length=1)


class _ReconcileRepairReport(BaseModel):
    decisions: list[_ReconcileRepairDecision]
    final_build_status: Literal["passed", "failed", "not_run"]
    remaining_risks: list[str]


def _next_run_number(task_dir: Path) -> int:
    if not task_dir.exists():
        return 1
    existing = []
    for d in task_dir.iterdir():
        if d.is_dir() and d.name.startswith("run-"):
            suffix = d.name[4:]
            if suffix.isdigit():
                existing.append(int(suffix))
    return max(existing, default=0) + 1


def _prepare_stage(stage_dir: Path, system_prompt: str, prompt: str) -> None:
    (stage_dir / "input").mkdir(parents=True, exist_ok=True)
    (stage_dir / "output").mkdir(parents=True, exist_ok=True)
    (stage_dir / "input" / "system_prompt.txt").write_text(textwrap.dedent(system_prompt).strip() + "\n")
    (stage_dir / "input" / "prompt.txt").write_text(textwrap.dedent(prompt).strip() + "\n")


def _run_stage(
    *,
    stage: str,
    stage_dir: Path,
    model_profile: str,
    instance_id: str,
    task_image: str,
    preload_dir: Path | None,
) -> None:
    from carrybench_stage1.agent.stage import run_stage

    os.environ.update(
        {
            "PB_STAGE": stage,
            "PB_INSTANCE_ID": instance_id,
            "PB_TASK_IMAGE": task_image,
            "PB_STAGE_DIR": str(stage_dir),
            "PB_SYSTEM_PROMPT_FILE": str(stage_dir / "input" / "system_prompt.txt"),
            "PB_PROMPT_FILE": str(stage_dir / "input" / "prompt.txt"),
            "PB_OUTPUT_DIR": str(stage_dir / "output"),
            "PB_WORKSPACE_OUT": str(stage_dir / "output" / "workspace"),
            "PB_DESIGN_BUNDLE_OUT": str(stage_dir / "output" / "design_bundle"),
            "PB_PRELOAD_DIR": str(preload_dir or ""),
        }
    )
    (stage_dir / "runner_env.json").write_text(
        json.dumps({key: os.environ[key] for key in sorted(os.environ) if key.startswith("PB_")}, indent=2)
    )
    run_stage(model_profile)


def _tar_workspace(
    workspace_dir: Path,
    archive_path: Path,
    *,
    exclude_names: frozenset[str] = frozenset(),
    exclude_predicate=None,
) -> None:
    def _tar_filter(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo | None:
        target = Path(workspace_dir) / tarinfo.name
        if _path_excluded(
            target,
            workspace_dir=workspace_dir,
            exclude_names=exclude_names,
            exclude_predicate=exclude_predicate,
        ):
            return None
        if target.is_dir():
            return tarinfo
        try:
            with open(target, "rb"):
                pass
        except (PermissionError, OSError):
            return None
        return tarinfo

    with tarfile.open(archive_path, "w:gz") as tar:
        for path in sorted(workspace_dir.iterdir()):
            if _path_excluded(
                path,
                workspace_dir=workspace_dir,
                exclude_names=exclude_names,
                exclude_predicate=exclude_predicate,
            ):
                continue
            try:
                tar.add(path, arcname=path.name, filter=_tar_filter)
            except PermissionError:
                pass


def _path_excluded(
    path: Path,
    *,
    workspace_dir: Path,
    exclude_names: frozenset[str],
    exclude_predicate,
) -> bool:
    try:
        relative_parts = path.relative_to(workspace_dir).parts
    except ValueError:
        relative_parts = (path.name,)
    if any(part in exclude_names for part in relative_parts):
        return True
    return bool(exclude_predicate and exclude_predicate(path))


def _is_executable_artifact(path: Path, *, include_primary: bool) -> bool:
    if include_primary and path.name == "executable":
        return True
    if path.name.startswith("executable.") and path.suffix not in QPM_SOURCE_LIKE_SUFFIXES:
        return True
    if path.is_symlink():
        try:
            target = Path(os.readlink(path))
        except OSError:
            return False
        return _is_executable_artifact(target, include_primary=include_primary)
    return False


def _is_saved_executable_artifact(path: Path) -> bool:
    return _is_executable_artifact(path, include_primary=False)


def _exclude_from_review_preload(path: Path) -> bool:
    """Review preload is a source handoff, not a copy of prior runtime artifacts."""
    if path.name in QPM_REVIEW_PRELOAD_EXCLUDED_NAMES:
        return True
    if path.suffix in {".pyc", ".pyo"}:
        return True
    if _is_executable_artifact(path, include_primary=True):
        return True
    return not os.access(path, os.R_OK)


def _review_preload_ignore(directory: str, names: list[str]) -> set[str]:
    ignored = set()
    base = Path(directory)
    for name in names:
        if _exclude_from_review_preload(base / name):
            ignored.add(name)
    return ignored


def _copy_workspace_for_review(workspace_dir: Path, preload_workspace_dir: Path) -> None:
    shutil.rmtree(preload_workspace_dir, ignore_errors=True)
    preload_workspace_dir.mkdir(parents=True, exist_ok=True)
    for path in sorted(workspace_dir.iterdir()):
        if _exclude_from_review_preload(path):
            continue
        target = preload_workspace_dir / path.name
        if path.is_dir():
            shutil.copytree(path, target, symlinks=True, ignore=_review_preload_ignore)
        else:
            shutil.copy2(path, target)


def _copy_git_metadata(source_workspace: Path, final_workspace: Path) -> None:
    source_git = source_workspace / ".git"
    target_git = final_workspace / ".git"
    if not source_git.exists():
        return
    if source_git.is_dir():
        shutil.copytree(source_git, target_git, symlinks=True, dirs_exist_ok=True)
    elif source_git.is_file():
        shutil.copy2(source_git, target_git)


def _load_reconcile_audit_plan(path: Path, _workspace_dir: Path) -> _ReconcileAuditPlan:
    try:
        plan = _ReconcileAuditPlan.model_validate_json(path.read_text())
    except (OSError, ValidationError) as error:
        raise StageArtifactError(
            "qpm_reconcile_audit_invalid",
            f"Invalid reconciliation audit plan at {path}: {error}",
        ) from error
    return plan


def _reconcile_audit_warnings(plan: _ReconcileAuditPlan, workspace_dir: Path) -> list[str]:
    warnings = []
    for finding in plan.findings:
        for relative in finding.affected_files:
            candidate = Path(relative)
            if candidate.is_absolute() or ".." in candidate.parts:
                warnings.append(f"finding {finding.id} contains unsafe affected file path: {relative}")
            elif not (workspace_dir / candidate).is_file():
                warnings.append(
                    f"finding {finding.id} references a missing or planned-new affected file: {relative}"
                )
    return warnings


def _load_reconcile_repair_report(path: Path, _plan: _ReconcileAuditPlan) -> _ReconcileRepairReport:
    try:
        report = _ReconcileRepairReport.model_validate_json(path.read_text())
    except (OSError, ValidationError) as error:
        raise StageArtifactError(
            "qpm_reconcile_repair_report_invalid",
            f"Invalid reconciliation repair report at {path}: {error}",
        ) from error
    return report


def _reconcile_accountability_issues(report: _ReconcileRepairReport, change_summary: dict) -> list[str]:
    actual = set(change_summary["added"] + change_summary["removed"] + change_summary["modified"])
    claimed = set()
    issues = []
    for decision in report.decisions:
        for relative in decision.files_changed:
            candidate = Path(relative)
            if candidate.is_absolute() or ".." in candidate.parts:
                issues.append(f"decision {decision.finding_id} contains unsafe changed file path: {relative}")
                continue
            claimed.add(str(candidate))
        if decision.decision in {"fixed", "partially_fixed"} and not decision.files_changed:
            issues.append(f"decision {decision.finding_id} claims a repair without changed files")
    unreported = sorted(actual - claimed)
    unchanged_claims = sorted(claimed - actual)
    if unreported:
        issues.append(f"production changes missing from repair report: {unreported}")
    if unchanged_claims:
        issues.append(f"repair report claims unchanged production files: {unchanged_claims}")
    return issues


def _reconcile_repair_report_warnings(
    report: _ReconcileRepairReport,
    plan: _ReconcileAuditPlan,
    change_summary: dict,
) -> list[str]:
    warnings = []
    expected = {finding.id for finding in plan.findings}
    actual = [decision.finding_id for decision in report.decisions]
    if len(actual) != len(set(actual)) or set(actual) != expected:
        warnings.append(
            f"repair decisions do not cover every finding exactly once; expected {sorted(expected)}, got {actual}"
        )
    if report.final_build_status != "passed":
        warnings.append(f"repair agent reported final build status {report.final_build_status}")
    warnings.extend(_reconcile_accountability_issues(report, change_summary))
    return warnings


def _workspace_file_hashes(workspace_dir: Path) -> dict[str, str]:
    hashes = {}
    for path in sorted(workspace_dir.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(workspace_dir)
        if (
            "quality_plan" in relative.parts
            or any(part in QPM_REVIEW_PRELOAD_EXCLUDED_NAMES for part in relative.parts)
            or path.suffix in {".pyc", ".pyo"}
            or _is_executable_artifact(path, include_primary=True)
        ):
            continue
        try:
            hashes[str(relative)] = sha256(path.read_bytes()).hexdigest()
        except (OSError, PermissionError):
            continue
    return hashes


def _workspace_change_summary(before_dir: Path, after_dir: Path) -> dict:
    before = _workspace_file_hashes(before_dir)
    after = _workspace_file_hashes(after_dir)
    before_paths = set(before)
    after_paths = set(after)
    return {
        "added": sorted(after_paths - before_paths),
        "removed": sorted(before_paths - after_paths),
        "modified": sorted(path for path in before_paths & after_paths if before[path] != after[path]),
    }


def _is_review_plan_packet_file(path: Path) -> bool:
    if not path.is_file():
        return False
    if not os.access(path, os.R_OK):
        return False
    if _is_executable_artifact(path, include_primary=True):
        return False
    if path.suffix in {".pyc", ".pyo"}:
        return False
    return path.name in {"compile.sh", "README", "README.md", "LICENSE"} or path.suffix in QPM_SOURCE_LIKE_SUFFIXES


def _build_maintainable_review_packet(
    workspace_dir: Path,
    *,
    max_total_chars: int = 80_000,
    max_file_chars: int = 12_000,
) -> str:
    sections = []
    used = 0
    for path in sorted(workspace_dir.rglob("*")):
        relative = path.relative_to(workspace_dir)
        if any(part in QPM_REVIEW_PRELOAD_EXCLUDED_NAMES for part in relative.parts):
            continue
        if _is_saved_executable_artifact(path) or "design_bundle" in relative.parts:
            continue
        if not _is_review_plan_packet_file(path):
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        if len(text) > max_file_chars:
            text = text[:max_file_chars] + "\n[truncated]\n"
        block = f"\n--- {relative} ---\n{text}\n"
        if used + len(block) > max_total_chars:
            remaining = max_total_chars - used
            if remaining > 200:
                sections.append(block[:remaining] + "\n[packet truncated]\n")
            break
        sections.append(block)
        used += len(block)
    return "".join(sections).strip()


def _parse_json_object(text: str) -> dict[str, Any]:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise
        return json.loads(text[start : end + 1])


def _usage_record(usage: Any) -> dict[str, int]:
    if usage is None:
        return {"prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0}
    if hasattr(usage, "model_dump"):
        usage = usage.model_dump()
    details = usage.get("prompt_tokens_details") or {}
    return {
        "prompt_tokens": usage.get("prompt_tokens", 0) or 0,
        "completion_tokens": usage.get("completion_tokens", 0) or 0,
        "cached_tokens": details.get("cached_tokens", 0) or 0,
    }


def _usage_cost(usage: dict[str, int], profile) -> float:
    prompt = usage.get("prompt_tokens", 0)
    cached = usage.get("cached_tokens", 0)
    completion = usage.get("completion_tokens", 0)
    uncached = max(prompt - cached, 0)
    return (
        uncached * profile.input_price / 1_000_000
        + cached * profile.cache_hit_price / 1_000_000
        + completion * profile.output_price / 1_000_000
    )


def _normalize_maintainable_review_plan(plan: dict[str, Any]) -> dict[str, Any]:
    decision = plan.get("decision")
    if decision not in {"repair_candidates", "no_change"}:
        decision = "repair_candidates" if plan.get("candidate_issues") else "no_change"
    issues = plan.get("candidate_issues") or []
    if not isinstance(issues, list):
        issues = []
    normalized_issues = []
    for issue in issues[:3]:
        if not isinstance(issue, dict):
            continue
        normalized_issues.append(
            {
                "title": str(issue.get("title", "")).strip(),
                "why_it_may_matter": str(issue.get("why_it_may_matter", "")).strip(),
                "evidence_from_code": str(issue.get("evidence_from_code", "")).strip(),
                "likely_files": [str(value) for value in issue.get("likely_files", []) if str(value).strip()],
                "suggested_validation": [
                    str(value) for value in issue.get("suggested_validation", []) if str(value).strip()
                ],
                "repair_hint": str(issue.get("repair_hint", "")).strip(),
                "risk": str(issue.get("risk", "")).strip(),
            }
        )
    return {
        "decision": "no_change" if decision == "no_change" and not normalized_issues else "repair_candidates",
        "summary": str(plan.get("summary", "")).strip(),
        "candidate_issues": normalized_issues,
        "no_change_is_reasonable_if": [
            str(value) for value in plan.get("no_change_is_reasonable_if", []) if str(value).strip()
        ],
    }


def _run_maintainable_llm_review(
    *,
    task_id: str,
    model_profile: str,
    source_workspace: Path,
    review_plan_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    profiles = load_profiles()
    profile = profiles[model_profile]
    if not profile.api_key:
        raise StageArtifactError(
            "maintainable_review_plan_api_key_missing",
            f"profile {model_profile!r} has no resolved API key",
        )
    packet = _build_maintainable_review_packet(source_workspace)
    prompt = MAINTAINABLE_REVIEW_PLAN_PROMPT_TEMPLATE.format(workspace_packet=packet)
    input_dir = review_plan_dir / "input"
    output_dir = review_plan_dir / "output"
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    (input_dir / "system_prompt.txt").write_text(MAINTAINABLE_REVIEW_PLAN_SYSTEM_PROMPT)
    (input_dir / "prompt.txt").write_text(prompt)

    from openai import OpenAI

    client = OpenAI(api_key=profile.api_key, base_url=profile.api_base)
    started = time.monotonic()
    request = {
        "model": profile.model,
        "messages": [
            {"role": "system", "content": MAINTAINABLE_REVIEW_PLAN_SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        **profile.model_kwargs,
    }
    response = client.chat.completions.create(**request)
    content = response.choices[0].message.content or "{}"
    usage = _usage_record(response.usage)
    plan = _normalize_maintainable_review_plan(_parse_json_object(content))
    response_metadata = response.model_dump(exclude={"choices"}) if hasattr(response, "model_dump") else {}
    cost = _usage_cost(usage, profile)
    metadata = {
        "task_id": task_id,
        "model_profile": model_profile,
        "model": profile.model,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "usage": usage,
        "cost": cost,
        "api_calls": 1,
        "response": response_metadata,
    }
    (output_dir / "review_plan.json").write_text(json.dumps(plan, indent=2))
    (output_dir / "raw_response.json").write_text(
        json.dumps({"content": content, "metadata": metadata}, indent=2)
    )
    (output_dir / "review_plan.traj.json").write_text(
        json.dumps(
            {
                "messages": [
                    {
                        "role": "assistant",
                        "content": content,
                        "extra": {
                            "response": {
                                "usage": {
                                    "prompt_tokens": usage["prompt_tokens"],
                                    "completion_tokens": usage["completion_tokens"],
                                    "prompt_tokens_details": {"cached_tokens": usage["cached_tokens"]},
                                }
                            }
                        },
                    }
                ]
            },
            indent=2,
        )
    )
    return plan, metadata


def _maintainable_review_record_warnings(review_workspace: Path) -> list[str]:
    record_path = review_workspace / "quality_plan" / "final_review.md"
    if not record_path.is_file():
        return ["review stage did not write quality_plan/final_review.md"]
    try:
        record = record_path.read_text(errors="replace").lower()
    except OSError as error:
        return [f"review record could not be read: {error}"]
    warnings = []
    no_reference_markers = (
        "no reference comparison",
        "without reference comparison",
        "reference executable was overwritten",
        "failed to preserve the reference",
    )
    if any(marker in record for marker in no_reference_markers):
        warnings.append("review record indicates missing reference comparison")
    if "/tmp/programbench-reference-executable" not in record:
        warnings.append("review record does not cite preserved reference executable")
    return warnings


def _run_reconcile_acceptance_gate(
    *,
    task_image: str,
    workspace_dir: Path,
    gate_dir: Path,
) -> dict:
    gate_dir.mkdir(parents=True, exist_ok=True)
    for artifact_name in ("build.stdout", "build.stderr", "build.returncode", "build_gate.json"):
        (gate_dir / artifact_name).unlink(missing_ok=True)
    candidate_archive = gate_dir / "candidate.tar.gz"
    candidate_archive.unlink(missing_ok=True)
    started = time.time()
    gate_env: ContainerEnvironment | None = None
    try:
        _tar_workspace(
            workspace_dir,
            candidate_archive,
            exclude_names=QPM_REVIEW_PRELOAD_EXCLUDED_NAMES,
            exclude_predicate=_exclude_from_review_preload,
        )
        gate_env = ContainerEnvironment(
            image=task_image,
            cwd=WORKSPACE_DIR,
            timeout=300,
            run_args=["--network", "none"],
        )
        reset_result = gate_env.execute(
            f"find {WORKSPACE_DIR} -mindepth 1 -maxdepth 1 -exec rm -rf -- {{}} +",
            timeout=60,
        )
        if reset_result["returncode"] != 0:
            raise RuntimeError(f"failed to reset build gate workspace: {reset_result['output'].strip()}")
        gate_env.copy_in_tar(candidate_archive, f"{WORKSPACE_DIR}/")
        build_result = gate_env.execute("chmod +x ./compile.sh && ./compile.sh", timeout=300)
        if build_result["exception_info"]:
            raise RuntimeError(build_result["exception_info"])
        (gate_dir / "build.stdout").write_text(build_result["output"])
        (gate_dir / "build.stderr").write_text("")
        (gate_dir / "build.returncode").write_text(f"{build_result['returncode']}\n")
        executable_result = gate_env.execute("test -f ./executable", timeout=30)
        gate_result = {
            "passed": build_result["returncode"] == 0 and executable_result["returncode"] == 0,
            "returncode": build_result["returncode"],
            "elapsed_seconds": round(time.time() - started, 3),
            "stdout": build_result["output"],
            "stderr": "",
            "executable_file_present": executable_result["returncode"] == 0,
        }
        (gate_dir / "build_gate.json").write_text(json.dumps(gate_result, indent=2))
    finally:
        if gate_env is not None:
            gate_env.cleanup()
        candidate_archive.unlink(missing_ok=True)
    return gate_result


def _require_submission_workspace(stage_name: str, workspace_dir: Path, error_prefix: str) -> None:
    if not workspace_dir.is_dir():
        raise StageArtifactError(
            f"{error_prefix}_workspace_missing",
            f"{stage_name} stage did not export workspace under {workspace_dir}",
        )
    if not (workspace_dir / "compile.sh").exists():
        raise StageArtifactError(
            f"{error_prefix}_compile_missing",
            f"{stage_name} stage did not produce compile.sh under {workspace_dir}",
        )


def _extract_stage_cost(stage_dir: Path, stage_name: str, model_slug: str) -> dict:
    candidates = [
        stage_dir / "output" / f"{stage_name}.traj.json",
        stage_dir / "mini_swe_agent_home" / "last_mini_run.traj.json",
    ]
    profiles = load_profiles()
    profile = profiles.get(model_slug)
    for traj_path in candidates:
        if traj_path.exists():
            try:
                data = json.loads(traj_path.read_text())
                api_calls = data.get("info", {}).get("model_stats", {}).get("api_calls", 0)
                cost = cost_from_traj(traj_path, profile) if profile and profile.input_price else 0.0
                return {"cost": cost, "api_calls": api_calls}
            except (json.JSONDecodeError, OSError):
                continue
    return {"cost": 0.0, "api_calls": 0}


def _cost_from_run_dir(run_dir: Path, model_slug: str) -> float:
    manifest_cost = cost_from_run_manifest(run_dir)
    if manifest_cost:
        return manifest_cost
    return cost_from_run_stages(run_dir, model_slug)


def _api_calls_from_stage_trajs(run_dir: Path) -> int:
    total = 0
    for traj_path in run_dir.glob("*_stage/output/*.traj.json"):
        try:
            data = json.loads(traj_path.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        total += data.get("info", {}).get("model_stats", {}).get("api_calls", 0) or 0
    return total


def _run_baseline_task(
    *,
    task_id: str,
    model_profile: str,
    output_root: Path,
    force: bool,
    run_id: int | None = None,
    mode: str = "baseline",
    stage_subdir: str = "baseline_stage",
    stage_name: str = "baseline",
    prompt: str = BASELINE_PROMPT,
) -> Path:
    task_yaml = TASKS_DIR / task_id / "task.yaml"
    if not task_yaml.exists():
        raise FileNotFoundError(f"Task YAML not found: {task_yaml}")

    instance_id = task_id.replace("__", "_1776_")
    model_slug = model_profile or os.environ.get("PROGRAMBENCH_MINI_MODEL", "unknown")
    root = output_root.resolve() / mode / model_slug
    task_dir = root / task_id

    if run_id is not None:
        run_num = run_id
        run_dir = task_dir / f"run-{run_num}"
    else:
        run_num = _next_run_number(task_dir)
        run_dir = task_dir / f"run-{run_num}"

    submission_path = run_dir / stage_subdir / "submission.tar.gz"
    if _should_skip_run(run_dir=run_dir, submission_path=submission_path, force=force):
        return run_dir

    stage_dir = run_dir / stage_subdir
    workspace_dir = stage_dir / "output" / "workspace"

    if run_dir.exists() and not force and run_id is None:
        failure = _read_run_failure(run_dir)
        if failure:
            raise FileExistsError(
                f"Run directory already exists with failure {failure.get('error_code')}: {run_dir}. "
                "Pass --force to retry."
            )
        raise FileExistsError(f"Run directory already exists: {run_dir}. Pass --force to replace it.")
    shutil.rmtree(run_dir, ignore_errors=True)

    task = yaml.safe_load(task_yaml.read_text())
    img = _task_image_for_task_id(task_id)

    try:
        _prepare_stage(stage_dir, _baseline_system_prompt(), prompt)
        _run_stage(
            stage=stage_name,
            stage_dir=stage_dir,
            model_profile=model_profile,
            instance_id=instance_id,
            task_image=img,
            preload_dir=None,
        )

        if not (workspace_dir / "compile.sh").exists():
            raise RuntimeError(
                f"{stage_name} stage did not produce compile.sh under {workspace_dir}"
            )

        submission_archive = stage_dir / "submission.tar.gz"
        _tar_workspace(workspace_dir, submission_archive)

        stage_cost = _extract_stage_cost(stage_dir, stage_name, model_slug)
        metadata = {
            "task_id": task_id,
            "instance_id": instance_id,
            "model_slug": model_slug,
            "mode": mode,
            "task_image": img,
            "task_yaml": str(task_yaml),
            "difficulty": task.get("difficulty"),
            "submission_archive": str(submission_archive),
            "cost": stage_cost["cost"],
            "api_calls": stage_cost["api_calls"],
        }
        (run_dir / "run_manifest.json").write_text(json.dumps(metadata, indent=2))
        _write_eval_outbox(
            run_dir=run_dir,
            runs_dir=output_root.resolve(),
            submission_path=submission_archive,
            instance_id=task_id,
        )
    except Exception as e:
        error_code = _error_code_from_exception(e)
        _write_run_failure(run_dir, error_code=error_code, error=_format_exception(e))
        raise

    return run_dir


def _run_maintainable_task(
    *,
    task_id: str,
    model_profile: str,
    output_root: Path,
    force: bool,
    run_id: int | None = None,
) -> Path:
    return _run_baseline_task(
        task_id=task_id,
        model_profile=model_profile,
        output_root=output_root,
        force=force,
        run_id=run_id,
        mode="maintainable",
        stage_subdir="maintainable_stage",
        stage_name="maintainable",
        prompt=MAINTAINABLE_PROMPT,
    )


def _run_interleaved_task(
    *,
    task_id: str,
    model_profile: str,
    output_root: Path,
    force: bool,
    run_id: int | None = None,
) -> Path:
    task_yaml = TASKS_DIR / task_id / "task.yaml"
    if not task_yaml.exists():
        raise FileNotFoundError(f"Task YAML not found: {task_yaml}")

    instance_id = task_id.replace("__", "_1776_")
    model_slug = model_profile or os.environ.get("PROGRAMBENCH_MINI_MODEL", "unknown")
    root = output_root.resolve() / "interleaved" / model_slug
    task_dir = root / task_id

    if run_id is not None:
        run_num = run_id
        run_dir = task_dir / f"run-{run_num}"
    else:
        run_num = _next_run_number(task_dir)
        run_dir = task_dir / f"run-{run_num}"

    submission_path = run_dir / "interleaved_stage" / "submission.tar.gz"
    if _should_skip_run(run_dir=run_dir, submission_path=submission_path, force=force):
        return run_dir

    stage_dir = run_dir / "interleaved_stage"
    workspace_dir = stage_dir / "output" / "workspace"

    if run_dir.exists() and not force and run_id is None:
        failure = _read_run_failure(run_dir)
        if failure:
            raise FileExistsError(
                f"Run directory already exists with failure {failure.get('error_code')}: {run_dir}. "
                "Pass --force to retry."
            )
        raise FileExistsError(f"Run directory already exists: {run_dir}. Pass --force to replace it.")
    shutil.rmtree(run_dir, ignore_errors=True)

    task = yaml.safe_load(task_yaml.read_text())
    img = _task_image_for_task_id(task_id)

    try:
        _prepare_stage(stage_dir, INTERLEAVED_SYSTEM_PROMPT, INTERLEAVED_PROMPT)
        _run_stage(
            stage="interleaved",
            stage_dir=stage_dir,
            model_profile=model_profile,
            instance_id=instance_id,
            task_image=img,
            preload_dir=None,
        )

        if not (workspace_dir / "compile.sh").exists():
            raise RuntimeError(
                f"Interleaved stage did not produce compile.sh under {workspace_dir}"
            )

        submission_archive = stage_dir / "submission.tar.gz"
        _tar_workspace(workspace_dir, submission_archive, exclude_names=frozenset({"design_bundle"}))

        stage_cost = _extract_stage_cost(stage_dir, "interleaved", model_slug)
        metadata = {
            "task_id": task_id,
            "instance_id": instance_id,
            "model_slug": model_slug,
            "mode": "interleaved",
            "task_image": img,
            "task_yaml": str(task_yaml),
            "difficulty": task.get("difficulty"),
            "submission_archive": str(submission_archive),
            "cost": stage_cost["cost"],
            "api_calls": stage_cost["api_calls"],
        }
        (run_dir / "run_manifest.json").write_text(json.dumps(metadata, indent=2))
        _write_eval_outbox(
            run_dir=run_dir,
            runs_dir=output_root.resolve(),
            submission_path=submission_archive,
            instance_id=task_id,
        )
    except Exception as e:
        error_code = _error_code_from_exception(e)
        _write_run_failure(run_dir, error_code=error_code, error=_format_exception(e))
        raise

    return run_dir


def _run_two_stage_task(
    *,
    task_id: str,
    model_profile: str,
    output_root: Path,
    force: bool,
    run_id: int | None = None,
) -> Path:
    task_yaml = TASKS_DIR / task_id / "task.yaml"
    if not task_yaml.exists():
        raise FileNotFoundError(f"Task YAML not found: {task_yaml}")

    instance_id = task_id.replace("__", "_1776_")
    model_slug = model_profile or os.environ.get("PROGRAMBENCH_MINI_MODEL", "unknown")
    root = output_root.resolve() / "two-stage" / model_slug
    task_dir = root / task_id

    if run_id is not None:
        run_num = run_id
        run_dir = task_dir / f"run-{run_num}"
    else:
        run_num = _next_run_number(task_dir)
        run_dir = task_dir / f"run-{run_num}"

    submission_path = run_dir / "coding_stage" / "submission.tar.gz"
    if _should_skip_run(run_dir=run_dir, submission_path=submission_path, force=force):
        return run_dir

    design_dir = run_dir / "design_stage"
    coding_dir = run_dir / "coding_stage"
    design_bundle_dir = design_dir / "output" / "design_bundle"
    coding_workspace_dir = coding_dir / "output" / "workspace"

    if run_dir.exists() and not force and run_id is None:
        failure = _read_run_failure(run_dir)
        if failure:
            raise FileExistsError(
                f"Run directory already exists with failure {failure.get('error_code')}: {run_dir}. "
                "Pass --force to retry."
            )
        raise FileExistsError(f"Run directory already exists: {run_dir}. Pass --force to replace it.")
    shutil.rmtree(run_dir, ignore_errors=True)

    task = yaml.safe_load(task_yaml.read_text())
    img = _task_image_for_task_id(task_id)

    try:
        _prepare_stage(design_dir, DESIGN_SYSTEM_PROMPT, DESIGN_PROMPT)
        _run_stage(
            stage="design",
            stage_dir=design_dir,
            model_profile=model_profile,
            instance_id=instance_id,
            task_image=img,
            preload_dir=None,
        )

        _prepare_stage(coding_dir, CODING_SYSTEM_PROMPT, CODING_PROMPT)
        preload_dir = coding_dir / "preload"
        shutil.rmtree(preload_dir, ignore_errors=True)
        preload_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(design_bundle_dir, preload_dir / "design_bundle")

        _run_stage(
            stage="coding",
            stage_dir=coding_dir,
            model_profile=model_profile,
            instance_id=instance_id,
            task_image=img,
            preload_dir=preload_dir,
        )

        if not (coding_workspace_dir / "compile.sh").exists():
            raise RuntimeError(f"Coding stage did not produce compile.sh under {coding_workspace_dir}")

        submission_archive = coding_dir / "submission.tar.gz"
        _tar_workspace(coding_workspace_dir, submission_archive)

        design_cost = _extract_stage_cost(design_dir, "design", model_slug)
        coding_cost = _extract_stage_cost(coding_dir, "coding", model_slug)
        metadata = {
            "task_id": task_id,
            "instance_id": instance_id,
            "model_slug": model_slug,
            "task_image": img,
            "task_yaml": str(task_yaml),
            "difficulty": task.get("difficulty"),
            "design_bundle": str(design_bundle_dir),
            "submission_archive": str(submission_archive),
            "design_cost": design_cost["cost"],
            "design_api_calls": design_cost["api_calls"],
            "coding_cost": coding_cost["cost"],
            "coding_api_calls": coding_cost["api_calls"],
            "total_cost": design_cost["cost"] + coding_cost["cost"],
            "total_api_calls": design_cost["api_calls"] + coding_cost["api_calls"],
        }
        (run_dir / "run_manifest.json").write_text(json.dumps(metadata, indent=2))
        _write_eval_outbox(
            run_dir=run_dir,
            runs_dir=output_root.resolve(),
            submission_path=submission_archive,
            instance_id=task_id,
        )
    except Exception as e:
        error_code = _error_code_from_exception(e)
        _write_run_failure(run_dir, error_code=error_code, error=_format_exception(e))
        raise

    return run_dir


def _run_qpm_review_task(
    *,
    task_id: str,
    model_profile: str,
    output_root: Path,
    force: bool,
    run_id: int | None = None,
) -> Path:
    task_yaml = TASKS_DIR / task_id / "task.yaml"
    if not task_yaml.exists():
        raise FileNotFoundError(f"Task YAML not found: {task_yaml}")

    instance_id = task_id.replace("__", "_1776_")
    model_slug = model_profile or os.environ.get("PROGRAMBENCH_MINI_MODEL", "unknown")
    root = output_root.resolve() / "qpm-review" / model_slug
    task_dir = root / task_id

    if run_id is not None:
        run_num = run_id
        run_dir = task_dir / f"run-{run_num}"
    else:
        run_num = _next_run_number(task_dir)
        run_dir = task_dir / f"run-{run_num}"

    submission_path = run_dir / "review_stage" / "submission.tar.gz"
    if _should_skip_run(run_dir=run_dir, submission_path=submission_path, force=force):
        return run_dir

    implementation_dir = run_dir / "implementation_stage"
    review_dir = run_dir / "review_stage"
    implementation_workspace_dir = implementation_dir / "output" / "workspace"
    review_workspace_dir = review_dir / "output" / "workspace"

    if run_dir.exists() and not force and run_id is None:
        failure = _read_run_failure(run_dir)
        if failure:
            raise FileExistsError(
                f"Run directory already exists with failure {failure.get('error_code')}: {run_dir}. "
                "Pass --force to retry."
            )
        raise FileExistsError(f"Run directory already exists: {run_dir}. Pass --force to replace it.")
    shutil.rmtree(run_dir, ignore_errors=True)

    task = yaml.safe_load(task_yaml.read_text())
    img = _task_image_for_task_id(task_id)

    try:
        _prepare_stage(implementation_dir, QPM_IMPLEMENTATION_SYSTEM_PROMPT, QPM_IMPLEMENTATION_PROMPT)
        _run_stage(
            stage="qpm_implementation",
            stage_dir=implementation_dir,
            model_profile=model_profile,
            instance_id=instance_id,
            task_image=img,
            preload_dir=None,
        )

        _require_submission_workspace(
            "QPM implementation",
            implementation_workspace_dir,
            "qpm_implementation",
        )

        _prepare_stage(review_dir, QPM_REVIEW_SYSTEM_PROMPT, QPM_REVIEW_PROMPT)
        preload_workspace_dir = review_dir / "preload" / "workspace"
        _copy_workspace_for_review(implementation_workspace_dir, preload_workspace_dir)

        _run_stage(
            stage="qpm_review",
            stage_dir=review_dir,
            model_profile=model_profile,
            instance_id=instance_id,
            task_image=img,
            preload_dir=preload_workspace_dir,
        )

        _require_submission_workspace(
            "QPM review",
            review_workspace_dir,
            "qpm_review",
        )

        submission_archive = review_dir / "submission.tar.gz"
        _tar_workspace(
            review_workspace_dir,
            submission_archive,
            exclude_names=QPM_INTERNAL_ARTIFACTS,
            exclude_predicate=_is_saved_executable_artifact,
        )

        implementation_cost = _extract_stage_cost(implementation_dir, "qpm_implementation", model_slug)
        review_cost = _extract_stage_cost(review_dir, "qpm_review", model_slug)
        metadata = {
            "task_id": task_id,
            "instance_id": instance_id,
            "model_slug": model_slug,
            "mode": "qpm-review",
            "task_image": img,
            "task_yaml": str(task_yaml),
            "difficulty": task.get("difficulty"),
            "submission_archive": str(submission_archive),
            "implementation_cost": implementation_cost["cost"],
            "implementation_api_calls": implementation_cost["api_calls"],
            "review_cost": review_cost["cost"],
            "review_api_calls": review_cost["api_calls"],
            "total_cost": implementation_cost["cost"] + review_cost["cost"],
            "total_api_calls": implementation_cost["api_calls"] + review_cost["api_calls"],
            "probe_only": True,
            "probe_task_set_size": len(QPM_REVIEW_PROBE_TASKS),
        }
        (run_dir / "run_manifest.json").write_text(json.dumps(metadata, indent=2))
        _write_eval_outbox(
            run_dir=run_dir,
            runs_dir=output_root.resolve(),
            submission_path=submission_archive,
            instance_id=task_id,
        )
    except Exception as e:
        error_code = _error_code_from_exception(e)
        _write_run_failure(run_dir, error_code=error_code, error=_format_exception(e))
        raise

    return run_dir


def _run_qpm_reconcile_task(
    *,
    task_id: str,
    model_profile: str,
    output_root: Path,
    force: bool,
    run_id: int | None = None,
    maintainable_runs_root: Path | None = None,
    maintainable_run_id: int = 1,
) -> Path:
    task_yaml = TASKS_DIR / task_id / "task.yaml"
    if not task_yaml.exists():
        raise FileNotFoundError(f"Task YAML not found: {task_yaml}")
    if maintainable_runs_root is None:
        raise StageArtifactError(
            "qpm_reconcile_source_root_missing",
            "qpm-reconcile requires --maintainable-runs-root",
        )

    instance_id = task_id.replace("__", "_1776_")
    model_slug = model_profile or os.environ.get("PROGRAMBENCH_MINI_MODEL", "unknown")
    root = output_root.resolve() / "qpm-reconcile" / model_slug
    task_dir = root / task_id
    run_num = run_id if run_id is not None else _next_run_number(task_dir)
    run_dir = task_dir / f"run-{run_num}"
    submission_path = run_dir / "final_stage" / "submission.tar.gz"
    if _should_skip_run(run_dir=run_dir, submission_path=submission_path, force=force):
        return run_dir

    source_run_id = maintainable_run_id
    source_workspace = (
        maintainable_runs_root.resolve()
        / "maintainable"
        / model_slug
        / task_id
        / f"run-{source_run_id}"
        / "maintainable_stage"
        / "output"
        / "workspace"
    )
    _require_submission_workspace("Maintainable source", source_workspace, "qpm_reconcile_source")

    if run_dir.exists() and not force and run_id is None:
        raise FileExistsError(f"Run directory already exists: {run_dir}. Pass --force to replace it.")
    shutil.rmtree(run_dir, ignore_errors=True)

    task = yaml.safe_load(task_yaml.read_text())
    task_image = _task_image_for_task_id(task_id)
    source_snapshot = run_dir / "source_snapshot" / "workspace"
    audit_dir = run_dir / "audit_stage"
    repair_dir = run_dir / "repair_stage"
    final_dir = run_dir / "final_stage"
    final_workspace = final_dir / "output" / "workspace"
    hard_rejection_reasons: list[str] = []
    review_warnings: list[str] = []

    try:
        _copy_workspace_for_review(source_workspace, source_snapshot)
        _require_submission_workspace("Maintainable source snapshot", source_snapshot, "qpm_reconcile_source")
        source_hashes = _workspace_file_hashes(source_snapshot)
        (run_dir / "source_snapshot" / "source_inventory.json").write_text(
            json.dumps({"source_workspace": str(source_workspace), "file_hashes": source_hashes}, indent=2)
        )

        audit_plan: _ReconcileAuditPlan | None = None
        try:
            _prepare_stage(audit_dir, QPM_RECONCILE_AUDIT_SYSTEM_PROMPT, QPM_RECONCILE_AUDIT_PROMPT)
            audit_preload = audit_dir / "preload" / "workspace"
            _copy_workspace_for_review(source_snapshot, audit_preload)
            _run_stage(
                stage="qpm_reconcile_audit",
                stage_dir=audit_dir,
                model_profile=model_profile,
                instance_id=instance_id,
                task_image=task_image,
                preload_dir=audit_preload,
            )
            audit_workspace = audit_dir / "output" / "workspace"
            _require_submission_workspace("QPM reconciliation audit", audit_workspace, "qpm_reconcile_audit")
            audit_plan_path = audit_workspace / "quality_plan" / "review_plan.json"
            audit_plan = _load_reconcile_audit_plan(audit_plan_path, source_snapshot)
            review_warnings.extend(_reconcile_audit_warnings(audit_plan, source_snapshot))
            validated_plan_path = audit_dir / "validated_review_plan.json"
            validated_plan_path.write_text(audit_plan.model_dump_json(indent=2))
        except Exception as error:
            review_warnings.append(f"audit stage did not produce a usable repair plan: {_format_exception(error)}")

        repair_workspace: Path | None = None
        change_summary = {"added": [], "removed": [], "modified": [], "unplanned_files": []}
        if audit_plan is not None:
            try:
                _prepare_stage(repair_dir, QPM_REVIEW_SYSTEM_PROMPT, QPM_RECONCILE_REPAIR_PROMPT)
                repair_preload = repair_dir / "preload" / "workspace"
                _copy_workspace_for_review(source_snapshot, repair_preload)
                repair_plan_dir = repair_preload / "quality_plan"
                repair_plan_dir.mkdir(parents=True, exist_ok=True)
                (repair_plan_dir / "review_plan.json").write_text(audit_plan.model_dump_json(indent=2))
                _run_stage(
                    stage="qpm_reconcile_repair",
                    stage_dir=repair_dir,
                    model_profile=model_profile,
                    instance_id=instance_id,
                    task_image=task_image,
                    preload_dir=repair_preload,
                )
                repair_workspace = repair_dir / "output" / "workspace"
                _require_submission_workspace("QPM reconciliation repair", repair_workspace, "qpm_reconcile_repair")

                try:
                    change_summary = _workspace_change_summary(source_snapshot, repair_workspace)
                    changed_files = set(
                        change_summary["added"] + change_summary["removed"] + change_summary["modified"]
                    )
                    planned_files = {path for finding in audit_plan.findings for path in finding.affected_files}
                    change_summary["unplanned_files"] = sorted(changed_files - planned_files)
                    (repair_dir / "change_summary.json").write_text(json.dumps(change_summary, indent=2))

                    repair_report = None
                    try:
                        repair_report = _load_reconcile_repair_report(
                            repair_workspace / "quality_plan" / "repair_report.json",
                            audit_plan,
                        )
                    except Exception as error:
                        review_warnings.append(f"repair report could not be validated: {_format_exception(error)}")
                    if not audit_plan.findings and changed_files:
                        review_warnings.append("audit recommended no changes, but repair modified production files")
                    if repair_report is not None:
                        review_warnings.extend(
                            _reconcile_repair_report_warnings(repair_report, audit_plan, change_summary)
                        )
                except Exception as error:
                    review_warnings.append(f"repair traceability checks could not complete: {_format_exception(error)}")

                try:
                    gate_result = _run_reconcile_acceptance_gate(
                        task_image=task_image,
                        workspace_dir=repair_workspace,
                        gate_dir=run_dir / "acceptance_gate",
                    )
                    if not gate_result["passed"]:
                        hard_rejection_reasons.append("final acceptance gate confirmed an unusable repair")
                except Exception as error:
                    review_warnings.append(f"final acceptance gate could not complete: {_format_exception(error)}")
            except Exception as error:
                hard_rejection_reasons.append(
                    f"repair stage did not produce a usable workspace: {_format_exception(error)}"
                )

        accepted = repair_workspace is not None and not hard_rejection_reasons
        selected_workspace = repair_workspace if accepted else source_snapshot
        _copy_workspace_for_review(selected_workspace, final_workspace)
        metadata_workspace = repair_workspace if accepted else source_workspace
        _copy_git_metadata(metadata_workspace, final_workspace)
        for internal_name in QPM_INTERNAL_ARTIFACTS:
            shutil.rmtree(final_workspace / internal_name, ignore_errors=True)
        _require_submission_workspace("QPM reconciliation final", final_workspace, "qpm_reconcile_final")

        if accepted:
            review_status = "accepted_with_warnings" if review_warnings else "accepted"
        elif audit_plan is None:
            review_status = "audit_unavailable_fallback"
        else:
            review_status = "review_rejected_fallback"
        submission_archive = final_dir / "submission.tar.gz"
        _tar_workspace(
            final_workspace,
            submission_archive,
            exclude_names=QPM_RECONCILE_SUBMISSION_EXCLUDES,
            exclude_predicate=_is_saved_executable_artifact,
        )

        audit_cost = _extract_stage_cost(audit_dir, "qpm_reconcile_audit", model_slug)
        repair_cost = _extract_stage_cost(repair_dir, "qpm_reconcile_repair", model_slug)
        metadata = {
            "task_id": task_id,
            "instance_id": instance_id,
            "model_slug": model_slug,
            "mode": "qpm-reconcile",
            "task_image": task_image,
            "task_yaml": str(task_yaml),
            "difficulty": task.get("difficulty"),
            "source_mode": "maintainable",
            "source_run_id": source_run_id,
            "source_workspace": str(source_workspace),
            "submission_archive": str(submission_archive),
            "review_status": review_status,
            "hard_rejection_reasons": hard_rejection_reasons,
            "review_warnings": review_warnings,
            "rejection_reasons": hard_rejection_reasons,
            "audit_findings": len(audit_plan.findings) if audit_plan is not None else 0,
            "change_summary": change_summary,
            "audit_cost": audit_cost["cost"],
            "audit_api_calls": audit_cost["api_calls"],
            "repair_cost": repair_cost["cost"],
            "repair_api_calls": repair_cost["api_calls"],
            "total_cost": audit_cost["cost"] + repair_cost["cost"],
            "total_api_calls": audit_cost["api_calls"] + repair_cost["api_calls"],
            "probe_only": True,
            "probe_task_set_size": len(QPM_RECONCILE_PROBE_TASKS),
        }
        (run_dir / "run_manifest.json").write_text(json.dumps(metadata, indent=2))
        _write_eval_outbox(
            run_dir=run_dir,
            runs_dir=output_root.resolve(),
            submission_path=submission_archive,
            instance_id=task_id,
        )
    except Exception as error:
        _write_run_failure(
            run_dir,
            error_code=_error_code_from_exception(error),
            error=_format_exception(error),
        )
        raise

    return run_dir


def _run_maintainable_review_task(
    *,
    task_id: str,
    model_profile: str,
    output_root: Path,
    force: bool,
    run_id: int | None = None,
    maintainable_runs_root: Path | None = None,
    maintainable_run_id: int = 1,
) -> Path:
    task_yaml = TASKS_DIR / task_id / "task.yaml"
    if not task_yaml.exists():
        raise FileNotFoundError(f"Task YAML not found: {task_yaml}")
    if maintainable_runs_root is None:
        raise StageArtifactError(
            "maintainable_review_source_root_missing",
            "maintainable-review requires --maintainable-runs-root",
        )

    instance_id = task_id.replace("__", "_1776_")
    model_slug = model_profile or os.environ.get("PROGRAMBENCH_MINI_MODEL", "unknown")
    root = output_root.resolve() / "maintainable-review" / model_slug
    task_dir = root / task_id
    run_num = run_id if run_id is not None else _next_run_number(task_dir)
    run_dir = task_dir / f"run-{run_num}"
    submission_path = run_dir / "final_stage" / "submission.tar.gz"
    if _should_skip_run(run_dir=run_dir, submission_path=submission_path, force=force):
        return run_dir

    source_run_id = maintainable_run_id
    source_workspace = _maintainable_source_workspace(
        runs_root=maintainable_runs_root,
        model_slug=model_slug,
        task_id=task_id,
        run_id=source_run_id,
    )
    _require_submission_workspace("Maintainable source", source_workspace, "maintainable_review_source")

    if run_dir.exists() and not force and run_id is None:
        raise FileExistsError(f"Run directory already exists: {run_dir}. Pass --force to replace it.")
    shutil.rmtree(run_dir, ignore_errors=True)

    task = yaml.safe_load(task_yaml.read_text())
    task_image = _task_image_for_task_id(task_id)
    source_snapshot = run_dir / "source_snapshot" / "workspace"
    review_plan_dir = run_dir / "review_plan_stage"
    review_dir = run_dir / "review_stage"
    final_dir = run_dir / "final_stage"
    final_workspace = final_dir / "output" / "workspace"
    review_warnings: list[str] = []
    fallback_reason = ""
    review_status = "accepted"
    review_plan: dict[str, Any] = {"decision": "no_change", "candidate_issues": []}
    review_plan_cost = {"cost": 0.0, "api_calls": 0, "usage": {}}
    change_summary = {"added": [], "removed": [], "modified": []}

    try:
        _copy_workspace_for_review(source_workspace, source_snapshot)
        _require_submission_workspace("Maintainable source snapshot", source_snapshot, "maintainable_review_source")
        (run_dir / "source_snapshot" / "source_inventory.json").write_text(
            json.dumps(
                {
                    "source_workspace": str(source_workspace),
                    "file_hashes": _workspace_file_hashes(source_snapshot),
                },
                indent=2,
            )
        )

        selected_workspace = source_snapshot
        review_workspace: Path | None = None
        try:
            review_plan, review_plan_cost = _run_maintainable_llm_review(
                task_id=task_id,
                model_profile=model_profile,
                source_workspace=source_snapshot,
                review_plan_dir=review_plan_dir,
            )
            if review_plan.get("decision") == "no_change" or not review_plan.get("candidate_issues"):
                review_status = "review_plan_no_change"
                selected_workspace = source_snapshot
            else:
                _prepare_stage(review_dir, MAINTAINABLE_REVIEW_SYSTEM_PROMPT, MAINTAINABLE_REVIEW_PROMPT)
                review_preload = review_dir / "preload" / "workspace"
                _copy_workspace_for_review(source_snapshot, review_preload)
                review_plan_preload = review_preload / "quality_plan"
                review_plan_preload.mkdir(parents=True, exist_ok=True)
                (review_plan_preload / "review_plan.json").write_text(json.dumps(review_plan, indent=2))
                _run_stage(
                    stage="maintainable_review",
                    stage_dir=review_dir,
                    model_profile=model_profile,
                    instance_id=instance_id,
                    task_image=task_image,
                    preload_dir=review_preload,
                )
                review_workspace = review_dir / "output" / "workspace"
                _require_submission_workspace(
                    "Maintainable review",
                    review_workspace,
                    "maintainable_review",
                )
                selected_workspace = review_workspace
                change_summary = _workspace_change_summary(source_snapshot, review_workspace)
                review_warnings.extend(_maintainable_review_record_warnings(review_workspace))
        except Exception as error:
            fallback_reason = _format_exception(error)
            review_warnings.append(f"review plan or repair stage did not produce a usable workspace: {fallback_reason}")
            review_status = "review_unavailable_fallback"
            selected_workspace = source_snapshot

        if review_status == "accepted" and review_warnings:
            review_status = "accepted_with_warnings"

        _copy_workspace_for_review(selected_workspace, final_workspace)
        _copy_git_metadata(source_workspace, final_workspace)
        for internal_name in QPM_INTERNAL_ARTIFACTS:
            shutil.rmtree(final_workspace / internal_name, ignore_errors=True)
        _require_submission_workspace("Maintainable review final", final_workspace, "maintainable_review_final")

        submission_archive = final_dir / "submission.tar.gz"
        _tar_workspace(
            final_workspace,
            submission_archive,
            exclude_names=QPM_RECONCILE_SUBMISSION_EXCLUDES,
            exclude_predicate=_is_saved_executable_artifact,
        )

        review_cost = _extract_stage_cost(review_dir, "maintainable_review", model_slug)
        total_cost = review_plan_cost["cost"] + review_cost["cost"]
        total_api_calls = review_plan_cost["api_calls"] + review_cost["api_calls"]
        metadata = {
            "task_id": task_id,
            "instance_id": instance_id,
            "model_slug": model_slug,
            "mode": "maintainable-review",
            "task_image": task_image,
            "task_yaml": str(task_yaml),
            "difficulty": task.get("difficulty"),
            "source_mode": "maintainable",
            "source_run_id": source_run_id,
            "source_workspace": str(source_workspace),
            "submission_archive": str(submission_archive),
            "review_status": review_status,
            "review_plan": review_plan,
            "review_warnings": review_warnings,
            "fallback_reason": fallback_reason,
            "change_summary": change_summary,
            "review_plan_cost": review_plan_cost["cost"],
            "review_plan_api_calls": review_plan_cost["api_calls"],
            "review_plan_usage": review_plan_cost.get("usage", {}),
            "review_cost": review_cost["cost"],
            "review_api_calls": review_cost["api_calls"],
            "total_cost": total_cost,
            "total_api_calls": total_api_calls,
            "probe_only": True,
            "probe_task_set_size": len(MAINTAINABLE_REVIEW_PROBE_TASKS),
        }
        (run_dir / "run_manifest.json").write_text(json.dumps(metadata, indent=2))
        _write_eval_outbox(
            run_dir=run_dir,
            runs_dir=output_root.resolve(),
            submission_path=submission_archive,
            instance_id=task_id,
        )
    except Exception as error:
        _write_run_failure(
            run_dir,
            error_code=_error_code_from_exception(error),
            error=_format_exception(error),
        )
        raise

    return run_dir


def _write_eval_outbox(
    *,
    run_dir: Path,
    runs_dir: Path,
    submission_path: Path,
    instance_id: str,
) -> None:
    import hashlib

    from carrybench_stage1.distributed.outbox import build_outbox, write_outbox
    from carrybench_stage1.distributed.reconcile import post_job

    outbox = build_outbox(
        run_dir=run_dir,
        runs_dir=runs_dir,
        submission_path=submission_path,
        instance_id=instance_id,
    )
    write_outbox(run_dir, outbox)

    coordinator_url = os.environ.get("PROGRAMBENCH_COORDINATOR_URL", "")
    if coordinator_url:
        from carrybench_stage1.distributed.outbox import outbox_to_job_spec

        spec = outbox_to_job_spec(outbox)
        key = hashlib.sha256(spec.ft_submission_path.encode()).hexdigest()
        post_job(coordinator_url=coordinator_url, spec=spec, idempotency_key=key)


def _discover_tasks(
    *,
    task_ids: list[str] | None,
    difficulty: str | None,
) -> list[str]:
    if task_ids:
        for tid in task_ids:
            if not (TASKS_DIR / tid / "task.yaml").exists():
                raise SystemExit(f"Task not found: {tid}")
        return task_ids

    task_dirs = sorted(
        d for d in TASKS_DIR.iterdir()
        if d.is_dir() and (d / "task.yaml").exists()
    )
    discovered = []
    for d in task_dirs:
        if difficulty:
            task_config = yaml.safe_load((d / "task.yaml").read_text())
            if task_config.get("difficulty") != difficulty:
                continue
        discovered.append(d.name)

    if not discovered:
        raise SystemExit("No tasks found matching the given filters.")
    return discovered


@dataclass
class _TaskRunConfig:
    mode: str
    model_profile: str
    output_root: Path
    force: bool
    run_id: int | None
    maintainable_runs_root: Path | None = None
    maintainable_run_id: int = 1


_RUN_FN_BY_MODE = {
    "baseline": _run_baseline_task,
    "maintainable": _run_maintainable_task,
    "interleaved": _run_interleaved_task,
    "two-stage": _run_two_stage_task,
    "qpm-review": _run_qpm_review_task,
    "qpm-reconcile": _run_qpm_reconcile_task,
    "maintainable-review": _run_maintainable_review_task,
}


def _run_task_wrapper(cfg: _TaskRunConfig, task_id: str) -> dict:
    start = time.time()
    model_slug = cfg.model_profile or os.environ.get("PROGRAMBENCH_MINI_MODEL", "unknown")
    task_dir = cfg.output_root.resolve() / cfg.mode / model_slug / task_id
    lock_subject = task_dir / (f"run-{cfg.run_id}" if cfg.run_id is not None else ".next-run")
    try:
        with _run_directory_lock(task_dir, lock_subject):
            run_fn = _RUN_FN_BY_MODE[cfg.mode]
            kwargs = {
                "task_id": task_id,
                "model_profile": cfg.model_profile,
                "output_root": cfg.output_root,
                "force": cfg.force,
                "run_id": cfg.run_id,
            }
            if cfg.mode in MODES_REQUIRE_MAINTAINABLE_SOURCE:
                kwargs.update(
                    {
                        "maintainable_runs_root": cfg.maintainable_runs_root,
                        "maintainable_run_id": cfg.maintainable_run_id,
                    }
                )
            run_dir = Path(run_fn(**kwargs))
        elapsed = time.time() - start
        submission = _submission_path(cfg.mode, run_dir)
        failure = _read_run_failure(run_dir)
        skipped = failure is not None and not submission.exists()
        if not submission.exists() and failure is None:
            error = f"Runner returned without producing submission archive: {submission}"
            _write_run_failure(run_dir, error_code="missing_submission", error=error)
            return {
                "task_id": task_id,
                "success": False,
                "skipped": False,
                "elapsed": round(elapsed, 1),
                "run_dir": str(run_dir),
                "error": error,
                "error_code": "missing_submission",
                "cost": _cost_from_run_dir(run_dir, model_slug),
                "api_calls": 0,
            }
        cost = _cost_from_run_dir(run_dir, model_slug)
        api_calls = _api_calls_from_stage_trajs(run_dir)
        manifest_path = run_dir / "run_manifest.json"
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text())
                api_calls = manifest.get(
                    "total_api_calls"
                    if cfg.mode in {"two-stage", "qpm-review", "qpm-reconcile", "maintainable-review"}
                    else "api_calls",
                    0,
                )
            except (json.JSONDecodeError, OSError):
                pass
        return {
            "task_id": task_id,
            "success": True,
            "skipped": skipped,
            "elapsed": round(elapsed, 1),
            "run_dir": str(run_dir),
            "error": failure["error"] if skipped else "",
            "error_code": failure["error_code"] if skipped else "",
            "cost": cost,
            "api_calls": api_calls,
        }
    except Exception as e:
        elapsed = time.time() - start
        expected_run_dir = lock_subject if lock_subject.name.startswith("run-") else Path("")
        failure = _read_run_failure(expected_run_dir) if expected_run_dir else None
        error_code = failure["error_code"] if failure else _error_code_from_exception(e)
        error = failure["error"] if failure else str(e)
        return {
            "task_id": task_id,
            "success": False,
            "elapsed": round(elapsed, 1),
            "run_dir": str(expected_run_dir) if expected_run_dir else "",
            "error": error,
            "error_code": error_code,
            "skipped": False,
            "cost": _cost_from_run_dir(expected_run_dir, model_slug) if expected_run_dir else 0.0,
            "api_calls": _api_calls_from_stage_trajs(expected_run_dir) if expected_run_dir else 0,
        }


def run_generate_batch(
    *,
    model_profile: str,
    mode: str | None = None,
    task_ids: list[str] | None = None,
    difficulty: str | None = None,
    output_root: Path | str = Path("bench_runs"),
    workers: int = 1,
    run_id: int | None = None,
    force: bool = False,
    dry_run: bool = False,
    maintainable_runs_root: Path | str | None = None,
    maintainable_run_id: int = 1,
) -> None:
    load_project_dotenv()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    output_root = Path(output_root)
    maintainable_runs_root = Path(maintainable_runs_root) if maintainable_runs_root is not None else None

    if mode in FIXED_PROBE_TASKS_BY_MODE:
        if difficulty is not None:
            raise SystemExit(f"{mode} runs only the fixed probe task set; --difficulty is not supported")
        probe_tasks = FIXED_PROBE_TASKS_BY_MODE[mode]
        allowed = set(probe_tasks)
        if task_ids:
            invalid = sorted(set(task_ids) - allowed)
            if invalid:
                raise SystemExit(
                    f"{mode} only supports the fixed probe task set; invalid task(s): "
                    + ", ".join(invalid)
                )
            discovered = list(task_ids)
        else:
            discovered = list(probe_tasks)
        for tid in discovered:
            if not (TASKS_DIR / tid / "task.yaml").exists():
                raise SystemExit(f"Task not found: {tid}")
        if mode in MODES_REQUIRE_MAINTAINABLE_SOURCE and maintainable_runs_root is None:
            raise SystemExit(f"{mode} requires --maintainable-runs-root")
    else:
        discovered = _discover_tasks(task_ids=task_ids, difficulty=difficulty)
    modes = [mode] if mode else list(DEFAULT_GENERATION_MODES)
    log.info("Found %d task(s) to run in %s mode(s)", len(discovered), " + ".join(modes))

    if dry_run:
        print("Tasks to run:")
        for tid in discovered:
            print(f"  {tid}")
        print(f"\nMode(s): {', '.join(modes)} | Workers: {workers} | Model: {model_profile}")
        return

    if mode in MODES_REQUIRE_MAINTAINABLE_SOURCE:
        missing_sources = []
        for task_id in discovered:
            source_workspace = _maintainable_source_workspace(
                runs_root=maintainable_runs_root,
                model_slug=model_profile,
                task_id=task_id,
                run_id=maintainable_run_id,
            )
            if not source_workspace.is_dir() or not (source_workspace / "compile.sh").is_file():
                missing_sources.append((task_id, source_workspace))
        if missing_sources:
            lines = [f"{mode} requires every selected maintainable source workspace before launch."]
            lines.extend(f"  {task_id}: {path}" for task_id, path in missing_sources)
            raise SystemExit("\n".join(lines))

    if mode in FIXED_PROBE_TASKS_BY_MODE:
        missing_images = _missing_task_images(discovered)
        if missing_images:
            lines = [
                f"{mode} requires all selected fixed-probe Docker images to exist before launch.",
                "Missing image(s):",
            ]
            lines.extend(f"  {task_id}: {image}" for task_id, image in missing_images)
            raise SystemExit("\n".join(lines))

    all_results: dict[str, list[dict]] = {}

    for run_mode in modes:
        log.info("=== Running mode: %s ===", run_mode)
        cfg = _TaskRunConfig(
            mode=run_mode,
            model_profile=model_profile,
            output_root=output_root,
            force=force,
            run_id=run_id,
            maintainable_runs_root=maintainable_runs_root,
            maintainable_run_id=maintainable_run_id,
        )
        results: list[dict] = []

        if workers <= 1:
            for i, tid in enumerate(discovered, 1):
                log.info("[%d/%d] Running %s (%s) ...", i, len(discovered), tid, run_mode)
                r = _run_task_wrapper(cfg, tid)
                results.append(r)
                status = "SKIP" if r.get("skipped") else ("OK" if r["success"] else "FAIL")
                log.info("[%d/%d] %s -> %s (%.1fs)", i, len(discovered), tid, status, r["elapsed"])
        else:
            with ProcessPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(_run_task_wrapper, cfg, tid): tid
                    for tid in discovered
                }
                for future in as_completed(futures):
                    tid = futures[future]
                    r = future.result()
                    results.append(r)
                    status = "SKIP" if r.get("skipped") else ("OK" if r["success"] else "FAIL")
                    log.info("%s -> %s (%.1fs)", tid, status, r["elapsed"])

        results.sort(key=lambda r: discovered.index(r["task_id"]))
        n_ok = sum(1 for r in results if r["success"])
        n_fail = len(results) - n_ok
        total_cost = sum(r.get("cost", 0.0) for r in results)

        print("\n" + "=" * 60)
        print(
            f"BATCH SUMMARY ({run_mode}): {n_ok}/{len(results)} succeeded, "
            f"{n_fail} failed, total cost: ${total_cost:.4f}"
        )
        print("=" * 60)
        for r in results:
            status = "SKIP" if r.get("skipped") else ("OK" if r["success"] else "FAIL")
            cost_str = f", ${r['cost']:.4f}" if r.get("cost", 0) > 0 else ""
            print(f"  [{status}] {r['task_id']} ({r['elapsed']}s{cost_str})")
            if r.get("skipped") and r.get("error_code"):
                print(f"         [{r['error_code']}] {r['error'][:200]}")
            elif not r["success"] and r["error"]:
                code = r.get("error_code") or ""
                prefix = f"[{code}] " if code else ""
                print(f"         {prefix}{r['error'][:200]}")
        print()

        all_results[run_mode] = results

    if any(sum(1 for r in rs if not r["success"]) > 0 for rs in all_results.values()):
        sys.exit(1)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Unified batch runner for ProgramBench generation modes.",
    )
    parser.add_argument(
        "--mode",
        choices=list(GENERATION_MODES),
        default=None,
        help="Which pipeline to run. If omitted, baseline and two-stage are run.",
    )
    parser.add_argument(
        "--model-profile",
        required=True,
        help="Model profile name from models.yaml",
    )
    parser.add_argument(
        "--task-ids",
        nargs="+",
        default=None,
        help="Specific task IDs to run. If omitted, all tasks (or --difficulty filtered) are used.",
    )
    parser.add_argument(
        "--difficulty",
        default=None,
        help="Only run tasks with this difficulty (e.g. easy, medium, hard). Ignored if --task-ids is set.",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path("bench_runs"),
        help="Root directory for run outputs.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Number of parallel workers. 1 = sequential.",
    )
    parser.add_argument(
        "--run-id",
        type=int,
        default=None,
        help="Specify a run ID (e.g. 3). Skip when submission.tar.gz or run_failure.json exists; use --force to retry failures.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing run directories.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the tasks that would be run, then exit.",
    )
    parser.add_argument(
        "--maintainable-runs-root",
        type=Path,
        default=None,
        help="Existing runs root containing maintainable workspaces; required for qpm-reconcile and maintainable-review.",
    )
    parser.add_argument(
        "--maintainable-run-id",
        type=int,
        default=1,
        help="Maintainable run ID reused as the source input for maintainable-derived modes.",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    run_generate_batch(
        model_profile=args.model_profile,
        mode=args.mode,
        task_ids=args.task_ids,
        difficulty=args.difficulty,
        output_root=args.output_root,
        workers=args.workers,
        run_id=args.run_id,
        force=args.force,
        dry_run=args.dry_run,
        maintainable_runs_root=args.maintainable_runs_root,
        maintainable_run_id=args.maintainable_run_id,
    )


if __name__ == "__main__":
    main()
