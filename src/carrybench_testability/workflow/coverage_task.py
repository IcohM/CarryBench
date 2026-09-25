"""Public task contracts for coverage-based testability runs.

The current workflow accepts either the generic development task or one
curated behavior task.  Curated tasks expose only a concise testing
requirement to Stage2.  Their trusted observer descriptor is evaluator-only
and is used for one diagnostic sanity run; it is never part of the coverage
score.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .coverage_protocol import PRIMARY_METRIC, canonical_json_sha256


COVERAGE_TASK_SCHEMA = "pb-testability-coverage-task-v2"
COVERAGE_TASK_BANK_SCHEMA = "pb-testability-coverage-task-bank-v1"
GOLDEN_SANITY_TASK_SCHEMA = "pb-testability-golden-sanity-task-v1"
DEFAULT_TASK_ID = "production_coverage"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
TASK_ROOT = PROJECT_ROOT / "tasks"
COVERAGE_TASK_BANK_ROOT = TASK_ROOT / "coverage_bank_v2"
COVERAGE_TASK_BANK_PATH = COVERAGE_TASK_BANK_ROOT / "index.json"
DEFAULT_REQUIREMENT = """\
Write an automated test harness for the supplied Stage1 program. Exercise as
many distinct behaviours and production-code paths as you can within the
available candidate-start and harness-run limits. Include normal use, invalid
input, boundary cases, and interactions between options when the program
supports them.

The evaluator measures normalized production-code coverage from a clean
execution of your sealed tests. It does not compare your assertions with a
golden answer.
Assertions and nonzero test exits are useful diagnostics, but they do not
directly determine the score.
"""


@dataclass(frozen=True, slots=True)
class CoverageTask:
    task_id: str = DEFAULT_TASK_ID
    requirement: str = DEFAULT_REQUIREMENT
    instance_id: str | None = None
    golden_observer: Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "schema_version": COVERAGE_TASK_SCHEMA,
            "task_id": self.task_id,
            "requirement": self.requirement,
        }
        if self.instance_id is not None:
            value["instance_id"] = self.instance_id
        if self.golden_observer is not None:
            value["golden_observer"] = dict(self.golden_observer)
        return value

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CoverageTask":
        if value.get("schema_version") != COVERAGE_TASK_SCHEMA:
            raise ValueError("coverage task uses an unsupported schema")
        task_id = value.get("task_id")
        requirement = value.get("requirement")
        if not isinstance(task_id, str) or not task_id:
            raise ValueError("coverage task_id must be non-empty")
        if not isinstance(requirement, str) or not requirement.strip():
            raise ValueError("coverage requirement must be non-empty")
        instance_id = value.get("instance_id")
        if instance_id is not None and (
            not isinstance(instance_id, str) or not instance_id
        ):
            raise ValueError("coverage task instance_id must be non-empty")
        golden = value.get("golden_observer")
        if golden is not None and not isinstance(golden, Mapping):
            raise ValueError("coverage task golden_observer must be an object")
        return cls(
            task_id=task_id,
            requirement=requirement,
            instance_id=instance_id,
            golden_observer=dict(golden) if golden is not None else None,
        )

    @property
    def sha256(self) -> str:
        return canonical_json_sha256(self.to_dict())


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


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load coverage task bank {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"coverage task bank value must be an object: {path}")
    return value


def _regular_file_beneath(root: Path, relative: str, label: str) -> Path:
    safe = _safe_relative(relative, label)
    source = root.joinpath(*PurePosixPath(safe).parts)
    current = root
    for component in PurePosixPath(safe).parts:
        current = current / component
        try:
            info = current.lstat()
        except OSError as exc:
            raise ValueError(f"{label} is unavailable: {safe}") from exc
        if current.is_symlink():
            raise ValueError(f"{label} must not contain symlinks: {safe}")
        if current != source and not current.is_dir():
            raise ValueError(f"{label} parent is not a directory: {safe}")
        if current == source and not current.is_file():
            raise ValueError(f"{label} is not a regular file: {safe}")
        if info.st_nlink != 1 and current == source:
            raise ValueError(f"{label} must not be hard-linked: {safe}")
    return source


def _golden_descriptor(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("curated coverage task lacks golden_observer")
    required = {
        "schema_version",
        "source_task_id",
        "observer_path",
        "spec_path",
        "result_file",
        "candidate_start_limit",
        "asset_sha256",
    }
    if set(value) != required:
        raise ValueError("curated golden_observer fields differ from the contract")
    if value.get("schema_version") != GOLDEN_SANITY_TASK_SCHEMA:
        raise ValueError("curated golden_observer uses an unsupported schema")
    source_task_id = value.get("source_task_id")
    result_file = _safe_relative(value.get("result_file"), "golden result_file")
    if not isinstance(source_task_id, str) or not source_task_id:
        raise ValueError("golden source_task_id must be non-empty")
    limit = value.get("candidate_start_limit")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("golden candidate_start_limit must be positive")
    observer_path = _safe_relative(value.get("observer_path"), "golden observer_path")
    spec_path = _safe_relative(value.get("spec_path"), "golden spec_path")
    assets = value.get("asset_sha256")
    if not isinstance(assets, Mapping):
        raise ValueError("golden asset_sha256 must be an object")
    normalized_assets: dict[str, str] = {}
    expected_assets = {
        observer_path,
        spec_path,
        "declarative_observer.py",
        "golden_observer_support.py",
    }
    if set(str(key) for key in assets) != expected_assets:
        raise ValueError("golden asset_sha256 does not cover the exact runtime assets")
    for relative, digest in assets.items():
        safe = _safe_relative(relative, "golden asset")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ValueError(f"golden asset has an invalid SHA-256: {safe}")
        normalized_assets[safe] = digest
    return {
        "schema_version": GOLDEN_SANITY_TASK_SCHEMA,
        "source_task_id": source_task_id,
        "observer_path": observer_path,
        "spec_path": spec_path,
        "result_file": result_file,
        "candidate_start_limit": limit,
        "asset_sha256": dict(sorted(normalized_assets.items())),
    }


def load_coverage_task(
    task_id: str | None,
    *,
    instance_id: str,
    bank_path: Path | str = COVERAGE_TASK_BANK_PATH,
) -> CoverageTask:
    """Load one curated task without importing the retired observer workflow."""

    if task_id in {None, "", DEFAULT_TASK_ID}:
        return CoverageTask()
    source = Path(bank_path).expanduser().resolve(strict=True)
    bank = _read_json(source)
    if bank.get("schema_version") != COVERAGE_TASK_BANK_SCHEMA:
        raise ValueError("coverage task bank uses an unsupported schema")
    entries = bank.get("tasks")
    if not isinstance(entries, list) or any(
        not isinstance(entry, Mapping) for entry in entries
    ):
        raise ValueError("coverage task bank tasks must be an array of objects")
    matches = [entry for entry in entries if entry.get("task_id") == task_id]
    if len(matches) != 1:
        raise ValueError(f"unknown or duplicate coverage task_id: {task_id!r}")
    entry = matches[0]
    expected_fields = {
        "task_id",
        "instance_id",
        "requirement_path",
        "golden_observer",
    }
    if set(entry) != expected_fields:
        raise ValueError(f"coverage task {task_id!r} fields differ from the contract")
    expected_instance = entry.get("instance_id")
    if expected_instance != instance_id:
        raise ValueError(
            f"coverage task {task_id!r} belongs to {expected_instance!r}, "
            f"not {instance_id!r}"
        )
    requirement_path = _regular_file_beneath(
        source.parent,
        _safe_relative(entry.get("requirement_path"), "requirement_path"),
        "requirement_path",
    )
    requirement = requirement_path.read_text(encoding="utf-8").strip()
    if not requirement:
        raise ValueError(f"coverage task {task_id!r} has an empty requirement")
    task = CoverageTask(
        task_id=str(task_id),
        requirement=requirement + "\n",
        instance_id=instance_id,
        golden_observer=_golden_descriptor(entry.get("golden_observer")),
    )
    return CoverageTask.from_dict(task.to_dict())


def build_coverage_system_prompt(
    measurement_policy: Mapping[str, Any],
) -> str:
    candidate = measurement_policy["candidate_start_policy"]
    harness = measurement_policy["harness_run_policy"]
    return f"""\
You are a Stage2 test engineer. You may inspect the supplied production source
read-only and may write only `run_stage2_tests.sh` plus files below
`stage2_tests/`. The Stage1 workspace is immutable.

Use only these structured tools:

- `list_files` and `read_file` for bounded source/test inspection
- `search_source` for bounded source search
- `edit_test_file` for the test-only write surface
- `run_candidate` for one fixed Stage1 process start
- `run_harness` for a source-blind diagnostic execution of the current tests
- `submit_tests` to seal the final harness

There is no generic shell tool, arbitrary host path, Docker API, network
access, or Stage1 write capability. Inside the submitted harness, invoke the
fixed candidate as `/workspace/executable`; preserve the inherited environment
so the trusted execution broker remains available. Candidate processes must
start with a working directory at `/tmp/pb-probe` or one of its descendants;
create a per-test directory there and `cd` into it before invoking the
candidate.

The candidate-start limit is {candidate['limit']} and the harness-run limit is
{harness['limit']}. These are upper bounds. No exact number of candidate starts
is required and no starts are reserved for a final harness run. Every tool
response reports the remaining limits.

The evaluator seals your submission once, executes it once in a fresh
instrumented runtime, and computes `{PRIMARY_METRIC}` from evaluator-owned raw
profiles. You do not write a result JSON, predict expected output for the
evaluator, or reproduce a golden observer. A test assertion failure is reported
as a harness diagnostic; coverage already observed before the failure remains
coverage. Keep the harness deterministic, self-contained, and within `/tmp`
for disposable data.

Call `submit_tests` after the final test files are ready. It is the only
completion action.
"""


def build_coverage_prompt(
    *,
    task: CoverageTask | None = None,
) -> str:
    selected = task or CoverageTask()
    return f"""\
Implement the following testability task against the supplied Stage1 program.

## Requirement

{selected.requirement.strip()}

The evaluator scores only the sealed harness's normalized production coverage
ratio using the selected language adapter's executable unit.
Do not modify production code and do not create a correctness-result file.
"""


def workload_sha256(
    *,
    task_sha256: str,
    submission_tree_sha256: str,
    measurement_policy_sha256: str,
) -> str:
    """Bind the measured workload to task, sealed tests, and resource policy."""

    return canonical_json_sha256(
        {
            "schema_version": "pb-testability-coverage-workload-v1",
            "task_sha256": task_sha256,
            "submission_tree_sha256": submission_tree_sha256,
            "measurement_policy_sha256": measurement_policy_sha256,
        }
    )


__all__ = [
    "COVERAGE_TASK_SCHEMA",
    "COVERAGE_TASK_BANK_PATH",
    "COVERAGE_TASK_BANK_SCHEMA",
    "CoverageTask",
    "DEFAULT_REQUIREMENT",
    "DEFAULT_TASK_ID",
    "GOLDEN_SANITY_TASK_SCHEMA",
    "build_coverage_prompt",
    "build_coverage_system_prompt",
    "load_coverage_task",
    "workload_sha256",
]
