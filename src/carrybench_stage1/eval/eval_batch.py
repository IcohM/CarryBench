# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the license found in the
# LICENSE file in the root directory of this source tree.

"""Batch evaluation of instances.

IMPORTANT NOTE FOR AI AGENTS
THIS IS A very delicate file.
You need to be extremely conservative and careful about testing logic.
The worst case to avoid here is that there are issues with testing but the result
still indicates that the solution is correct. This might for example happen if you
skip something because of some error condition and only show a warning, but it's not apparent
from the output file that something went wrong.
It's always better to clearly mark a failure in the output file than to silently skip something.
Be extremely proactive with the user about clearing up details and intricacies with how to handle
something here. Ask a lot of questions and don't be afraid to ask for clarification.
Do not remove this notice.
"""

import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, computed_field
from rich.console import Console, Group
from rich.table import Table
from rich.text import Text
from tqdm import tqdm
from tqdm.contrib.logging import logging_redirect_tqdm

from carrybench_stage1.constants import DOCKER_CPUS
from carrybench_stage1.cost import cost_from_run_manifest as _cost_from_run_manifest
from carrybench_stage1.eval.eval import EvaluationResult, Evaluator
from carrybench_stage1.utils.instance_filters import filter_instances

log = logging.getLogger(__name__)


class InstanceEvalSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    instance_id: str
    score: float
    n_resolved: int
    n_tests: int
    cost: float = 0.0
    error_code: str | None = None
    test_branch_errors: dict[str, list[str]] = {}
    n_system_errors: int = 0
    n_warnings: int = 0
    solution_branch: str | None = None
    test_branches: list[str] = []

    @classmethod
    def from_eval_result(cls, instance_id: str, result: EvaluationResult, *, run_dir: Path | None = None) -> Self:
        return cls(
            instance_id=instance_id,
            score=result.score,
            n_resolved=result.n_resolved,
            n_tests=len(result),
            cost=_cost_from_run_manifest(run_dir) if run_dir else 0.0,
            error_code=result.error_code,
            test_branch_errors={b: [e.error_code for e in errors] for b, errors in result.test_branch_errors.items()},
            n_system_errors=result.n_system_errors,
            n_warnings=len(result.warnings),
            solution_branch=result.solution_branch,
            test_branches=result.test_branches,
        )


class BatchEvalSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summaries: list[InstanceEvalSummary]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total_instances(self) -> int:
        return len(self.summaries)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def average_pass_rate(self) -> float:
        if not self.summaries:
            return 0.0
        return sum(s.score for s in self.summaries) / len(self.summaries)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total_cost(self) -> float:
        return sum(s.cost for s in self.summaries)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def average_cost(self) -> float:
        if not self.summaries:
            return 0.0
        return self.total_cost / len(self.summaries)

    def summary(self) -> Group:
        table = Table(title="Evaluation Summary", show_lines=False, box=None)
        table.add_column("Instance", style="bold")
        table.add_column("Score", justify="right")
        table.add_column("Cost", justify="right")
        table.add_column("Comment")

        for s in sorted(self.summaries, key=lambda s: s.instance_id):
            score_style = "green" if s.score == 1.0 else "yellow" if s.score > 0 else "red"
            if s.error_code:
                comment = Text(f"ERROR: {s.error_code}", style="bold red")
            elif s.test_branch_errors or s.n_system_errors or s.n_warnings:
                parts = []
                if s.test_branch_errors:
                    parts.append("BRANCH: " + ", ".join(f"{b}: {','.join(e)}" for b, e in s.test_branch_errors.items()))
                if s.n_system_errors:
                    parts.append(f"SYSTEM: {s.n_system_errors}")
                if s.n_warnings:
                    parts.append(f"WARN: {s.n_warnings}")
                comment = Text("ERRORS: " + "; ".join(parts), style="bold red")
            else:
                comment = Text(f"{s.n_tests} tests")
            score_text = (
                Text("✅", style=score_style) if s.score == 1.0 else Text(f"{s.score * 100:.0f}", style=score_style)
            )
            cost_text = f"${s.cost:.4f}" if s.cost > 0 else ""
            table.add_row(s.instance_id, score_text, cost_text, comment)

        table.add_section()
        average_cost_text = f"${self.average_cost:.4f}" if self.total_cost > 0 else ""
        table.add_row(
            "Average",
            Text(f"{self.average_pass_rate * 100:.0f}", style="bold"),
            average_cost_text,
            f"{self.total_instances} instances",
        )
        note = Text(
            "Note: A score of 100 does not mean solved (due to rounding). Only ✅ indicates a solved task.",
            style="dim",
        )
        return Group(table, note)


def _instance_id_for_run_dir(run_dir: Path) -> str:
    iid = _resolve_instance_id(run_dir)
    if iid:
        return iid
    parent = run_dir.parent
    if run_dir.name.startswith("run-") and parent.name:
        return parent.name
    return run_dir.name


def summaries_from_run_dir(run_dir: Path) -> dict[str, InstanceEvalSummary]:
    from carrybench_stage1.generate.batch import RUN_FAILURE_FILE, _read_run_failure
    from carrybench_stage1.utils.load_data import get_active_branches, get_ignored_tests, load_all_instances

    instances = {i["instance_id"]: i for i in load_all_instances(include_tests=True)}
    summaries: dict[str, InstanceEvalSummary] = {}
    for p in sorted(run_dir.rglob("*.eval.json")):
        manifest_path = p.parent / "run_manifest.json"
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text())
            iid = manifest.get("task_id") or manifest.get("instance_id", p.stem.replace(".eval", ""))
            if "task_id" not in manifest and iid:
                iid = iid.replace("_1776_", "__")
        else:
            iid = _instance_id_for_run_dir(p.parent)
            if iid == p.parent.name:
                iid = p.stem.replace(".eval", "")
        result = EvaluationResult.model_validate_json(p.read_text())
        inst = instances.get(iid)
        if inst is not None:
            active = get_active_branches(inst)
            ignored_tests = get_ignored_tests(inst)
            ignored_branches = {b for b in result.test_branches if b not in set(active)}
            result = result.for_branches(active).without_ignored(ignored_tests)
            if ignored_branches:
                result.warnings = [w for w in result.warnings if not any(f"branch {b}" in w for b in ignored_branches)]
        summaries[iid] = InstanceEvalSummary.from_eval_result(iid, result, run_dir=p.parent)

    for failure_path in sorted(run_dir.rglob(RUN_FAILURE_FILE)):
        run_path = failure_path.parent
        iid = _instance_id_for_run_dir(run_path)
        if iid in summaries:
            continue
        failure = _read_run_failure(run_path)
        if failure is None:
            continue
        summaries[iid] = InstanceEvalSummary(
            instance_id=iid,
            score=0.0,
            n_resolved=0,
            n_tests=0,
            cost=_cost_from_run_manifest(run_path),
            error_code=failure.get("error_code"),
        )
    return summaries


DIFFICULTY_ORDER = ("easy", "medium", "hard")


def _instance_difficulties() -> dict[str, str]:
    from carrybench_stage1.utils.load_data import load_all_instances

    return {i["instance_id"]: i.get("difficulty", "unknown") for i in load_all_instances(include_tests=False)}


def _group_paired_by_difficulty(
    paired: list[str],
    difficulties: dict[str, str],
) -> list[tuple[str, list[str]]]:
    groups: list[tuple[str, list[str]]] = []
    known = set(DIFFICULTY_ORDER)
    for difficulty in DIFFICULTY_ORDER:
        group = sorted(i for i in paired if difficulties.get(i) == difficulty)
        if group:
            groups.append((difficulty, group))
    unknown = sorted(i for i in paired if difficulties.get(i) not in known)
    if unknown:
        groups.append(("unknown", unknown))
    return groups


def _paired_compare_table(
    paired: list[str],
    left: dict[str, InstanceEvalSummary],
    right: dict[str, InstanceEvalSummary],
    *,
    left_label: str,
    right_label: str,
    title: str,
) -> tuple[Table, Text]:
    table = Table(title=title, show_lines=False, box=None)
    table.add_column("Instance", style="bold")
    table.add_column(left_label, justify="right")
    table.add_column(right_label, justify="right")
    table.add_column("Δ", justify="right")

    left_wins = right_wins = 0
    for iid in paired:
        ls, rs = left[iid].score, right[iid].score
        delta = rs - ls
        if delta > 0:
            right_wins += 1
        elif delta < 0:
            left_wins += 1
        delta_style = "green" if delta > 0 else "red" if delta < 0 else "dim"
        table.add_row(
            iid,
            Text(f"{ls * 100:.0f}", style="green" if ls == 1.0 else "yellow" if ls > 0 else "red"),
            Text(f"{rs * 100:.0f}", style="green" if rs == 1.0 else "yellow" if rs > 0 else "red"),
            Text(f"{delta * 100:+.0f}", style=delta_style),
        )

    if not paired:
        return table, Text("No paired instances.", style="bold red")

    avg_left = sum(left[i].score for i in paired) / len(paired)
    avg_right = sum(right[i].score for i in paired) / len(paired)
    cost_left = sum(left[i].cost for i in paired)
    cost_right = sum(right[i].cost for i in paired)
    table.add_section()
    table.add_row(
        "Average",
        Text(f"{avg_left * 100:.0f}", style="bold"),
        Text(f"{avg_right * 100:.0f}", style="bold"),
        Text(f"{(avg_right - avg_left) * 100:+.0f}", style="bold"),
    )
    ties = len(paired) - left_wins - right_wins
    footer = Text(
        f"{len(paired)} paired. "
        f"Cost: {left_label} ${cost_left:.2f}, {right_label} ${cost_right:.2f}. "
        f"Head-to-head: {left_label} {left_wins}, {right_label} {right_wins}, ties {ties}.",
        style="dim",
    )
    return table, footer


def _paired_compare_overall_footer(
    paired: list[str],
    left: dict[str, InstanceEvalSummary],
    right: dict[str, InstanceEvalSummary],
    *,
    left_label: str,
    right_label: str,
) -> Text:
    left_wins = sum(1 for i in paired if right[i].score < left[i].score)
    right_wins = sum(1 for i in paired if right[i].score > left[i].score)
    ties = len(paired) - left_wins - right_wins
    cost_left = sum(left[i].cost for i in paired)
    cost_right = sum(right[i].cost for i in paired)
    return Text(
        f"{len(paired)} paired instances "
        f"(left {len(left)}, right {len(right)}; "
        f"left-only {len(set(left) - set(right))}, right-only {len(set(right) - set(left))}. "
        f"Cost: {left_label} ${cost_left:.2f}, {right_label} ${cost_right:.2f}. "
        f"Head-to-head: {left_label} {left_wins}, {right_label} {right_wins}, ties {ties}.",
        style="dim",
    )


def paired_compare_summary(
    left: dict[str, InstanceEvalSummary],
    right: dict[str, InstanceEvalSummary],
    *,
    left_label: str,
    right_label: str,
    by_difficulty: bool = False,
    difficulty: str | None = None,
    difficulties: dict[str, str] | None = None,
) -> Group:
    if difficulties is None:
        difficulties = _instance_difficulties()
    paired = sorted(set(left) & set(right))
    if difficulty:
        paired = [i for i in paired if difficulties.get(i) == difficulty]

    if not paired:
        return Group(Text("No paired instances (no overlapping eval results).", style="bold red"))

    if not by_difficulty:
        table, _ = _paired_compare_table(
            paired,
            left,
            right,
            left_label=left_label,
            right_label=right_label,
            title="Paired Comparison",
        )
        return Group(
            table,
            _paired_compare_overall_footer(paired, left, right, left_label=left_label, right_label=right_label),
        )

    parts: list[Table | Text] = []
    for diff, group in _group_paired_by_difficulty(paired, difficulties):
        table, footer = _paired_compare_table(
            group,
            left,
            right,
            left_label=left_label,
            right_label=right_label,
            title=f"Paired Comparison ({diff})",
        )
        parts.extend([table, footer])
    parts.append(
        Text("Overall: ", style="dim")
        + _paired_compare_overall_footer(paired, left, right, left_label=left_label, right_label=right_label)
    )
    return Group(*parts)


def run_compare(
    left_dir: Path,
    right_dir: Path,
    *,
    left_label: str = "left",
    right_label: str = "right",
    by_difficulty: bool = False,
    difficulty: str | None = None,
) -> None:
    left = summaries_from_run_dir(left_dir)
    right = summaries_from_run_dir(right_dir)
    if not left:
        raise ValueError(f"No *.eval.json files found under {left_dir}")
    if not right:
        raise ValueError(f"No *.eval.json files found under {right_dir}")
    Console().print(
        paired_compare_summary(
            left,
            right,
            left_label=left_label,
            right_label=right_label,
            by_difficulty=by_difficulty,
            difficulty=difficulty,
        )
    )


def _can_reprocess(result: EvaluationResult) -> bool:
    if result.error_code:
        return True
    tagged = {e["branch"] for e in result.log if e.get("step") == "results_read" and "branch" in e}
    non_error_branches = {b for b in result.test_branches if b not in result.test_branch_errors}
    return non_error_branches <= tagged


def _summary_from_existing(
    instance_id: str,
    eval_json: Path,
    ignored: set[str],
    current_branches: list[str] | None = None,
    tests_by_branch: dict[str, list[str]] | None = None,
    ignored_branches: set[str] | None = None,
) -> InstanceEvalSummary:
    """Build an InstanceEvalSummary from an existing eval JSON file."""
    result = EvaluationResult.model_validate_json(eval_json.read_text())
    if tests_by_branch is not None and _can_reprocess(result):
        evaluator = Evaluator(
            tests_branches=result.test_branches,
            tests_by_branch=tests_by_branch,
            ignored_tests=ignored,
            ignored_branches=ignored_branches,
            from_existing=result,
        )
        result = evaluator.run()
        eval_json.write_text(result.model_dump_json(indent=2))
    if current_branches is not None:
        result = result.for_branches(current_branches)
    filtered = result.without_ignored(ignored)
    return InstanceEvalSummary.from_eval_result(instance_id, filtered, run_dir=eval_json.parent)


def get_branches_to_eval(
    *,
    eval_json: Path,
    all_test_branches: list[str],
    tests_by_branch: dict[str, list[str]],
    ignored_tests: set[str],
) -> list[str]:
    """Return the list of test branches that need (re-)evaluation."""
    if not eval_json.exists():
        return all_test_branches
    existing = EvaluationResult.model_validate_json(eval_json.read_text())
    if not existing.test_branches or existing.error_code:
        return all_test_branches
    existing_branch_set = set(existing.test_branches)
    needs_eval: list[str] = []
    for branch in all_test_branches:
        if branch not in existing_branch_set or branch in existing.test_branch_errors:
            needs_eval.append(branch)
            continue
        expected = tests_by_branch.get(branch, [])
        active_expected = [t for t in expected if f"{branch}/{t}" not in ignored_tests]
        present = {t.name for t in existing.test_results if t.branch == branch and t.status != "not_run"}
        if any(t not in present for t in active_expected):
            needs_eval.append(branch)
    return needs_eval


def _summarize_instance(
    *,
    instance_id: str,
    instance: dict,
    eval_json: Path,
) -> InstanceEvalSummary | None:
    """Rebuild an InstanceEvalSummary from existing eval results without re-running tests."""
    from carrybench_stage1.utils.load_data import get_active_branches, get_ignored_branches, get_ignored_tests

    if not eval_json.exists():
        log.warning("Skipping %s (no eval.json)", instance_id)
        return None
    all_test_branches = get_active_branches(instance)
    branches_data = instance.get("branches", {})
    tests_by_branch = {b: branches_data[b]["tests"] for b in all_test_branches if b in branches_data}
    try:
        return _summary_from_existing(
            instance_id,
            eval_json,
            get_ignored_tests(instance),
            current_branches=all_test_branches,
            tests_by_branch=tests_by_branch,
            ignored_branches=get_ignored_branches(instance),
        )
    except Exception as e:
        log.error("Error summarizing %s: %s", instance_id, e, exc_info=True)
        return InstanceEvalSummary(
            instance_id=instance_id,
            score=0.0,
            n_resolved=0,
            n_tests=0,
            cost=_cost_from_run_manifest(eval_json.parent),
            error_code=type(e).__name__,
            test_branches=all_test_branches,
        )


def _evaluate_instance(
    *,
    instance_id: str,
    instance: dict,
    submission_archive: Path,
    eval_json: Path,
    force: bool,
    image_tag: str = "task",
    docker_cpus: int = DOCKER_CPUS,
    branch_workers: int = 1,
    branch_retries: int = 1,
) -> InstanceEvalSummary | None:
    """Evaluate a single instance."""
    from carrybench_stage1.utils.load_data import get_active_branches, get_ignored_branches, get_ignored_tests

    all_test_branches = get_active_branches(instance)
    if not all_test_branches:
        log.warning("Skipping %s (no test_branches configured)", instance_id)
        return None

    ignored = get_ignored_tests(instance)
    ignored_branches = get_ignored_branches(instance)

    branches_data = instance.get("branches", {})
    all_tests_by_branch = {
        branch: branches_data[branch]["tests"] for branch in all_test_branches if branch in branches_data
    }

    existing_result: EvaluationResult | None = None
    branches_to_eval = all_test_branches

    if not force:
        branches_to_eval = get_branches_to_eval(
            eval_json=eval_json,
            all_test_branches=all_test_branches,
            tests_by_branch=all_tests_by_branch,
            ignored_tests=ignored,
        )
        if not branches_to_eval:
            log.info("Skipping %s (fully evaluated, use --force to re-run)", instance_id)
            return _summary_from_existing(
                instance_id,
                eval_json,
                ignored,
                current_branches=all_test_branches,
                tests_by_branch=all_tests_by_branch,
                ignored_branches=ignored_branches,
            )
        if eval_json.exists():
            existing_result = EvaluationResult.model_validate_json(eval_json.read_text())
            if existing_result.test_branches and not existing_result.error_code:
                log.info(
                    "Evaluating %d branch(es) for %s: %s",
                    len(branches_to_eval),
                    instance_id,
                    branches_to_eval,
                )
            else:
                log.info("Re-evaluating %s from scratch", instance_id)
                existing_result = None

    try:
        if not submission_archive.exists():
            log.warning("Skipping %s (no submission.tar.gz at %s)", instance_id, submission_archive)
            return InstanceEvalSummary(
                instance_id=instance_id,
                score=0.0,
                n_resolved=0,
                n_tests=0,
                cost=_cost_from_run_manifest(submission_archive.parent),
                error_code="no_submission",
                test_branches=all_test_branches,
            )

        tests_by_branch = {
            branch: all_tests_by_branch[branch] for branch in branches_to_eval if branch in all_tests_by_branch
        }

        from carrybench_stage1.utils.blob_store import get_blob_dir

        evaluator = Evaluator(
            image_name=instance["image_name"],
            solution_branch="submission",
            submission_archive=submission_archive,
            blob_dir=get_blob_dir(instance_id),
            tests_branches=branches_to_eval,
            remove_hashes=instance.get("eval_clean_hashes", []),
            image_tag=image_tag,
            tests_by_branch=tests_by_branch,
            ignored_tests=ignored,
            ignored_branches=ignored_branches,
            instance_id=instance_id,
            docker_cpus=docker_cpus,
            branch_workers=branch_workers,
            branch_retries=branch_retries,
        )
        result = evaluator.run()

        if existing_result is not None and not result.error_code:
            wanted = set(all_test_branches)
            new_branch_set = set(result.test_branches)
            merged_branch_errors = {
                b: e for b, e in existing_result.test_branch_errors.items() if b in wanted and b not in new_branch_set
            }
            merged_branch_errors.update(result.test_branch_errors)
            old_warnings = [
                w
                for w in existing_result.warnings
                if not any(f"branch {b}" in w or f"Branch {b}" in w for b in new_branch_set)
            ]
            result = EvaluationResult(
                test_results=[
                    t for t in existing_result.test_results if t.branch in wanted and t.branch not in new_branch_set
                ]
                + list(result.test_results),
                log=existing_result.log + result.log,
                solution_branch=result.solution_branch or existing_result.solution_branch,
                test_branches=all_test_branches,
                test_branch_errors=merged_branch_errors,
                executable_hash=result.executable_hash,
                warnings=old_warnings + result.warnings,
            )

        eval_json.parent.mkdir(parents=True, exist_ok=True)
        eval_json.write_text(result.model_dump_json(indent=2))

        filtered = result.without_ignored(ignored)
        return InstanceEvalSummary.from_eval_result(instance_id, filtered, run_dir=eval_json.parent)
    except Exception as e:
        log.error("Error evaluating %s: %s", instance_id, e, exc_info=True)
        return InstanceEvalSummary(
            instance_id=instance_id,
            score=0.0,
            n_resolved=0,
            n_tests=0,
            cost=_cost_from_run_manifest(eval_json.parent),
            error_code=type(e).__name__,
            solution_branch=None,
            test_branches=all_test_branches,
        )


def _resolve_instance_id(run_dir: Path) -> str | None:
    """Resolve instance_id from a run directory by reading run_manifest.json.

    Searches for ``run_manifest.json`` in *run_dir* and its parent directories
    (up to 2 levels) to handle layouts where the submission archive is nested
    inside a stage sub-directory (e.g. ``run-1/baseline_stage/submission.tar.gz``).

    Prefers the ``task_id`` field (which uses the canonical ``__`` separator)
    over ``instance_id`` (which uses the Docker ``_1776_`` encoding) so that
    the returned value matches the keys in the instance lookup table.
    """
    # Walk up from submission_dir looking for run_manifest.json
    search_dir = run_dir
    for _ in range(3):  # check current + up to 2 parent levels
        manifest_path = search_dir / "run_manifest.json"
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text())
                # task_id uses the canonical "__" format matching instance_lookup keys
                task_id = manifest.get("task_id")
                if task_id:
                    return task_id
                # Fallback: decode _1776_ back to __ for Docker-encoded instance_id
                instance_id = manifest.get("instance_id")
                if instance_id:
                    return instance_id.replace("_1776_", "__")
            except (json.JSONDecodeError, OSError):
                pass
        search_dir = search_dir.parent
    return None


def _discover_work_items(
    sources: list[str | Path],
    instance_lookup: dict[str, dict],
    output_root: Path | None,
) -> list[tuple[Path, Path, str]]:
    """Discover (submission_dir, eval_output_dir, instance_id) tuples from sources.

    Supports two directory layouts:

    1. **Flat layout** (legacy / simple): source/<instance_id>/submission.tar.gz
       The instance_id is taken from the directory name.

    2. **Nested run layout**: source/.../<task_id>/run-N/submission.tar.gz
       The instance_id is resolved from run_manifest.json next to the
       submission archive.
    """
    work_items: list[tuple[Path, Path, str, Path]] = []

    for source in sources:
        source_dir = Path(source)
        target_dir = output_root / source_dir.name if output_root else source_dir
        log.info("Scanning source: %s -> %s", source_dir, target_dir)

        # Walk the tree looking for submission.tar.gz files
        for submission_path in sorted(source_dir.rglob("submission.tar.gz")):
            submission_dir = submission_path.parent

            # Try to resolve instance_id from run_manifest.json first
            instance_id = _resolve_instance_id(submission_dir)
            if instance_id is None:
                # Fallback: use directory name as instance_id (legacy flat layout)
                instance_id = submission_dir.name

            if instance_id not in instance_lookup:
                log.debug("Skipping %s (instance_id %s not in known instances)", submission_dir, instance_id)
                continue

            # Compute the eval output directory: mirror the source structure
            # relative to source_dir, but under target_dir.
            rel = submission_dir.relative_to(source_dir)
            # For the nested run layout (task_id/run-N), place eval.json
            # inside the run directory itself.
            eval_output_dir = target_dir / rel

            work_items.append((submission_dir, eval_output_dir, instance_id, source_dir))

    return work_items


def run_eval_batch(
    *,
    sources: list[str | Path],
    force: bool = False,
    filter_spec: str = "",
    slice_spec: str = "",
    workers: int = 1,
    branch_workers: int = 1,
    docker_cpus: int = DOCKER_CPUS,
    summarize_only: bool = False,
    image_tag: str = "task",
    output: str | Path = "",
    branch_retries: int = 1,
) -> None:
    from carrybench_stage1.utils.load_data import load_all_instances

    all_instances = load_all_instances()
    log.info("Loaded %d instances", len(all_instances))

    all_instances = filter_instances(
        all_instances,
        filter_spec=filter_spec,
        slice_spec=slice_spec,
    )
    instance_lookup = {inst["instance_id"]: inst for inst in all_instances}

    output_root = Path(output) if output else None

    work_items = _discover_work_items(sources, instance_lookup, output_root)

    if not work_items:
        log.warning("No instances to evaluate.")
        return

    log.info(
        "Evaluating %d instances across %d source(s) with %d instance worker(s), "
        "%d branch worker(s), %d docker cpu(s) per container",
        len(work_items),
        len(sources),
        workers,
        branch_workers,
        docker_cpus,
    )

    # Group results by source for per-source summary tables.
    results_by_source: dict[Path, list[InstanceEvalSummary]] = {}
    for _, _, _, source_dir in work_items:
        results_by_source.setdefault(source_dir, [])

    with (
        logging_redirect_tqdm(),
        ThreadPoolExecutor(max_workers=workers) as executor,
    ):
        if summarize_only:
            futures = {
                executor.submit(
                    _summarize_instance,
                    instance_id=iid,
                    instance=instance_lookup[iid],
                    eval_json=eval_output_dir / f"{iid}.eval.json",
                ): source_dir
                for submission_dir, eval_output_dir, iid, source_dir in work_items
            }
            desc = "Summarizing"
        else:
            futures = {
                executor.submit(
                    _evaluate_instance,
                    instance_id=iid,
                    instance=instance_lookup[iid],
                    submission_archive=submission_dir / "submission.tar.gz",
                    eval_json=eval_output_dir / f"{iid}.eval.json",
                    force=force,
                    image_tag=image_tag,
                    docker_cpus=docker_cpus,
                    branch_workers=branch_workers,
                    branch_retries=branch_retries,
                ): source_dir
                for submission_dir, eval_output_dir, iid, source_dir in work_items
            }
            desc = "Evaluating"
        for future in tqdm(
            as_completed(futures),
            total=len(futures),
            desc=desc,
            ncols=100,
            leave=False,
        ):
            summary = future.result()
            if summary:
                results_by_source[futures[future]].append(summary)

    console = Console()
    for source_dir, summaries in results_by_source.items():
        summaries.sort(key=lambda s: s.instance_id)
        batch = BatchEvalSummary(summaries=summaries)

        console.print()
        if len(sources) > 1:
            console.print(f"[bold]{source_dir}[/bold]")
        console.print(batch.summary())
