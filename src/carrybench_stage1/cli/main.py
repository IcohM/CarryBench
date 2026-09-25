# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the license found in the
# LICENSE file in the root directory of this source tree.

from pathlib import Path

import typer

from carrybench_stage1.cli.blob import app as blob_app
from carrybench_stage1.constants import DOCKER_CPUS
from carrybench_stage1.model_config import load_project_dotenv

app = typer.Typer(
    name="carrybench-stage1",
    no_args_is_help=True,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)
app.add_typer(blob_app, name="blob")


@app.callback()
def _callback() -> None:
    """Evaluate whether LM-based SWE-agents can reverse-engineer black-box
    software systems."""
    load_project_dotenv()


@app.command()
def eval(
    sources: list[str] = typer.Argument(..., help="Path(s) to run directories"),
    workers: int = typer.Option(1, "-w", "--workers", help="Number of instances to evaluate in parallel"),
    branch_workers: int = typer.Option(
        1,
        "-b",
        "--branch-workers",
        help="Number of test branches to run in parallel within an instance "
        "(each branch runs in its own container off the post-compile image).",
    ),
    docker_cpus: int = typer.Option(
        DOCKER_CPUS,
        "--docker-cpus",
        help="CPU cores allotted per docker container. Also exported as "
        "PYTEST_XDIST_AUTO_NUM_WORKERS inside the container.",
    ),
    branch_retries: int = typer.Option(
        1,
        "--branch-retries",
        help="On a test branch whose JUnit XML reports a pytest-xdist worker "
        "crash, re-run the branch up to this many times in a fresh container. "
        "The attempt with the fewest crashes wins. Pass 0 to disable.",
    ),
    force: bool = typer.Option(False, "-f", "--force", help="Re-evaluate even if results exist"),
    filter_spec: str = typer.Option("", "--filter", help="Filter instance IDs by regex"),
    slice_spec: str = typer.Option("", "--slice", help="Slice specification (e.g. '0:5')"),
    summarize_only: bool = typer.Option(False, "--summarize-only", help="Skip evaluation; just read existing results"),
    image_tag: str = typer.Option("task", "--image-tag", help="Docker image tag to evaluate"),
    output: str = typer.Option(
        "",
        "-o",
        "--output",
        help="Write results under this directory instead of in-place. "
        "For each source S, eval.json files land at <output>/<S.name>/<instance_id>/.",
    ),
) -> None:
    """Evaluate submissions against test suites.

    Recursively scans source directories for submission.tar.gz files
    and evaluates them. Supports both flat layouts
    (source/<instance_id>/submission.tar.gz) and nested run layouts
    (source/<model>/<task_id>/run-N/submission.tar.gz).

    For nested layouts, instance_id is resolved from run_manifest.json.

    \b
    Examples:
        python -m carrybench_stage1 eval bench_runs
        python -m carrybench_stage1 eval bench_runs --workers 4 --force
        python -m carrybench_stage1 eval bench_runs --filter 'eradman__entr.*'
        python -m carrybench_stage1 eval bench_runs --summarize-only
        python -m carrybench_stage1 eval ~/gold -o ~/gold-eval-out
    """
    from carrybench_stage1.eval.eval_batch import run_eval_batch

    run_eval_batch(
        sources=sources,
        force=force,
        workers=workers,
        branch_workers=branch_workers,
        docker_cpus=docker_cpus,
        filter_spec=filter_spec,
        slice_spec=slice_spec,
        summarize_only=summarize_only,
        image_tag=image_tag,
        output=output,
        branch_retries=branch_retries,
    )


@app.command()
def info(
    run_dir: Path = typer.Argument(..., help="Run directory containing *.eval.json files"),
) -> None:
    """Print scores and warnings for an evaluated run directory.

    Recursively finds *.eval.json files and resolves instance_id from
    run_manifest.json (for nested run layouts) or from the parent directory
    name (for flat layouts).

    \b
    Examples:
        python -m carrybench_stage1 info bench_runs
        python -m carrybench_stage1 info runs/producer-profile/example-case
    """
    from rich.console import Console

    from carrybench_stage1.eval.eval_batch import BatchEvalSummary, summaries_from_run_dir

    summaries = list(summaries_from_run_dir(run_dir).values())
    if not summaries:
        raise typer.BadParameter(f"No *.eval.json files found under {run_dir}")

    console = Console()
    console.print(BatchEvalSummary(summaries=summaries).summary())


@app.command()
def compare(
    left_dir: Path = typer.Argument(..., help="First run directory (e.g. baseline)"),
    right_dir: Path = typer.Argument(..., help="Second run directory (e.g. two-stage)"),
    left_label: str = typer.Option("left", "--left-label", help="Column label for the first directory"),
    right_label: str = typer.Option("right", "--right-label", help="Column label for the second directory"),
    by_difficulty: bool = typer.Option(
        False,
        "--by-difficulty",
        help="Print separate comparison tables for each difficulty (easy, medium, hard).",
    ),
    difficulty: str | None = typer.Option(
        None,
        "--difficulty",
        help="Only compare instances with this difficulty (e.g. easy, medium, hard).",
    ),
) -> None:
    """Compare eval scores on instances evaluated in both directories.

    Only instances with *.eval.json in both trees are included.

    \b
    Examples:
        python -m carrybench_stage1 compare runs/producer-a runs/producer-b \\
            --left-label baseline --right-label two-stage
        python -m carrybench_stage1 compare runs/producer-a runs/producer-b \\
            --by-difficulty
        python -m carrybench_stage1 compare runs/producer-a runs/producer-b \\
            --difficulty hard
    """
    from carrybench_stage1.eval.eval_batch import run_compare

    try:
        run_compare(
            left_dir,
            right_dir,
            left_label=left_label,
            right_label=right_label,
            by_difficulty=by_difficulty,
            difficulty=difficulty,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e


@app.command()
def generate(
    model_profile: str = typer.Option(..., "--model-profile", help="Model profile name from models.yaml"),
    mode: str | None = typer.Option(
        None,
        "--mode",
        help=(
            "Pipeline mode: baseline, maintainable, interleaved, two-stage, qpm-review, qpm-reconcile, "
            "or maintainable-review. "
            "If omitted, baseline and two-stage run."
        ),
    ),
    task_ids: list[str] = typer.Option(
        [],
        "--task-ids",
        help="Specific task IDs to run. If omitted, all tasks (or --difficulty filtered) are used.",
    ),
    difficulty: str | None = typer.Option(
        None,
        "--difficulty",
        help="Only run tasks with this difficulty. Ignored if --task-ids is set.",
    ),
    output_root: Path = typer.Option(
        Path("bench_runs"),
        "--output-root",
        help="Root directory for run outputs.",
    ),
    workers: int = typer.Option(1, "-w", "--workers", help="Number of parallel workers. 1 = sequential."),
    run_id: int | None = typer.Option(
        None,
        "--run-id",
        help="Specify a run ID (e.g. 3 for run-3). Skip if submission exists or run_failure.json is present.",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite existing run directories."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print tasks that would run, then exit."),
    maintainable_runs_root: Path | None = typer.Option(
        None,
        "--maintainable-runs-root",
        help="Existing runs root containing maintainable workspaces; required for qpm-reconcile and maintainable-review.",
    ),
    maintainable_run_id: int = typer.Option(
        1,
        "--maintainable-run-id",
        help="Maintainable run ID reused as the source input for maintainable-derived modes.",
    ),
) -> None:
    """Run agent inference to produce submissions.

    \b
    Examples:
        python -m carrybench_stage1 generate --mode baseline --model-profile mymodel --workers 4
        python -m carrybench_stage1 generate --mode maintainable --model-profile mymodel --workers 4
        python -m carrybench_stage1 generate --mode interleaved --model-profile mymodel --workers 4
        python -m carrybench_stage1 generate --mode two-stage --model-profile mymodel --task-ids org__task.abc123
        python -m carrybench_stage1 generate --mode qpm-review --model-profile mymodel --dry-run
        python -m carrybench_stage1 generate --mode qpm-reconcile --model-profile mymodel --maintainable-runs-root ../bench_runs --dry-run
        python -m carrybench_stage1 generate --mode maintainable-review --model-profile mymodel --maintainable-runs-root ../bench_runs --dry-run
        python -m carrybench_stage1 generate --model-profile mymodel --difficulty easy --dry-run
    """
    if mode is not None and mode not in (
        "baseline",
        "maintainable",
        "interleaved",
        "two-stage",
        "qpm-review",
        "qpm-reconcile",
        "maintainable-review",
    ):
        raise typer.BadParameter(
            "mode must be 'baseline', 'maintainable', 'interleaved', 'two-stage', 'qpm-review', "
            "'qpm-reconcile', or 'maintainable-review'"
        )

    from carrybench_stage1.generate.batch import run_generate_batch

    run_generate_batch(
        model_profile=model_profile,
        mode=mode,
        task_ids=task_ids or None,
        difficulty=difficulty,
        output_root=output_root,
        workers=workers,
        run_id=run_id,
        force=force,
        dry_run=dry_run,
        maintainable_runs_root=maintainable_runs_root,
        maintainable_run_id=maintainable_run_id,
    )
