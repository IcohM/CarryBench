#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path


WORKSPACE = Path(__file__).resolve().parents[1]
SRC = WORKSPACE / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from carrybench_analysability_runtime.question_bank import build_question_bank


BUILD_ARTIFACTS = (
    "README.md",
    "branch_index.csv",
    "question_index_all.csv",
    "question_index_replayable.csv",
    "questions_all.jsonl",
    "references_all.jsonl",
    "replayability.jsonl",
    "preflight_contract",
)


def finalize_bank(bank_dir: Path) -> dict:
    """Keep only the frozen files consumed by benchmark runs."""
    manifest_path = bank_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for name in BUILD_ARTIFACTS:
        path = bank_dir / name
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
    keep = {
        "schema_version",
        "created_at",
        "task_id",
        "question_granularity",
        "candidate_source_tests",
        "candidate_invocations",
        "replayable_source_tests",
        "replayable_invocations",
        "selection_policy",
        "distributions",
    }
    manifest = {key: value for key, value in manifest.items() if key in keep}
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build a frozen source-test question bank from materialized ProgramBench analysability I/O."
    )
    parser.add_argument("--materialize-run-root", required=True, help="Raw materialization root.")
    parser.add_argument("--task-id", action="append", required=True, help="Task id to build; repeatable.")
    parser.add_argument(
        "--bank-root",
        default=str(WORKSPACE / "task_assets/analysability/banks"),
        help="Output root for frozen question banks.",
    )
    parser.add_argument(
        "--tests-root",
        default=str(WORKSPACE / "src/carrybench_stage1/data/tasks"),
        help="ProgramBench task metadata root containing tests.json.",
    )
    parser.add_argument(
        "--include-hidden-path-dependencies",
        action="store_true",
        help="Keep questions that appear to require hidden path contents.",
    )
    parser.add_argument(
        "--skip-preflight",
        action="store_true",
        help="Only write candidate bank files; do not run oracle pytest-contract preflight.",
    )
    parser.add_argument("--docker-timeout", type=int, default=120)
    parser.add_argument("--workers", type=int, default=1, help="Parallel docker pytest-contract workers for preflight.")
    parser.add_argument("--force", action="store_true", help="Overwrite bank files if the bank already exists.")
    args = parser.parse_args()

    manifests = []
    for task_id in args.task_id:
        manifest = build_question_bank(
            materialize_run_root=Path(args.materialize_run_root),
            task_id=task_id,
            bank_root=Path(args.bank_root),
            tests_root=Path(args.tests_root),
            exclude_hidden_path_dependencies=not args.include_hidden_path_dependencies,
            run_preflight=not args.skip_preflight,
            docker_timeout=args.docker_timeout,
            workers=args.workers,
            force=args.force,
        )
        manifest = finalize_bank(Path(args.bank_root) / task_id)
        manifests.append(manifest)
        print(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True), flush=True)

    if len(manifests) > 1:
        print(
            json.dumps(
                {
                    "task_count": len(manifests),
                    "candidate_source_tests": sum(int(item.get("candidate_source_tests", 0)) for item in manifests),
                    "replayable_source_tests": sum(int(item.get("replayable_source_tests", 0)) for item in manifests),
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()
