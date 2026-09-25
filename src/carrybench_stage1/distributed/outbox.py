# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.

import os
import tempfile
from pathlib import Path

from carrybench_stage1.distributed.models import EvalJobOutbox, EvalJobSpec

OUTBOX_FILENAME = ".programbench_eval_job.json"


def eval_dest_path(
    *,
    runs_dir: Path,
    submission_path: Path,
    instance_id: str,
) -> str:
    rel = submission_path.relative_to(runs_dir.resolve())
    return f"{rel.parent}/{instance_id}.eval.json".replace("\\", "/")


def build_outbox(
    *,
    run_dir: Path,
    runs_dir: Path,
    submission_path: Path,
    instance_id: str,
) -> EvalJobOutbox:
    runs_resolved = runs_dir.resolve()
    sub_resolved = submission_path.resolve()
    ft_submission = str(sub_resolved.relative_to(runs_resolved)).replace("\\", "/")
    manifest = run_dir / "run_manifest.json"
    ft_manifest = ""
    if manifest.exists():
        ft_manifest = str(manifest.resolve().relative_to(runs_resolved)).replace("\\", "/")
    return EvalJobOutbox(
        instance_id=instance_id,
        ft_submission_path=ft_submission,
        ft_manifest_path=ft_manifest,
        ft_eval_dest_path=eval_dest_path(
            runs_dir=runs_resolved,
            submission_path=sub_resolved,
            instance_id=instance_id,
        ),
    )


def write_outbox(path: Path, outbox: EvalJobOutbox) -> Path:
    outbox_path = path / OUTBOX_FILENAME
    outbox_path.parent.mkdir(parents=True, exist_ok=True)
    data = outbox.model_dump_json(indent=2)
    fd, tmp = tempfile.mkstemp(dir=outbox_path.parent, suffix=".tmp")
    os.close(fd)
    tmp_path = Path(tmp)
    tmp_path.write_text(data)
    os.replace(tmp_path, outbox_path)
    return outbox_path


def read_outbox(path: Path) -> EvalJobOutbox | None:
    outbox_path = path / OUTBOX_FILENAME
    if not outbox_path.exists():
        return None
    return EvalJobOutbox.model_validate_json(outbox_path.read_text())


def outbox_to_job_spec(outbox: EvalJobOutbox, **kwargs) -> EvalJobSpec:
    return EvalJobSpec(
        ft_submission_path=outbox.ft_submission_path,
        ft_manifest_path=outbox.ft_manifest_path,
        ft_eval_dest_path=outbox.ft_eval_dest_path,
        instance_id=outbox.instance_id,
        **kwargs,
    )


def mark_outbox_enqueued(path: Path) -> None:
    outbox = read_outbox(path)
    if outbox is None:
        return
    outbox.status = "enqueued"
    write_outbox(path, outbox)
