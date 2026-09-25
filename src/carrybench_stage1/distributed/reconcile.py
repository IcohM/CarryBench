# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.

import hashlib
import logging
from pathlib import Path

import httpx

from carrybench_stage1.distributed.models import EvalJobOutbox, EvalJobSpec
from carrybench_stage1.distributed.outbox import (
    build_outbox,
    outbox_to_job_spec,
    read_outbox,
    write_outbox,
)
from carrybench_stage1.distributed.store import EvalStore
from carrybench_stage1.eval.eval_batch import _resolve_instance_id

log = logging.getLogger(__name__)


def scan_pending_jobs(
    *,
    runs_dir: Path,
    store: EvalStore | None = None,
    image_tag: str = "task",
    force: bool = False,
    branch_retries: int = 1,
) -> list[tuple[Path, EvalJobSpec, str]]:
    """Return list of (outbox_dir, job_spec, idempotency_key) to enqueue."""
    from carrybench_stage1.utils.load_data import load_all_instances

    runs_dir = runs_dir.resolve()
    instance_lookup = {inst["instance_id"]: inst for inst in load_all_instances()}
    pending: list[tuple[Path, EvalJobSpec, str]] = []

    for submission_path in sorted(runs_dir.rglob("submission.tar.gz")):
        submission_dir = submission_path.parent
        instance_id = _resolve_instance_id(submission_dir)
        if instance_id is None:
            instance_id = submission_dir.name
        if instance_id not in instance_lookup:
            continue

        outbox_dir = submission_dir
        for parent in [submission_dir, submission_dir.parent, submission_dir.parent.parent]:
            if (parent / "run_manifest.json").exists():
                outbox_dir = parent
                break

        eval_dest_local = submission_path.parent / f"{instance_id}.eval.json"
        if eval_dest_local.exists() and not force:
            continue

        ft_sub = str(submission_path.resolve().relative_to(runs_dir)).replace("\\", "/")
        if store and store.job_exists_for_submission(ft_sub):
            continue

        outbox = read_outbox(outbox_dir)
        if outbox is None:
            outbox = build_outbox(
                run_dir=outbox_dir,
                runs_dir=runs_dir,
                submission_path=submission_path,
                instance_id=instance_id,
            )
            write_outbox(outbox_dir, outbox)
        elif outbox.status == "enqueued":
            pass
        elif outbox.status == "pending":
            pass
        else:
            continue

        spec = outbox_to_job_spec(
            outbox,
            image_tag=image_tag,
            force=force,
            branch_retries=branch_retries,
        )
        key = hashlib.sha256(spec.ft_submission_path.encode()).hexdigest()
        pending.append((outbox_dir, spec, key))

    return pending


def post_job(
    *,
    coordinator_url: str,
    spec: EvalJobSpec,
    idempotency_key: str,
    token: str | None = None,
) -> bool:
    headers = {"Idempotency-Key": idempotency_key}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = coordinator_url.rstrip("/") + "/jobs"
    with httpx.Client(timeout=30) as client:
        resp = client.post(url, json=spec.model_dump(), headers=headers)
    if resp.status_code >= 400:
        log.warning("POST /jobs failed %s: %s", resp.status_code, resp.text)
        return False
    return bool(resp.json()["created"])


def submit_job(
    *,
    spec: EvalJobSpec,
    idempotency_key: str,
    store: EvalStore | None = None,
    coordinator_url: str = "",
    token: str | None = None,
) -> bool:
    if store is not None:
        store.enqueue_job(spec, idempotency_key=idempotency_key)
        return True
    if not coordinator_url:
        raise ValueError("submit_job requires store or coordinator_url")
    return post_job(
        coordinator_url=coordinator_url,
        spec=spec,
        idempotency_key=idempotency_key,
        token=token,
    )


def enqueue_pending(
    *,
    runs_dir: Path,
    coordinator_url: str = "",
    store: EvalStore | None = None,
    mark_enqueued: bool = True,
    token: str | None = None,
    **scan_kwargs,
) -> int:
    from carrybench_stage1.distributed.outbox import mark_outbox_enqueued, write_outbox

    if store is None and not coordinator_url:
        raise ValueError("enqueue_pending requires store or coordinator_url")

    count = 0
    for outbox_dir, spec, key in scan_pending_jobs(runs_dir=runs_dir, store=store, **scan_kwargs):
        if submit_job(
            spec=spec,
            idempotency_key=key,
            store=store,
            coordinator_url=coordinator_url,
            token=token,
        ):
            count += 1
            if mark_enqueued:
                outbox = read_outbox(outbox_dir)
                if outbox:
                    outbox.status = "enqueued"
                    write_outbox(outbox_dir, outbox)
                else:
                    mark_outbox_enqueued(outbox_dir)
    return count
