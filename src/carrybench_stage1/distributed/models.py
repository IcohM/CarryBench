# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class JobStatus(str, Enum):
    pending = "pending"
    leased = "leased"
    done = "done"
    failed = "failed"


class EvalJobSpec(BaseModel):
    ft_device: str = ""
    ft_submission_path: str
    ft_manifest_path: str = ""
    ft_eval_dest_path: str
    instance_id: str
    image_tag: str = "task"
    force: bool = False
    branch_retries: int = 1


class EvalJobOutbox(BaseModel):
    version: int = 1
    status: Literal["pending", "enqueued"] = "pending"
    instance_id: str
    ft_submission_path: str
    ft_manifest_path: str
    ft_eval_dest_path: str
    created_at: str = Field(default_factory=_utcnow_iso)


class EvalJobRecord(EvalJobSpec):
    job_id: str
    status: JobStatus
    idempotency_key: str
    failed_attempts: int = 0
    worker_id: str | None = None
    lease_until: datetime | None = None
    created_at: datetime
    updated_at: datetime
    error_message: str | None = None


class WorkerRecord(BaseModel):
    worker_id: str
    max_jobs: int
    docker_cpus: int
    branch_workers: int
    active_jobs: int = 0
    active_docker_slots: int = 0
    last_heartbeat: datetime | None = None


class JobCreateRequest(EvalJobSpec):
    idempotency_key: str = ""


class WorkerRegisterRequest(BaseModel):
    worker_id: str
    max_jobs: int = 1
    docker_cpus: int = 10
    branch_workers: int = 1


class WorkerHeartbeatRequest(BaseModel):
    active_jobs: int = 0
    active_docker_slots: int = 0


class JobCompleteRequest(BaseModel):
    status: Literal["done", "failed"]
    error_message: str = ""
    worker_id: str
    connection_token: str
