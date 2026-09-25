# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.

import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from carrybench_stage1.distributed.models import (
    EvalJobRecord,
    EvalJobSpec,
    JobStatus,
    WorkerRecord,
)

DEFAULT_DB = Path(os.environ.get("PROGRAMBENCH_EVAL_DB", Path.home() / ".programbench" / "eval_queue.db"))
DEFAULT_LEASE_SECONDS = 65 * 60
DEFAULT_JOB_MAX_ATTEMPTS = 3
HEARTBEAT_STALE_SECONDS = 60


class WorkerAlreadyConnectedError(Exception):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _fmt_dt(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat()


class EvalStore:
    def __init__(self, db_path: Path | None = None):
        self.db_path = Path(db_path or DEFAULT_DB)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS workers (
                    worker_id TEXT PRIMARY KEY,
                    max_jobs INTEGER NOT NULL,
                    docker_cpus INTEGER NOT NULL,
                    branch_workers INTEGER NOT NULL,
                    active_jobs INTEGER NOT NULL DEFAULT 0,
                    active_docker_slots INTEGER NOT NULL DEFAULT 0,
                    last_heartbeat TEXT,
                    connection_token TEXT
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    worker_id TEXT,
                    lease_until TEXT,
                    ft_device TEXT NOT NULL,
                    ft_submission_path TEXT NOT NULL,
                    ft_manifest_path TEXT NOT NULL,
                    ft_eval_dest_path TEXT NOT NULL,
                    instance_id TEXT NOT NULL,
                    image_tag TEXT NOT NULL,
                    force INTEGER NOT NULL,
                    docker_cpus INTEGER NOT NULL,
                    branch_workers INTEGER NOT NULL,
                    branch_retries INTEGER NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
                """
            )
            try:
                conn.execute("ALTER TABLE workers ADD COLUMN connection_token TEXT")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE jobs ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass

    def register_worker(
        self,
        *,
        worker_id: str,
        max_jobs: int,
        docker_cpus: int,
        branch_workers: int,
    ) -> tuple[WorkerRecord, str]:
        now = _fmt_dt(_utcnow())
        token = uuid.uuid4().hex
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ?",
                (worker_id,),
            ).fetchone()
            if row is not None and worker_is_alive(self._row_to_worker(row)):
                raise WorkerAlreadyConnectedError(worker_id)
            if row is not None:
                conn.execute(
                    """
                    UPDATE jobs SET status=?, worker_id=NULL, lease_until=NULL, updated_at=?
                    WHERE worker_id=? AND status=?
                    """,
                    (JobStatus.pending.value, now, worker_id, JobStatus.leased.value),
                )
            conn.execute(
                """
                INSERT INTO workers (worker_id, max_jobs, docker_cpus, branch_workers, active_jobs,
                    active_docker_slots, last_heartbeat, connection_token)
                VALUES (?, ?, ?, ?, 0, 0, ?, ?)
                ON CONFLICT(worker_id) DO UPDATE SET
                    max_jobs=excluded.max_jobs,
                    docker_cpus=excluded.docker_cpus,
                    branch_workers=excluded.branch_workers,
                    active_jobs=0,
                    active_docker_slots=0,
                    last_heartbeat=excluded.last_heartbeat,
                    connection_token=excluded.connection_token
                """,
                (worker_id, max_jobs, docker_cpus, branch_workers, now, token),
            )
            row = conn.execute("SELECT * FROM workers WHERE worker_id = ?", (worker_id,)).fetchone()
        return self._row_to_worker(row), token

    def verify_connection(self, worker_id: str, connection_token: str) -> WorkerRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM workers WHERE worker_id = ? AND connection_token = ?",
                (worker_id, connection_token),
            ).fetchone()
        return self._row_to_worker(row) if row else None

    def heartbeat_worker(
        self,
        *,
        worker_id: str,
        active_jobs: int,
        active_docker_slots: int,
    ) -> WorkerRecord | None:
        now_dt = _utcnow()
        now = _fmt_dt(now_dt)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE workers SET active_jobs=?, active_docker_slots=?, last_heartbeat=?
                WHERE worker_id=?
                """,
                (active_jobs, active_docker_slots, now, worker_id),
            )
            if active_jobs:
                conn.execute(
                    """
                    UPDATE jobs SET lease_until=?, updated_at=?
                    WHERE worker_id=? AND status=?
                    """,
                    (
                        _fmt_dt(now_dt + timedelta(seconds=DEFAULT_LEASE_SECONDS)),
                        now,
                        worker_id,
                        JobStatus.leased.value,
                    ),
                )
            row = conn.execute("SELECT * FROM workers WHERE worker_id = ?", (worker_id,)).fetchone()
        return self._row_to_worker(row) if row else None

    def list_workers(self) -> list[WorkerRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM workers").fetchall()
        return [self._row_to_worker(r) for r in rows]

    def enqueue_job(
        self,
        spec: EvalJobSpec,
        *,
        idempotency_key: str,
        max_attempts: int = DEFAULT_JOB_MAX_ATTEMPTS,
    ) -> tuple[EvalJobRecord, bool]:
        """Return (job, created). created=False if existing idempotency_key."""
        now = _utcnow()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT job_id FROM jobs WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                row = conn.execute(
                    "SELECT * FROM jobs WHERE job_id = ?",
                    (existing["job_id"],),
                ).fetchone()
                if row["status"] == JobStatus.failed.value:
                    if row["failed_attempts"] >= max_attempts:
                        return self._row_to_job(row), False
                    conn.execute(
                        """
                        UPDATE jobs SET
                            status=?, worker_id=NULL, lease_until=NULL, error_message=NULL,
                            ft_device=?, ft_submission_path=?, ft_manifest_path=?,
                            ft_eval_dest_path=?, instance_id=?, image_tag=?, force=?,
                            branch_retries=?, updated_at=?
                        WHERE job_id=?
                        """,
                        (
                            JobStatus.pending.value,
                            spec.ft_device,
                            spec.ft_submission_path,
                            spec.ft_manifest_path,
                            spec.ft_eval_dest_path,
                            spec.instance_id,
                            spec.image_tag,
                            int(spec.force),
                            spec.branch_retries,
                            _fmt_dt(now),
                            existing["job_id"],
                        ),
                    )
                    row = conn.execute(
                        "SELECT * FROM jobs WHERE job_id = ?",
                        (existing["job_id"],),
                    ).fetchone()
                    return self._row_to_job(row), True
                return self._row_to_job(row), False

            job_id = uuid.uuid4().hex
            conn.execute(
                """
                INSERT INTO jobs (
                    job_id, idempotency_key, status, worker_id, lease_until,
                    ft_device, ft_submission_path, ft_manifest_path, ft_eval_dest_path,
                    instance_id, image_tag, force, docker_cpus, branch_workers, branch_retries,
                    failed_attempts, error_message, created_at, updated_at
                ) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 0, NULL, ?, ?)
                """,
                (
                    job_id,
                    idempotency_key,
                    JobStatus.pending.value,
                    spec.ft_device,
                    spec.ft_submission_path,
                    spec.ft_manifest_path,
                    spec.ft_eval_dest_path,
                    spec.instance_id,
                    spec.image_tag,
                    int(spec.force),
                    spec.branch_retries,
                    _fmt_dt(now),
                    _fmt_dt(now),
                ),
            )
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        return self._row_to_job(row), True

    def job_exists_for_submission(self, ft_submission_path: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM jobs
                WHERE ft_submission_path = ?
                  AND status IN (?, ?, ?)
                LIMIT 1
                """,
                (
                    ft_submission_path,
                    JobStatus.pending.value,
                    JobStatus.leased.value,
                    JobStatus.done.value,
                ),
            ).fetchone()
        return row is not None

    def reenqueue_failed_jobs(self) -> int:
        now = _fmt_dt(_utcnow())
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE jobs SET status=?, worker_id=NULL, lease_until=NULL,
                    error_message=NULL, updated_at=?
                WHERE status=?
                """,
                (JobStatus.pending.value, now, JobStatus.failed.value),
            )
            return cur.rowcount

    def release_expired_leases(self) -> int:
        now = _fmt_dt(_utcnow())
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE jobs SET status=?, worker_id=NULL, lease_until=NULL, updated_at=?
                WHERE status=? AND lease_until IS NOT NULL AND lease_until < ?
                """,
                (JobStatus.pending.value, now, JobStatus.leased.value, now),
            )
            return cur.rowcount

    def claim_job(self, worker_id: str) -> EvalJobRecord | None:
        self.release_expired_leases()
        now = _utcnow()
        lease_until = now + timedelta(seconds=DEFAULT_LEASE_SECONDS)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jobs WHERE status = ? ORDER BY created_at LIMIT 1",
                (JobStatus.pending.value,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                """
                UPDATE jobs SET status=?, worker_id=?, lease_until=?, updated_at=?
                WHERE job_id=? AND status=?
                """,
                (
                    JobStatus.leased.value,
                    worker_id,
                    _fmt_dt(lease_until),
                    _fmt_dt(now),
                    row["job_id"],
                    JobStatus.pending.value,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jobs WHERE job_id = ? AND worker_id = ?",
                (row["job_id"], worker_id),
            ).fetchone()
        return self._row_to_job(updated) if updated else None

    def complete_job(
        self,
        job_id: str,
        *,
        status: JobStatus,
        error_message: str = "",
        worker_id: str | None = None,
    ) -> EvalJobRecord | None:
        now = _fmt_dt(_utcnow())
        failed_increment = 1 if status == JobStatus.failed else 0
        with self._connect() as conn:
            if worker_id is None:
                cur = conn.execute(
                    """
                    UPDATE jobs SET status=?, error_message=?, lease_until=NULL,
                        failed_attempts=failed_attempts + ?, updated_at=?
                    WHERE job_id=?
                    """,
                    (status.value, error_message or None, failed_increment, now, job_id),
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE jobs SET status=?, error_message=?, lease_until=NULL,
                        failed_attempts=failed_attempts + ?, updated_at=?
                    WHERE job_id=? AND worker_id=? AND status=?
                    """,
                    (
                        status.value,
                        error_message or None,
                        failed_increment,
                        now,
                        job_id,
                        worker_id,
                        JobStatus.leased.value,
                    ),
                )
            if worker_id is not None and cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        return self._row_to_job(row) if row else None

    def count_jobs_by_status(self) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS n FROM jobs GROUP BY status",
            ).fetchall()
        counts = {s.value: 0 for s in JobStatus}
        for row in rows:
            counts[row["status"]] = row["n"]
        return counts

    def list_jobs(
        self,
        *,
        status: JobStatus | None = None,
        limit: int = 100,
        q: str | None = None,
    ) -> list[EvalJobRecord]:
        pattern = f"%{q}%" if q else None
        with self._connect() as conn:
            if status and pattern:
                rows = conn.execute(
                    """
                    SELECT * FROM jobs
                    WHERE status = ? AND (instance_id LIKE ? OR ft_submission_path LIKE ?)
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (status.value, pattern, pattern, limit),
                ).fetchall()
            elif status:
                rows = conn.execute(
                    "SELECT * FROM jobs WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status.value, limit),
                ).fetchall()
            elif pattern:
                rows = conn.execute(
                    """
                    SELECT * FROM jobs
                    WHERE instance_id LIKE ? OR ft_submission_path LIKE ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (pattern, pattern, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_job(r) for r in rows]

    def _row_to_worker(self, row: sqlite3.Row) -> WorkerRecord:
        return WorkerRecord(
            worker_id=row["worker_id"],
            max_jobs=row["max_jobs"],
            docker_cpus=row["docker_cpus"],
            branch_workers=row["branch_workers"],
            active_jobs=row["active_jobs"],
            active_docker_slots=row["active_docker_slots"],
            last_heartbeat=_parse_dt(row["last_heartbeat"]),
        )

    def _row_to_job(self, row: sqlite3.Row) -> EvalJobRecord:
        return EvalJobRecord(
            job_id=row["job_id"],
            status=JobStatus(row["status"]),
            idempotency_key=row["idempotency_key"],
            failed_attempts=row["failed_attempts"],
            worker_id=row["worker_id"],
            lease_until=_parse_dt(row["lease_until"]),
            ft_device=row["ft_device"],
            ft_submission_path=row["ft_submission_path"],
            ft_manifest_path=row["ft_manifest_path"],
            ft_eval_dest_path=row["ft_eval_dest_path"],
            instance_id=row["instance_id"],
            image_tag=row["image_tag"],
            force=bool(row["force"]),
            branch_retries=row["branch_retries"],
            error_message=row["error_message"],
            created_at=_parse_dt(row["created_at"]) or _utcnow(),
            updated_at=_parse_dt(row["updated_at"]) or _utcnow(),
        )


def worker_is_alive(worker: WorkerRecord, *, stale_seconds: int = HEARTBEAT_STALE_SECONDS) -> bool:
    if worker.last_heartbeat is None:
        return False
    return (_utcnow() - worker.last_heartbeat).total_seconds() <= stale_seconds
