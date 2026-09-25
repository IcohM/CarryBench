"""Admission control for complete testability attempts.

One permit covers every resource created by an attempt, including its executor,
temporary harness runner, scratch volume, and control files.  Container roles
must never acquire independent permits because that would hide the true peak.

The official global pool also holds advisory file locks so independent CLI
processes share one benchmark-wide worker pool.  A serial process takes an
exclusive gate.  Parallel processes take a shared gate and one slot from the
fixed benchmark-wide slot set, which prevents a serial workflow from
overlapping a parallel campaign and prevents different local worker counts
from accidentally creating separate capacity pools.
Explicitly constructed pools remain process-local unless they opt into a lock
path, which keeps unit tests and embedders independent.
"""

from __future__ import annotations

import fcntl
import os
import stat
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .scheduler import (
    GLOBAL_PARALLEL_CAPACITY,
    configured_docker_lifecycle_slots,
    configured_workers,
)


PROJECT_RUNTIME_PARENT = Path(__file__).resolve().parents[1] / ".runtime"
GLOBAL_ATTEMPT_LOCK = PROJECT_RUNTIME_PARENT / "global-attempt.lock"
GLOBAL_DOCKER_LIFECYCLE_LOCK = PROJECT_RUNTIME_PARENT / "docker-lifecycle.lock"


def _official_attempt_limit() -> int:
    return configured_workers()


def _ensure_owned_lock_parent(path: Path) -> None:
    parent = path.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    parent_info = parent.lstat()
    if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.getuid():
        raise RuntimeError(
            f"cross-process lock parent must be an owned directory: {parent}"
        )
    parent.chmod(0o700)


def _open_owned_lock(path: Path) -> int:
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise RuntimeError(
                f"cross-process lock must be an owned regular file: {path}"
            )
        os.fchmod(descriptor, 0o600)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


class AttemptResourcePool:
    """Bound active attempts and Docker lifecycle operations."""

    def __init__(
        self,
        *,
        max_active_attempts: int = 1,
        docker_lifecycle_slots: int = 1,
        global_parallel_capacity: int = GLOBAL_PARALLEL_CAPACITY,
        cross_process_lock_path: Path | str | None = None,
        cross_process_docker_lock_path: Path | str | None = None,
    ) -> None:
        try:
            attempt_limit = int(max_active_attempts)
            docker_limit = int(docker_lifecycle_slots)
            global_capacity = int(global_parallel_capacity)
        except (TypeError, ValueError) as exc:
            raise ValueError("resource-pool limits must be positive integers") from exc
        if attempt_limit < 1 or docker_limit < 1 or global_capacity < 1:
            raise ValueError("resource-pool limits must be positive")
        if attempt_limit > global_capacity:
            raise ValueError(
                "max_active_attempts cannot exceed global_parallel_capacity"
            )
        self.max_active_attempts = attempt_limit
        self.docker_lifecycle_slots = docker_limit
        self.global_parallel_capacity = global_capacity
        self.cross_process_lock_path = (
            Path(cross_process_lock_path).expanduser().absolute()
            if cross_process_lock_path is not None
            else None
        )
        self.cross_process_docker_lock_path = (
            Path(cross_process_docker_lock_path).expanduser().absolute()
            if cross_process_docker_lock_path is not None
            else None
        )
        self._attempts = threading.BoundedSemaphore(self.max_active_attempts)
        self._docker = threading.BoundedSemaphore(self.docker_lifecycle_slots)
        self._local = threading.local()

    @contextmanager
    def _cross_process_attempt_slot(self) -> Iterator[None]:
        path = self.cross_process_lock_path
        if path is None:
            yield
            return

        _ensure_owned_lock_parent(path)
        gate_descriptor = _open_owned_lock(path)
        gate_operation = (
            fcntl.LOCK_EX if self.max_active_attempts == 1 else fcntl.LOCK_SH
        )
        gate_acquired = False
        try:
            fcntl.flock(gate_descriptor, gate_operation)
            gate_acquired = True
            if self.max_active_attempts == 1:
                yield
                return

            slot_descriptor: int | None = None
            while slot_descriptor is None:
                # Slot names are derived from the fixed benchmark-wide
                # capacity, not this process's local worker count.  Thus a
                # workers=2 process and a workers=3 process contend for the
                # same global slot set.
                for slot_index in range(self.global_parallel_capacity):
                    slot_path = path.with_name(
                        f"{path.name}.slot-{slot_index:02d}"
                    )
                    candidate = _open_owned_lock(slot_path)
                    try:
                        fcntl.flock(
                            candidate,
                            fcntl.LOCK_EX | fcntl.LOCK_NB,
                        )
                    except BlockingIOError:
                        os.close(candidate)
                        continue
                    except BaseException:
                        os.close(candidate)
                        raise
                    slot_descriptor = candidate
                    break
                if slot_descriptor is None:
                    time.sleep(0.05)
            try:
                yield
            finally:
                fcntl.flock(slot_descriptor, fcntl.LOCK_UN)
                os.close(slot_descriptor)
        finally:
            if gate_acquired:
                fcntl.flock(gate_descriptor, fcntl.LOCK_UN)
            os.close(gate_descriptor)

    @contextmanager
    def attempt_slot(self) -> Iterator[None]:
        # A complete Stage2/golden/replay operation acquires the permit before
        # constructing Stage1Reference so its execute-only digest sidecar is
        # covered too.  AttemptRuntime then enters the same pool deeper in the
        # call stack.  Re-enter only within the same host thread/process; other
        # threads and CLI processes still contend on the real semaphore/flock.
        pid = os.getpid()
        depth = int(getattr(self._local, "attempt_depth", 0))
        owner_pid = getattr(self._local, "attempt_pid", None)
        if depth and owner_pid == pid:
            self._local.attempt_depth = depth + 1
            try:
                yield
            finally:
                self._local.attempt_depth -= 1
            return
        # A post-fork child must not inherit a parent's logical reentrancy.
        self._local.attempt_depth = 0
        self._local.attempt_pid = None
        self._attempts.acquire()
        try:
            with self._cross_process_attempt_slot():
                self._local.attempt_pid = pid
                self._local.attempt_depth = 1
                try:
                    yield
                finally:
                    self._local.attempt_depth = 0
                    self._local.attempt_pid = None
        finally:
            self._attempts.release()

    @contextmanager
    def _cross_process_docker_slot(self) -> Iterator[None]:
        path = self.cross_process_docker_lock_path
        if path is None:
            yield
            return

        _ensure_owned_lock_parent(path)
        descriptor = _open_owned_lock(path)
        acquired = False
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            acquired = True
            yield
        finally:
            if acquired:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    @contextmanager
    def docker_slot(self) -> Iterator[None]:
        pid = os.getpid()
        depth = int(getattr(self._local, "docker_depth", 0))
        owner_pid = getattr(self._local, "docker_pid", None)
        if depth and owner_pid == pid:
            self._local.docker_depth = depth + 1
            try:
                yield
            finally:
                self._local.docker_depth -= 1
            return
        self._local.docker_depth = 0
        self._local.docker_pid = None
        self._docker.acquire()
        try:
            with self._cross_process_docker_slot():
                self._local.docker_pid = pid
                self._local.docker_depth = 1
                try:
                    yield
                finally:
                    self._local.docker_depth = 0
                    self._local.docker_pid = None
        finally:
            self._docker.release()


_GLOBAL_ATTEMPT_LIMIT = _official_attempt_limit()
GLOBAL_RESOURCE_POOL = AttemptResourcePool(
    max_active_attempts=_GLOBAL_ATTEMPT_LIMIT,
    docker_lifecycle_slots=configured_docker_lifecycle_slots(
        _GLOBAL_ATTEMPT_LIMIT
    ),
    global_parallel_capacity=GLOBAL_PARALLEL_CAPACITY,
    cross_process_lock_path=GLOBAL_ATTEMPT_LOCK,
    cross_process_docker_lock_path=GLOBAL_DOCKER_LIFECYCLE_LOCK,
)


__all__ = [
    "AttemptResourcePool",
    "GLOBAL_ATTEMPT_LOCK",
    "GLOBAL_DOCKER_LIFECYCLE_LOCK",
    "GLOBAL_RESOURCE_POOL",
    "PROJECT_RUNTIME_PARENT",
]
