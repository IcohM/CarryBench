"""Shared worker-count configuration for testability workflows."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any


WORKERS_ENV = "PB_TESTABILITY_MAX_ACTIVE_ATTEMPTS"
DOCKER_LIFECYCLE_SLOTS_ENV = "PB_TESTABILITY_DOCKER_LIFECYCLE_SLOTS"
DEFAULT_WORKERS = 1
DEFAULT_DOCKER_LIFECYCLE_SLOTS = 1
MAX_WORKERS = 8
# The benchmark-wide parallel admission pool is deliberately independent of a
# child CLI's local worker count.  A batch may use 2 or 3 local workers, but
# every process must compete for the same fixed set of eight global slots.
GLOBAL_PARALLEL_CAPACITY = MAX_WORKERS


def validate_workers(value: Any) -> int:
    """Return a supported worker count or raise a user-facing error."""

    if isinstance(value, bool):
        raise ValueError(f"workers must be an integer from 1 through {MAX_WORKERS}")
    try:
        workers = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"workers must be an integer from 1 through {MAX_WORKERS}"
        ) from exc
    if isinstance(value, float) and not value.is_integer():
        raise ValueError(f"workers must be an integer from 1 through {MAX_WORKERS}")
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"workers must be an integer from 1 through {MAX_WORKERS}")
    return workers


def configured_workers(
    environ: Mapping[str, str] | None = None,
) -> int:
    """Read the process-wide attempt-worker limit, defaulting to serial."""

    environment = os.environ if environ is None else environ
    return validate_workers(environment.get(WORKERS_ENV, DEFAULT_WORKERS))


def configured_docker_lifecycle_slots(
    workers: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    """Return the effective Docker lifecycle concurrency.

    Docker lifecycle calls remain globally serial even when attempts run in
    parallel.  Explicit ``AttemptResourcePool`` instances may still choose
    another process-local limit; the official cross-process pool may not.
    """

    environment = os.environ if environ is None else environ
    worker_count = (
        configured_workers(environment)
        if workers is None
        else validate_workers(workers)
    )
    requested = validate_workers(
        environment.get(
            DOCKER_LIFECYCLE_SLOTS_ENV,
            DEFAULT_DOCKER_LIFECYCLE_SLOTS,
        )
    )
    if requested != DEFAULT_DOCKER_LIFECYCLE_SLOTS:
        raise ValueError(
            f"{DOCKER_LIFECYCLE_SLOTS_ENV} is fixed to "
            f"{DEFAULT_DOCKER_LIFECYCLE_SLOTS}"
        )
    return min(requested, worker_count)


def configured_global_attempt_capacity(
    workers: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    """Return the effective cross-process attempt capacity.

    Serial processes use an exclusive gate and therefore have an effective
    capacity of one.  Parallel processes share the fixed benchmark-wide slot
    set.  Keeping this calculation in the scheduler gives protocol snapshots
    and runtime admission the same semantics.
    """

    environment = os.environ if environ is None else environ
    worker_count = (
        configured_workers(environment)
        if workers is None
        else validate_workers(workers)
    )
    return 1 if worker_count == 1 else GLOBAL_PARALLEL_CAPACITY


def environment_for_workers(
    workers: Any,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a child-process environment configured for one worker pool."""

    worker_count = validate_workers(workers)
    result = dict(os.environ if environ is None else environ)
    result[WORKERS_ENV] = str(worker_count)
    # Validate an inherited explicit lifecycle setting before launching a child.
    configured_docker_lifecycle_slots(worker_count, result)
    return result


__all__ = [
    "DEFAULT_WORKERS",
    "DEFAULT_DOCKER_LIFECYCLE_SLOTS",
    "DOCKER_LIFECYCLE_SLOTS_ENV",
    "GLOBAL_PARALLEL_CAPACITY",
    "MAX_WORKERS",
    "WORKERS_ENV",
    "configured_docker_lifecycle_slots",
    "configured_global_attempt_capacity",
    "configured_workers",
    "environment_for_workers",
    "validate_workers",
]
