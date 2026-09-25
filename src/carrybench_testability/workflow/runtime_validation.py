"""Shared validation for metered Stage1 executions.

Golden preparation and scored replay deliberately use the same
``AttemptRuntime`` contract.  This module is the corresponding host-side gate:
candidate process failures are observable behavior, while broker, identity,
ledger, and cleanup failures invalidate the execution infrastructure.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Mapping

from .execution_meter import verify_ledger_seal


INFRASTRUCTURE_EVENT_STATUSES = frozenset(
    {"abandoned", "cleanup_failed", "launch_failed", "terminated_on_shutdown"}
)
OBSERVABLE_EVENT_STATUSES = frozenset({"completed", "timed_out"})


class RuntimeValidationError(RuntimeError):
    """The harness did not satisfy the fixed execution contract."""


class RuntimeInfrastructureError(RuntimeValidationError):
    """Trusted execution infrastructure failed; the result is unscorable."""


def validate_candidate_execution_ledger(
    path: Path,
    *,
    expected_limit: int,
    expected_stage1_id: str,
    expected_executable_sha256: str,
) -> dict[str, Any]:
    """Validate one sealed ledger shared by golden and scored replay.

    A non-zero candidate exit is recorded as ``completed`` and a candidate
    timeout as ``timed_out``; both remain valid observations.  Invalid broker
    requests are harness failures.  Launch, cleanup, identity, and seal
    failures are infrastructure failures and must never be scored.
    """

    try:
        ledger = verify_ledger_seal(path)
    except Exception as exc:
        raise RuntimeInfrastructureError(
            f"execution ledger is invalid: {exc}"
        ) from exc
    if ledger.get("clean_shutdown") is not True:
        raise RuntimeInfrastructureError("execution ledger did not shut down cleanly")
    if ledger.get("stage1_id") != expected_stage1_id:
        raise RuntimeInfrastructureError("execution ledger Stage1 id differs")
    if ledger.get("executable_sha256") != expected_executable_sha256:
        raise RuntimeInfrastructureError("execution ledger executable hash differs")
    if ledger.get("limit") != expected_limit:
        raise RuntimeInfrastructureError(
            "execution ledger limit differs from the official budget"
        )
    events = ledger.get("events")
    if not isinstance(events, list):
        raise RuntimeInfrastructureError("execution ledger events are invalid")
    accepted_events = [
        event
        for event in events
        if isinstance(event, Mapping) and event.get("accepted") is True
    ]
    if any(event.get("status") == "request_invalid" for event in accepted_events):
        raise RuntimeValidationError(
            "execution ledger contains a harness request failure status: request_invalid"
        )
    if ledger.get("protocol_error_count") != 0:
        raise RuntimeValidationError("execution ledger contains harness protocol errors")
    failed = [
        event
        for event in accepted_events
        if event.get("status") in INFRASTRUCTURE_EVENT_STATUSES
        or event.get("status") not in OBSERVABLE_EVENT_STATUSES | {"request_invalid"}
    ]
    if failed:
        statuses = sorted({str(event.get("status")) for event in failed})
        raise RuntimeInfrastructureError(
            "execution ledger contains infrastructure failure status: "
            + ", ".join(statuses)
        )
    if ledger.get("accepted") != expected_limit or ledger.get("rejected") != 0:
        raise RuntimeValidationError(
            "execution ledger did not consume the exact candidate budget "
            f"(expected={expected_limit}, accepted={ledger.get('accepted')!r}, "
            f"rejected={ledger.get('rejected')!r})"
        )
    if len(accepted_events) != expected_limit:
        raise RuntimeInfrastructureError(
            "execution ledger accepted events are inconsistent"
        )
    return ledger


def decode_runtime_stream(value: Any) -> bytes:
    """Decode one bounded ``AttemptRuntime`` stream envelope."""

    if not isinstance(value, Mapping):
        raise RuntimeValidationError("runtime result is missing its stream envelope")
    encoding = value.get("encoding")
    data = value.get("data")
    if value.get("truncated"):
        raise RuntimeValidationError("runtime result was truncated")
    if not isinstance(data, str):
        raise RuntimeValidationError("runtime result stream data is invalid")
    if encoding == "utf-8":
        return data.encode("utf-8")
    if encoding == "base64":
        try:
            return base64.b64decode(data, validate=True)
        except (ValueError, TypeError) as exc:
            raise RuntimeValidationError(
                "runtime result stream is invalid base64"
            ) from exc
    raise RuntimeValidationError("runtime result stream encoding is unsupported")


__all__ = [
    "RuntimeInfrastructureError",
    "RuntimeValidationError",
    "decode_runtime_stream",
    "validate_candidate_execution_ledger",
]
