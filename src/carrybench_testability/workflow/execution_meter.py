"""Auditable execution-budget enforcement for one fixed Stage1 candidate.

The Stage2 model never selects an executable.  A source-blind client sends
only arguments, a ``/tmp`` working directory, and three standard-I/O file
descriptors to this broker.  The broker validates the complete request before
atomically reserving one launch, then executes the fixed candidate with the
public argv[0] ``/workspace/executable``.

This module contains no Docker orchestration.  It is deliberately usable by a
small executor sidecar and by pure unit tests; container lifecycle and resource
limits belong to ``AttemptRuntime``.
"""

from __future__ import annotations

import array
import errno
import fcntl
import hashlib
import json
import os
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence


LEDGER_SCHEMA_VERSION = "pb-testability-execution-ledger-v3"
READY_SCHEMA_VERSION = "pb-testability-candidate-executor-ready-v9"
FIXED_ARGV0 = "/workspace/executable"
LAUNCH_STATUS_ENV = "PB_CANDIDATE_LAUNCH_STATUS_FD"
LAUNCH_READY = b"PB_CANDIDATE_LAUNCH_READY\n"
MAX_LAUNCH_STATUS_BYTES = 1024
WORKSPACE_LEASE_PREFLIGHT = (
    "bounded_fd_relative_no_follow_full_tree_before_reservation"
)
WORKSPACE_LEASE_POSTFLIGHT = (
    "bounded_fd_relative_no_follow_full_tree_after_candidate_before_restore"
)
FAILURE_ATTRIBUTION_POLICY = (
    "pre_reservation_protocol_error_post_reservation_or_postflight_request_invalid_"
    "trusted_runtime_failures_infrastructure_primary_cause_preserved"
)

MAX_PACKET_BYTES = 1024 * 1024
MAX_ARGUMENTS = 512
MAX_ARGUMENT_BYTES = 512 * 1024
MAX_ACTION_LABEL_BYTES = 256
MAX_REQUEST_ID_BYTES = 256
MAX_RECORDED_PROTOCOL_ERRORS = 64
MAX_OWNERSHIP_HANDOFF_ENTRIES = 8192
MAX_OWNERSHIP_HANDOFF_DEPTH = 128

BUDGET_EXHAUSTED_EXIT = 125
METER_UNAVAILABLE_EXIT = 126
TIMEOUT_EXIT = 124

# Only these caller-controlled variables may cross into the candidate.  Broker
# control variables (socket path, action label, and similar) are intentionally
# absent. The validated mapping is the candidate's complete environment.
FORWARDED_ENV_NAMES = frozenset(
    {
        "COLUMNS",
        "COLOR",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LINES",
        "LUA_CPATH",
        "LUA_CPATH_5_1",
        "LUA_INIT",
        "LUA_INIT_5_1",
        "LUA_PATH",
        "LUA_PATH_5_1",
        "MATRIX_FLAG",
        "NO_COLOR",
        "PATH",
        "PROFILE",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
    }
)

# Evaluator-owned instrumentation variables are injected by the broker after
# validating the Stage2 request. They are never part of FORWARDED_ENV_NAMES,
# so an agent-authored harness cannot set, remove, or redirect them.
TRUSTED_INSTRUMENTATION_ENV_NAMES = frozenset(
    {
        "GCOV_PREFIX",
        "GCOV_PREFIX_STRIP",
        "GOCOVERDIR",
        "LLVM_PROFILE_FILE",
        "PB_COVERAGE_OUTPUT_ROOT",
    }
)

# Canonical defaults retained for runner setup and PATH validation. They are
# not implicitly merged into an individual candidate request.
FIXED_CANDIDATE_ENV = {
    "HOME": "/tmp",
    "TMPDIR": "/tmp",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TZ": "UTC",
}
SYSTEM_CANDIDATE_PATHS = frozenset(
    {
        FIXED_CANDIDATE_ENV["PATH"],
        "/usr/local/bin:/usr/bin:/bin",
    }
)


class ExecutionMeterError(RuntimeError):
    """Base class for execution-meter failures."""


class RequestValidationError(ExecutionMeterError, ValueError):
    """A request was rejected before it could consume launch budget."""


class LedgerStateError(ExecutionMeterError):
    """The ledger state transition would violate the meter invariant."""


@dataclass(frozen=True)
class Reservation:
    """Result of one atomic ledger reservation attempt."""

    accepted: bool
    event_index: int
    reason: str
    returncode: int | None


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json_bytes(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _atomic_json(
    path: Path,
    value: Mapping[str, Any],
    *,
    owner_uid: int | None = None,
    owner_gid: int | None = None,
    mode: int = 0o600,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), mode)
            if owner_uid is not None or owner_gid is not None:
                os.fchown(
                    handle.fileno(),
                    -1 if owner_uid is None else owner_uid,
                    -1 if owner_gid is None else owner_gid,
                )
            json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
        # Persist the directory entry as well as the file content when the
        # platform supports directory fsync.
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        except (AttributeError, OSError):
            directory_fd = None
        if directory_fd is not None:
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _decode_json_object(payload: bytes) -> dict[str, Any]:
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise RequestValidationError(f"duplicate JSON field: {key}")
            value[key] = item
        return value

    try:
        decoded = json.loads(
            payload.decode("utf-8"), object_pairs_hook=reject_duplicate_keys
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RequestValidationError(f"request is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise RequestValidationError("request must be a JSON object")
    return decoded


def _validate_short_string(value: Any, label: str, limit: int) -> str:
    if not isinstance(value, str) or not value:
        raise RequestValidationError(f"{label} must be a non-empty string")
    if "\x00" in value:
        raise RequestValidationError(f"{label} must not contain NUL")
    if len(value.encode("utf-8")) > limit:
        raise RequestValidationError(f"{label} exceeds {limit} bytes")
    return value


def _resolve_env_path(value: str, *, root: Path, label: str) -> Path:
    if not value.startswith("/"):
        raise RequestValidationError(f"{label} must use an absolute path below /tmp")
    try:
        resolved = Path(value).resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise RequestValidationError(f"{label} path cannot be resolved") from exc
    if not resolved.is_relative_to(root):
        raise RequestValidationError(f"{label} must stay below /tmp")
    return resolved


def _validate_environment_value(key: str, value: str, *, root: Path) -> None:
    """Keep task-required environment controls from becoming launch hooks.

    The registered tasks need fixture-local HOME/PATH/LUA_PATH values, but do
    not need startup hooks or library injection.  The broker enforces that
    distinction after resolving the attempt's real ``/tmp`` root.
    """

    if key in {"LUA_INIT", "LUA_INIT_5_1", "LUA_CPATH", "LUA_CPATH_5_1", "LUA_PATH_5_1"}:
        if value:
            raise RequestValidationError(f"{key} must be unset or empty")
        return
    if key in {"HOME", "XDG_CONFIG_HOME"}:
        _resolve_env_path(value, root=root, label=key)
        return
    if key == "PATH":
        if value in SYSTEM_CANDIDATE_PATHS:
            return
        components = value.split(":")
        if not components or any(not component for component in components):
            raise RequestValidationError("PATH entries must be non-empty absolute fixture paths")
        for component in components:
            _resolve_env_path(component, root=root, label="PATH")
        return
    if key == "LUA_PATH":
        # Empty components implement Lua's documented ``;;`` default-path
        # splice.  Every caller-supplied component must still be fixture-local.
        for component in value.split(";"):
            if not component:
                continue
            probe = component.replace("?", "pb_module").replace("!", "pb_exec")
            _resolve_env_path(probe, root=root, label="LUA_PATH")


def validate_request(
    value: Any,
    *,
    allowed_cwd_root: Path | str,
    allowed_env_names: frozenset[str] = FORWARDED_ENV_NAMES,
) -> dict[str, Any]:
    """Validate and normalize one args-only candidate request.

    Validation is intentionally complete before ``ExecutionLedger.reserve`` is
    called.  Invalid requests therefore never consume a launch.  ``cwd`` must
    resolve to the configured ``/tmp`` tree; symlink escapes are rejected.
    """

    if not isinstance(value, dict):
        raise RequestValidationError("request must be a JSON object")
    expected_fields = {
        "op",
        "request_id",
        "action_label",
        "args",
        "cwd",
        "env",
        "timeout_seconds",
    }
    extra = set(value) - expected_fields
    missing = (expected_fields - {"timeout_seconds"}) - set(value)
    if extra:
        raise RequestValidationError(
            f"request contains unsupported fields: {', '.join(sorted(extra))}"
        )
    if missing:
        raise RequestValidationError(
            f"request is missing fields: {', '.join(sorted(missing))}"
        )
    if value["op"] != "run":
        raise RequestValidationError("request op must be 'run'")

    request_id = _validate_short_string(
        value["request_id"], "request_id", MAX_REQUEST_ID_BYTES
    )
    action_label = _validate_short_string(
        value["action_label"], "action_label", MAX_ACTION_LABEL_BYTES
    )

    args = value["args"]
    if not isinstance(args, list) or len(args) > MAX_ARGUMENTS:
        raise RequestValidationError(
            f"args must be a list with at most {MAX_ARGUMENTS} entries"
        )
    if any(not isinstance(item, str) or "\x00" in item for item in args):
        raise RequestValidationError("every args entry must be a NUL-free string")
    if sum(len(item.encode("utf-8")) for item in args) > MAX_ARGUMENT_BYTES:
        raise RequestValidationError(f"args exceed {MAX_ARGUMENT_BYTES} bytes")

    cwd_value = value["cwd"]
    if not isinstance(cwd_value, str) or not cwd_value.startswith("/"):
        raise RequestValidationError("cwd must be an absolute path")
    try:
        root = Path(allowed_cwd_root).resolve(strict=True)
        cwd = Path(cwd_value).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise RequestValidationError(f"cwd cannot be resolved: {exc}") from exc
    if not root.is_dir():
        raise RequestValidationError("allowed cwd root is not a directory")
    if not cwd.is_dir() or not cwd.is_relative_to(root):
        raise RequestValidationError("cwd must be a directory within /tmp")

    environment = value["env"]
    if not isinstance(environment, dict):
        raise RequestValidationError("env must be a string mapping")
    invalid_names = set(environment) - set(allowed_env_names)
    if invalid_names:
        raise RequestValidationError(
            f"env contains forbidden names: {', '.join(sorted(invalid_names))}"
        )
    normalized_env: dict[str, str] = {}
    for key, item in environment.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise RequestValidationError("env must be a string mapping")
        if "\x00" in key or "=" in key or "\x00" in item:
            raise RequestValidationError("env names and values must be process-safe")
        _validate_environment_value(key, item, root=root)
        normalized_env[key] = item

    timeout_value = value.get("timeout_seconds", 10.0)
    if (
        isinstance(timeout_value, bool)
        or not isinstance(timeout_value, (int, float))
        or not 0.05 <= float(timeout_value) <= 60.0
    ):
        raise RequestValidationError("timeout_seconds must be between 0.05 and 60")

    return {
        "op": "run",
        "request_id": request_id,
        "action_label": action_label,
        "args": list(args),
        "cwd": str(cwd),
        "env": normalized_env,
        "timeout_seconds": float(timeout_value),
    }


class ExecutionLedger:
    """Thread-safe, atomically persisted launch ledger.

    At most one event may have status ``reserved``.  Reaching the limit and a
    simultaneous active launch are explicit rejections and do not increment
    ``accepted``.  An accepted reservation increments the counter before any
    process-start attempt, so start failures consume budget as required.
    """

    def __init__(
        self,
        *,
        path: Path | str,
        limit: int,
        stage1_id: str,
        executable_sha256: str,
        publish_uid: int | None = None,
        publish_gid: int | None = None,
    ) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("execution budget limit must be a positive integer")
        if not isinstance(stage1_id, str) or not stage1_id:
            raise ValueError("stage1_id must be non-empty")
        if (
            not isinstance(executable_sha256, str)
            or len(executable_sha256) != 64
            or any(character not in "0123456789abcdef" for character in executable_sha256)
        ):
            raise ValueError("executable_sha256 must be a lowercase SHA-256 digest")
        self.path = Path(path).expanduser().resolve(strict=False)
        self.publish_uid = publish_uid
        self.publish_gid = publish_gid
        if self.path.exists():
            raise FileExistsError(f"refusing to reuse execution ledger: {self.path}")
        self._lock = threading.RLock()
        now = utc_now()
        self._value: dict[str, Any] = {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "stage1_id": stage1_id,
            "executable_sha256": executable_sha256,
            "fixed_argv0": FIXED_ARGV0,
            "workspace_lease_preflight": WORKSPACE_LEASE_PREFLIGHT,
            "workspace_lease_postflight": WORKSPACE_LEASE_POSTFLIGHT,
            "failure_attribution": FAILURE_ATTRIBUTION_POLICY,
            "limit": limit,
            "accepted": 0,
            "rejected": 0,
            "protocol_error_count": 0,
            "protocol_errors_not_recorded": 0,
            "active": 0,
            "exhausted": False,
            "sealed": False,
            "clean_shutdown": None,
            "created_at": now,
            "updated_at": now,
            "events": [],
            "protocol_errors": [],
            "seal": None,
        }
        self._persist()

    def _persist(self) -> None:
        _atomic_json(
            self.path,
            self._value,
            owner_uid=self.publish_uid,
            owner_gid=self.publish_gid,
            mode=0o640 if self.publish_uid is not None else 0o600,
        )

    @property
    def value(self) -> dict[str, Any]:
        with self._lock:
            return deepcopy(self._value)

    @property
    def sealed(self) -> bool:
        with self._lock:
            return bool(self._value["sealed"])

    def _ensure_open(self) -> None:
        if self._value["sealed"]:
            raise LedgerStateError("execution ledger is sealed")

    @staticmethod
    def _request_event(request: Mapping[str, Any], peer: Mapping[str, int] | None) -> dict[str, Any]:
        return {
            "event_index": 0,
            "request_id": request["request_id"],
            "action_label": request["action_label"],
            "argv": [FIXED_ARGV0, *request["args"]],
            "cwd": request["cwd"],
            "env_names": sorted(request["env"]),
            "timeout_seconds": request["timeout_seconds"],
            "peer": dict(peer) if peer is not None else None,
            "reserved_at": utc_now(),
        }

    def reserve(
        self,
        request: Mapping[str, Any],
        *,
        peer: Mapping[str, int] | None = None,
        authorization_limit: int | None = None,
    ) -> Reservation:
        with self._lock:
            self._ensure_open()
            event = self._request_event(request, peer)
            event["event_index"] = len(self._value["events"])
            accepted = int(self._value["accepted"])
            maximum_limit = int(self._value["limit"])
            effective_limit = (
                maximum_limit
                if authorization_limit is None
                else authorization_limit
            )
            if (
                isinstance(effective_limit, bool)
                or not isinstance(effective_limit, int)
                or effective_limit < 1
                or effective_limit > maximum_limit
            ):
                raise LedgerStateError(
                    "execution authorization limit is outside the ledger budget"
                )
            if accepted >= effective_limit:
                reason = "budget_exhausted"
            elif int(self._value["active"]) != 0:
                reason = "candidate_busy"
            else:
                reason = "accepted"

            if reason == "accepted":
                self._value["accepted"] = accepted + 1
                self._value["active"] = 1
                event.update(
                    {
                        "accepted": True,
                        "reservation": self._value["accepted"],
                        "status": "reserved",
                    }
                )
                returncode = None
            else:
                self._value["rejected"] = int(self._value["rejected"]) + 1
                event.update(
                    {
                        "accepted": False,
                        "status": "rejected",
                        "reason": reason,
                        "returncode": BUDGET_EXHAUSTED_EXIT,
                        "finished_at": utc_now(),
                    }
                )
                returncode = BUDGET_EXHAUSTED_EXIT

            self._value["events"].append(event)
            self._value["exhausted"] = int(self._value["accepted"]) >= int(
                self._value["limit"]
            )
            self._value["updated_at"] = utc_now()
            self._persist()
            return Reservation(
                accepted=reason == "accepted",
                event_index=int(event["event_index"]),
                reason=reason,
                returncode=returncode,
            )

    def finish(
        self,
        event_index: int,
        *,
        status: str,
        returncode: int,
        pid: int | None,
    ) -> None:
        if status not in {
            "completed",
            "timed_out",
            "request_invalid",
            "launch_failed",
            "terminated_on_shutdown",
            "cleanup_failed",
        }:
            raise ValueError(f"unsupported candidate completion status: {status}")
        with self._lock:
            self._ensure_open()
            try:
                event = self._value["events"][event_index]
            except (IndexError, TypeError) as exc:
                raise LedgerStateError("unknown execution event") from exc
            if not event.get("accepted") or event.get("status") != "reserved":
                raise LedgerStateError("execution event is not an active reservation")
            if int(self._value["active"]) != 1:
                raise LedgerStateError("ledger active count is inconsistent")
            event.update(
                {
                    "status": status,
                    "returncode": int(returncode),
                    "candidate_pid": pid,
                    "finished_at": utc_now(),
                }
            )
            self._value["active"] = 0
            self._value["updated_at"] = utc_now()
            self._persist()

    def record_protocol_error(self, message: str) -> None:
        """Record a pre-reservation rejection without consuming launch budget."""

        with self._lock:
            self._ensure_open()
            self._value["protocol_error_count"] = int(
                self._value["protocol_error_count"]
            ) + 1
            errors = self._value["protocol_errors"]
            if len(errors) < MAX_RECORDED_PROTOCOL_ERRORS:
                errors.append(
                    {
                        "recorded_at": utc_now(),
                        "message": str(message)[:1024],
                    }
                )
            else:
                self._value["protocol_errors_not_recorded"] = int(
                    self._value["protocol_errors_not_recorded"]
                ) + 1
            self._value["updated_at"] = utc_now()
            self._persist()

    def seal(self, *, clean_shutdown: bool, reason: str) -> dict[str, Any]:
        """Make the ledger immutable and attach a self-verifiable content hash."""

        with self._lock:
            if self._value["sealed"]:
                return deepcopy(self._value)
            clean = bool(clean_shutdown)
            if int(self._value["active"]) != 0:
                clean = False
                for event in self._value["events"]:
                    if event.get("accepted") and event.get("status") == "reserved":
                        event.update(
                            {
                                "status": "abandoned",
                                "returncode": METER_UNAVAILABLE_EXIT,
                                "candidate_pid": None,
                                "finished_at": utc_now(),
                            }
                        )
                self._value["active"] = 0

            sealed_at = utc_now()
            self._value.update(
                {
                    "sealed": True,
                    "clean_shutdown": clean,
                    "updated_at": sealed_at,
                    "seal": None,
                }
            )
            digest = hashlib.sha256(_canonical_json_bytes(self._value)).hexdigest()
            self._value["seal"] = {
                "sealed_at": sealed_at,
                "reason": str(reason)[:1024],
                "clean_shutdown": clean,
                "content_sha256": digest,
            }
            self._persist()
            return deepcopy(self._value)


def verify_ledger_seal(path: Path | str) -> dict[str, Any]:
    """Load a sealed ledger and verify its embedded canonical-content hash."""

    ledger_path = Path(path)
    try:
        value = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LedgerStateError(f"cannot read execution ledger: {exc}") from exc
    if not isinstance(value, dict) or value.get("schema_version") != LEDGER_SCHEMA_VERSION:
        raise LedgerStateError("execution ledger has an unsupported schema")
    seal = value.get("seal")
    if not value.get("sealed") or not isinstance(seal, dict):
        raise LedgerStateError("execution ledger is not sealed")
    expected = seal.get("content_sha256")
    unsigned = deepcopy(value)
    unsigned["seal"] = None
    actual = hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()
    if expected != actual:
        raise LedgerStateError("execution ledger seal hash does not match")
    if int(value.get("active", -1)) != 0:
        raise LedgerStateError("sealed execution ledger still has an active process")
    if int(value.get("accepted", -1)) > int(value.get("limit", -1)):
        raise LedgerStateError("execution ledger exceeds its launch budget")
    return value


def _received_fds(ancillary: Sequence[tuple[int, int, bytes]]) -> list[int]:
    result: list[int] = []
    for level, kind, data in ancillary:
        if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
            continue
        values = array.array("i")
        usable = len(data) - (len(data) % values.itemsize)
        values.frombytes(data[:usable])
        result.extend(values.tolist())
    return result


def _peer_credentials(connection: socket.socket) -> dict[str, int] | None:
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        values = array.array("i")
        values.frombytes(raw)
        if len(values) < 3:
            return None
        return {"pid": int(values[0]), "uid": int(values[1]), "gid": int(values[2])}
    except OSError:
        return None


def _send_json(connection: socket.socket, value: Mapping[str, Any]) -> None:
    connection.send(_canonical_json_bytes(value))


def _write_marker(descriptor: int, message: str) -> None:
    try:
        os.write(descriptor, (message.rstrip() + "\n").encode("utf-8", errors="replace"))
    except OSError:
        pass


def _read_launch_status(descriptor: int, *, timeout_seconds: float) -> bytes:
    """Read the launcher handshake until exec closes its CLOEXEC pipe."""

    deadline = time.monotonic() + timeout_seconds
    payload = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ExecutionMeterError("candidate launcher handshake timed out")
        try:
            readable, _writable, _exceptional = select.select(
                [descriptor], [], [], remaining
            )
        except OSError as exc:
            raise ExecutionMeterError(
                f"candidate launcher handshake failed: {exc}"
            ) from exc
        if not readable:
            raise ExecutionMeterError("candidate launcher handshake timed out")
        try:
            chunk = os.read(descriptor, MAX_LAUNCH_STATUS_BYTES + 1)
        except OSError as exc:
            raise ExecutionMeterError(
                f"candidate launcher handshake failed: {exc}"
            ) from exc
        if not chunk:
            return bytes(payload)
        payload.extend(chunk)
        if len(payload) > MAX_LAUNCH_STATUS_BYTES:
            raise ExecutionMeterError("candidate launcher handshake is too large")


class CandidateBroker:
    """SOCK_SEQPACKET broker for one immutable, hash-pinned candidate."""

    def __init__(
        self,
        *,
        socket_path: Path | str,
        ledger: ExecutionLedger,
        real_executable: Path | str,
        allowed_cwd_root: Path | str,
        timeout_seconds: float,
        ready_file: Path | str | None = None,
        socket_mode: int = 0o660,
        allowed_env_names: frozenset[str] = FORWARDED_ENV_NAMES,
        trusted_environment: Mapping[str, str] | None = None,
        executable_hash_preverified: bool = False,
        executable_hash_verification: str = "executor_sha256",
        candidate_launcher: Path | str | None = None,
        candidate_sandbox_uid: int | None = None,
        candidate_sandbox_gid: int | None = None,
        allowed_peer_uids: frozenset[int] | None = None,
        scope_owner_delegations: frozenset[tuple[str, int, int]] = frozenset(),
        socket_owner_uid: int | None = None,
        socket_owner_gid: int | None = None,
        ready_owner_uid: int | None = None,
        ready_owner_gid: int | None = None,
        subreaper_enabled: bool = False,
        docker_integration_status: str = "not_applicable",
        authorization_file: Path | str | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("candidate timeout must be positive")
        if socket_mode & ~0o777:
            raise ValueError("socket mode must contain only Unix permission bits")
        self.socket_path = Path(socket_path).expanduser().resolve(strict=False)
        self.ready_file = (
            Path(ready_file).expanduser().resolve(strict=False)
            if ready_file is not None
            else None
        )
        self.ledger = ledger
        self.real_executable = Path(real_executable).resolve(strict=True)
        self.allowed_cwd_root = Path(allowed_cwd_root).resolve(strict=True)
        self.timeout_seconds = float(timeout_seconds)
        self.socket_mode = socket_mode
        self.allowed_env_names = frozenset(allowed_env_names)
        raw_trusted_environment = dict(trusted_environment or {})
        invalid_trusted_names = (
            set(raw_trusted_environment) - TRUSTED_INSTRUMENTATION_ENV_NAMES
        )
        if invalid_trusted_names:
            raise ValueError(
                "trusted instrumentation environment contains invalid names"
            )
        for name, value in raw_trusted_environment.items():
            if (
                not isinstance(name, str)
                or not isinstance(value, str)
                or not value
                or "\x00" in value
                or "\n" in value
                or "\r" in value
            ):
                raise ValueError(
                    "trusted instrumentation environment is not process-safe"
                )
        self.trusted_environment = raw_trusted_environment
        self.executable_hash_preverified = bool(executable_hash_preverified)
        self.executable_hash_verification = str(executable_hash_verification)
        self.candidate_launcher = (
            Path(candidate_launcher).resolve(strict=True)
            if candidate_launcher is not None
            else None
        )
        self.candidate_sandbox_uid = candidate_sandbox_uid
        self.candidate_sandbox_gid = candidate_sandbox_gid
        self.allowed_peer_uids = allowed_peer_uids
        normalized_delegations: set[tuple[str, int, int]] = set()
        for raw_scope, owner_uid, requester_uid in scope_owner_delegations:
            scope = Path(raw_scope)
            if (
                not scope.is_absolute()
                or ".." in scope.parts
                or scope.parent != self.allowed_cwd_root
                or min(owner_uid, requester_uid) < 0
                or (
                    allowed_peer_uids is not None
                    and requester_uid not in allowed_peer_uids
                )
            ):
                raise ValueError("candidate scope-owner delegation is invalid")
            normalized_delegations.add(
                (str(scope), int(owner_uid), int(requester_uid))
            )
        self.scope_owner_delegations = frozenset(normalized_delegations)
        self.socket_owner_uid = socket_owner_uid
        self.socket_owner_gid = socket_owner_gid
        self.ready_owner_uid = ready_owner_uid
        self.ready_owner_gid = ready_owner_gid
        self.subreaper_enabled = bool(subreaper_enabled)
        self.docker_integration_status = str(docker_integration_status)
        self.authorization_file = (
            Path(authorization_file).expanduser().resolve(strict=False)
            if authorization_file is not None
            else None
        )
        if not self.real_executable.is_file():
            raise ValueError("fixed candidate executable is not a regular file")
        if not os.access(self.real_executable, os.X_OK):
            raise ValueError("fixed candidate executable is not executable")
        if (
            not self.executable_hash_preverified
            and sha256_file(self.real_executable) != ledger.value["executable_sha256"]
        ):
            raise ValueError("fixed candidate executable hash does not match ledger")
        if self.executable_hash_preverified and self.executable_hash_verification not in {
            "executor_sha256",
            "trusted_readonly_admission",
        }:
            raise ValueError("invalid executable hash verification method")
        if not self.allowed_cwd_root.is_dir():
            raise ValueError("allowed cwd root is not a directory")
        if self.candidate_launcher is not None:
            if not self.candidate_launcher.is_file():
                raise ValueError("candidate launcher is not a regular file")
            if self.candidate_sandbox_uid is None or self.candidate_sandbox_gid is None:
                raise ValueError("candidate launcher requires a sandbox uid and gid")
            if self.allowed_peer_uids is None:
                raise ValueError("candidate launcher requires an allowed peer UID set")
            if self.candidate_sandbox_uid in self.allowed_peer_uids:
                raise ValueError("candidate sandbox UID must not be an allowed broker peer")

        self._server: socket.socket | None = None
        self._stop = threading.Event()
        self._shutdown_lock = threading.Lock()
        # Python signal handlers run on the main thread.  RLock avoids a
        # self-deadlock if SIGTERM arrives while that thread is publishing the
        # just-started process pointer.
        self._active_lock = threading.RLock()
        self._active_process: subprocess.Popen[bytes] | None = None
        self._started = False
        self._closed = False
        self._termination_failed = False

    def _authorization_limit(self) -> int:
        maximum = int(self.ledger.value["limit"])
        if self.authorization_file is None:
            return maximum
        try:
            value = json.loads(self.authorization_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LedgerStateError(
                "candidate authorization file is unavailable or invalid"
            ) from exc
        if (
            not isinstance(value, dict)
            or value.get("schema_version")
            != "pb-testability-candidate-authorization-v1"
            or value.get("maximum_limit") != maximum
        ):
            raise LedgerStateError("candidate authorization contract is invalid")
        active = value.get("active_limit")
        if (
            isinstance(active, bool)
            or not isinstance(active, int)
            or active < 1
            or active > maximum
        ):
            raise LedgerStateError("candidate authorization limit is invalid")
        return active

    def start(self) -> None:
        if self._started or self._closed:
            raise ExecutionMeterError("candidate broker cannot be started twice")
        if self.socket_path.exists():
            raise FileExistsError(f"refusing to reuse broker socket: {self.socket_path}")
        if self.ready_file is not None and self.ready_file.exists():
            raise FileExistsError(f"refusing to reuse ready file: {self.ready_file}")
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            server.bind(str(self.socket_path))
            # Set the mode before transferring ownership to the runner peer;
            # doing so keeps socket publication independent of the executor's
            # narrowly retained CAP_FOWNER restore capability.
            self.socket_path.chmod(self.socket_mode)
            if self.socket_owner_uid is not None or self.socket_owner_gid is not None:
                os.chown(
                    self.socket_path,
                    -1 if self.socket_owner_uid is None else self.socket_owner_uid,
                    -1 if self.socket_owner_gid is None else self.socket_owner_gid,
                )
            server.listen(8)
            server.settimeout(0.25)
        except BaseException:
            server.close()
            self.socket_path.unlink(missing_ok=True)
            raise
        self._server = server
        self._started = True
        if self.ready_file is not None:
            _atomic_json(
                self.ready_file,
                {
                    "schema_version": READY_SCHEMA_VERSION,
                    "pid": os.getpid(),
                    "socket": str(self.socket_path),
                    "ledger": str(self.ledger.path),
                    "stage1_id": self.ledger.value["stage1_id"],
                    "executable_sha256": self.ledger.value["executable_sha256"],
                    "executable_hash_verification": self.executable_hash_verification,
                    "fixed_argv0": FIXED_ARGV0,
                    "budget": self.ledger.value["limit"],
                    "allowed_cwd_root": str(self.allowed_cwd_root),
                    "forwarded_env_names": sorted(self.allowed_env_names),
                    "trusted_instrumentation_env_names": sorted(
                        self.trusted_environment
                    ),
                    "broker_uid": os.getuid(),
                    "broker_gid": os.getgid(),
                    "allowed_peer_uids": (
                        sorted(self.allowed_peer_uids)
                        if self.allowed_peer_uids is not None
                        else None
                    ),
                    "scope_owner_delegations": [
                        {
                            "scope": scope,
                            "owner_uid": owner_uid,
                            "requester_uid": requester_uid,
                        }
                        for scope, owner_uid, requester_uid in sorted(
                            self.scope_owner_delegations
                        )
                    ],
                    "candidate_uid": self.candidate_sandbox_uid,
                    "candidate_gid": self.candidate_sandbox_gid,
                    "candidate_launcher": str(self.candidate_launcher),
                    "candidate_no_new_privileges": self.candidate_launcher is not None,
                    "candidate_capability_sets": (
                        "all_zero" if self.candidate_launcher is not None else "inherited"
                    ),
                    "candidate_exec_handshake": (
                        "cloexec_pipe_ready_then_eof_failure_marker"
                        if self.candidate_launcher is not None
                        else "disabled"
                    ),
                    "candidate_exec_strategy": (
                        "script_path_or_native_pinned_fd"
                        if self.candidate_launcher is not None
                        else "direct_path"
                    ),
                    "workspace_lease_preflight": WORKSPACE_LEASE_PREFLIGHT,
                    "workspace_lease_postflight": WORKSPACE_LEASE_POSTFLIGHT,
                    "failure_attribution": FAILURE_ATTRIBUTION_POLICY,
                    "descendant_cleanup": (
                        "process_group_plus_candidate_uid_sweep"
                        if self.candidate_sandbox_uid is not None
                        else "process_group_only"
                    ),
                    "candidate_scratch_ownership_handoff": (
                        "invocation_private_workspace_root_fd_relative_no_follow_cwd_fd_fchdir_"
                        "current_peer_owned_with_fixed_pb_probe_delegation_"
                        "restore_original_uid_gid_mode"
                        if self.candidate_sandbox_uid is not None
                        else "disabled"
                    ),
                    "subreaper_enabled": self.subreaper_enabled,
                    "docker_integration_status": self.docker_integration_status,
                    "created_at": utc_now(),
                },
                owner_uid=self.ready_owner_uid,
                owner_gid=self.ready_owner_gid,
                mode=0o640 if self.ready_owner_uid is not None else 0o600,
            )

    def request_stop(self) -> None:
        self._stop.set()
        self._terminate_active_process()

    def _terminate_active_process(self) -> None:
        with self._active_lock:
            process = self._active_process
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            self._termination_failed = True

    def _kill_process_group(self, process_group: int) -> None:
        """Remove descendants that outlive a normally exited CLI parent."""

        try:
            os.killpg(process_group, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            self._termination_failed = True

    def _sandbox_process_ids(self) -> list[int]:
        if self.candidate_sandbox_uid is None:
            return []
        result: list[int] = []
        try:
            entries = list(Path("/proc").iterdir())
        except OSError:
            self._termination_failed = True
            return [-1]
        for entry in entries:
            if not entry.name.isdigit() or int(entry.name) == os.getpid():
                continue
            try:
                status = (entry / "status").read_text(encoding="utf-8")
            except FileNotFoundError:
                continue
            except OSError:
                self._termination_failed = True
                continue
            uid_line = next(
                (line for line in status.splitlines() if line.startswith("Uid:")), ""
            )
            values = uid_line.split()[1:]
            if values and int(values[0]) == self.candidate_sandbox_uid:
                result.append(int(entry.name))
        return sorted(result)

    @staticmethod
    def _reap_adopted_children() -> None:
        while True:
            try:
                pid, _status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid <= 0:
                return

    def _remove_sandbox_processes(self) -> bool:
        if self.candidate_sandbox_uid is None:
            return True
        deadline = time.monotonic() + 2.0
        while True:
            pids = self._sandbox_process_ids()
            if pids == [-1]:
                return False
            if not pids:
                self._reap_adopted_children()
                if not self._sandbox_process_ids():
                    return True
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    self._termination_failed = True
            self._reap_adopted_children()
            if time.monotonic() >= deadline:
                self._termination_failed = True
                return False
            time.sleep(0.01)

    def _secure_chown_tree(
        self,
        root: Path | str,
        *,
        uid: int,
        gid: int,
        only_uid: int | None = None,
        include_root: bool = True,
        expected_root_identity: tuple[int, int] | None = None,
        dry_run: bool = False,
    ) -> int:
        """Chown one bounded /tmp subtree without following path symlinks.

        When ``include_root`` is false, only the contents are handed off.  The
        caller uses this for a control directory that must retain its stable
        owner.  A regular-file hardlink is rejected because changing its owner
        could otherwise mutate an inode outside this bounded tree.
        """

        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            root_fd = os.open(root, flags)
        except OSError as exc:
            if exc.errno in {
                errno.EACCES,
                errno.ENOENT,
                errno.ENOTDIR,
                errno.ELOOP,
            }:
                raise ExecutionMeterError(
                    "candidate workspace root changed during ownership handoff"
                ) from exc
            raise
        seen = 0
        changed = 0

        file_flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        file_flags |= getattr(os, "O_NOFOLLOW", 0)

        def visit(directory_fd: int, *, depth: int) -> None:
            nonlocal seen, changed
            try:
                entries = os.scandir(directory_fd)
            except OSError as exc:
                raise ExecutionMeterError(f"cannot enumerate candidate scratch: {exc}") from exc
            with entries:
                for entry in entries:
                    name = entry.name
                    seen += 1
                    if seen > MAX_OWNERSHIP_HANDOFF_ENTRIES:
                        raise ExecutionMeterError(
                            "candidate scratch ownership handoff is too large"
                        )
                    try:
                        info = os.stat(
                            name,
                            dir_fd=directory_fd,
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if depth >= MAX_OWNERSHIP_HANDOFF_DEPTH:
                            raise ExecutionMeterError(
                                "candidate scratch ownership handoff is too deep"
                            )
                        try:
                            child_fd = os.open(name, flags, dir_fd=directory_fd)
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            raise ExecutionMeterError(
                                f"candidate scratch directory is unsafe: {exc}"
                            ) from exc
                        try:
                            opened = os.fstat(child_fd)
                            if (opened.st_dev, opened.st_ino) != (
                                info.st_dev,
                                info.st_ino,
                            ):
                                raise ExecutionMeterError(
                                    "candidate scratch changed during ownership handoff"
                                )
                            visit(child_fd, depth=depth + 1)
                            if (
                                not dry_run
                                and (only_uid is None or opened.st_uid == only_uid)
                            ):
                                os.fchown(child_fd, uid, gid)
                                changed += 1
                        finally:
                            os.close(child_fd)
                    elif stat.S_ISREG(info.st_mode):
                        try:
                            file_fd = os.open(name, file_flags, dir_fd=directory_fd)
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            raise ExecutionMeterError(
                                f"candidate scratch file is unsafe: {exc}"
                            ) from exc
                        try:
                            opened = os.fstat(file_fd)
                            if (opened.st_dev, opened.st_ino) != (
                                info.st_dev,
                                info.st_ino,
                            ):
                                raise ExecutionMeterError(
                                    "candidate scratch changed during ownership handoff"
                                )
                            if opened.st_nlink > 1:
                                raise ExecutionMeterError(
                                    "candidate scratch contains a regular-file hardlink"
                                )
                            if (
                                not dry_run
                                and (only_uid is None or opened.st_uid == only_uid)
                            ):
                                os.fchown(file_fd, uid, gid)
                                changed += 1
                        finally:
                            os.close(file_fd)
                    elif stat.S_ISLNK(info.st_mode):
                        # Link ownership is irrelevant to traversal and mutation;
                        # leaving it unchanged avoids a name-based chown race.
                        continue
                    else:
                        raise ExecutionMeterError(
                            "candidate scratch contains a special file"
                        )

        try:
            root_info = os.fstat(root_fd)
            if expected_root_identity is not None and (
                root_info.st_dev,
                root_info.st_ino,
            ) != expected_root_identity:
                raise ExecutionMeterError(
                    "candidate workspace root changed during ownership handoff"
                )
            visit(root_fd, depth=0)
            if (
                not dry_run
                and include_root
                and (only_uid is None or root_info.st_uid == only_uid)
            ):
                os.fchown(root_fd, uid, gid)
                changed += 1
            return changed
        finally:
            os.close(root_fd)

    def _scenario_root_for_cwd(
        self, cwd: Path | str
    ) -> tuple[Path, tuple[int, int], tuple[int, int]]:
        """Return the private top-level workspace containing ``cwd``.

        The scratch mount is shared by the runner and the broker, so the
        candidate must never receive a lease over the mount root itself.  Open
        the first component relative to the trusted root with ``O_NOFOLLOW``
        before handing it off; this also rejects a top-level symlink swap.
        """

        root = self.allowed_cwd_root
        try:
            cwd_path = Path(cwd).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise RequestValidationError(
                "candidate cwd is unavailable or unsafe"
            ) from exc
        try:
            relative = cwd_path.relative_to(root)
        except ValueError as exc:
            raise RequestValidationError(
                "candidate cwd must stay below the attempt scratch root"
            ) from exc
        if not relative.parts:
            raise RequestValidationError(
                "candidate cwd must be below the attempt scratch root"
            )

        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        root_fd = os.open(root, flags)
        workspace_identity: tuple[int, int]
        try:
            child_fd = os.open(relative.parts[0], flags, dir_fd=root_fd)
            try:
                info = os.fstat(child_fd)
                if not stat.S_ISDIR(info.st_mode):
                    raise RequestValidationError(
                        "candidate workspace root must be a real directory"
                    )
                workspace_identity = (info.st_dev, info.st_ino)
            finally:
                os.close(child_fd)
        except OSError as exc:
            raise RequestValidationError(
                "candidate workspace root is unavailable or unsafe"
            ) from exc
        finally:
            os.close(root_fd)
        try:
            cwd_info = os.stat(cwd_path, follow_symlinks=False)
        except OSError as exc:
            raise RequestValidationError(
                "candidate cwd is unavailable or unsafe"
            ) from exc
        if not stat.S_ISDIR(cwd_info.st_mode):
            raise RequestValidationError("candidate cwd must be a real directory")
        return (
            root / relative.parts[0],
            workspace_identity,
            (cwd_info.st_dev, cwd_info.st_ino),
        )

    def _validate_workspace_lease(
        self,
        *,
        workspace_root: Path,
        workspace_identity: tuple[int, int],
        cwd: Path | str,
        cwd_identity: tuple[int, int],
        peer: Mapping[str, int] | None,
        validate_tree: bool,
    ) -> tuple[tuple[int, int], int]:
        """Validate the request-owned scope without changing its ownership."""

        if peer is None:
            raise RequestValidationError("candidate request has no authenticated peer")
        try:
            root_info = workspace_root.lstat()
        except OSError as exc:
            raise RequestValidationError(
                "candidate workspace root is unavailable"
            ) from exc
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            raise RequestValidationError("candidate workspace root is unsafe")
        if (root_info.st_dev, root_info.st_ino) != workspace_identity:
            raise RequestValidationError("candidate workspace root changed before launch")

        requester_uid = int(peer["uid"])
        delegated = (
            str(workspace_root),
            int(root_info.st_uid),
            requester_uid,
        ) in self.scope_owner_delegations
        if root_info.st_uid != requester_uid and not delegated:
            raise RequestValidationError(
                "candidate workspace root is not owned by an authenticated attempt peer"
            )

        try:
            cwd_info = Path(cwd).lstat()
        except OSError as exc:
            raise RequestValidationError("candidate cwd is unavailable") from exc
        if not stat.S_ISDIR(cwd_info.st_mode):
            raise RequestValidationError("candidate cwd must be a real directory")
        if (cwd_info.st_dev, cwd_info.st_ino) != cwd_identity:
            raise RequestValidationError("candidate cwd changed before launch")

        if validate_tree:
            try:
                self._secure_chown_tree(
                    workspace_root,
                    uid=root_info.st_uid,
                    gid=root_info.st_gid,
                    expected_root_identity=workspace_identity,
                    dry_run=True,
                )
            except ExecutionMeterError as exc:
                raise RequestValidationError(
                    f"candidate workspace cannot be leased: {exc}"
                ) from exc
        return (root_info.st_uid, root_info.st_gid), stat.S_IMODE(root_info.st_mode)

    def _restore_candidate_ownership(
        self,
        workspace_root: Path,
        *,
        original_mode: int,
        restore_owner: tuple[int, int],
        expected_root_identity: tuple[int, int],
        diagnostic_fd: int | None = None,
        record_termination_failure: bool = True,
    ) -> bool:
        if self.candidate_sandbox_uid is None:
            return True
        try:
            for _attempt in range(3):
                changed = self._secure_chown_tree(
                    workspace_root,
                    uid=restore_owner[0],
                    gid=restore_owner[1],
                    only_uid=self.candidate_sandbox_uid,
                    include_root=True,
                    expected_root_identity=expected_root_identity,
                )
                if changed == 0:
                    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
                    flags |= getattr(os, "O_NOFOLLOW", 0)
                    root_fd = os.open(workspace_root, flags)
                    try:
                        restored_root = os.fstat(root_fd)
                        if (
                            restored_root.st_dev,
                            restored_root.st_ino,
                        ) != expected_root_identity:
                            raise ExecutionMeterError(
                                "candidate workspace root changed before final restore"
                            )
                        # The lease always ends with the scope root returned
                        # to the authenticated owner captured before handoff.
                        os.fchown(root_fd, restore_owner[0], restore_owner[1])
                        os.fchmod(root_fd, original_mode)
                    finally:
                        os.close(root_fd)
                    return True
        except (OSError, ExecutionMeterError, KeyError, TypeError, ValueError) as exc:
            if record_termination_failure:
                self._termination_failed = True
            if diagnostic_fd is not None:
                _write_marker(
                    diagnostic_fd,
                    "PB_EXEC_METER_OWNERSHIP_RESTORE_DETAIL: "
                    f"{type(exc).__name__}: {exc}; "
                    + traceback.format_exc().strip().replace("\n", " | "),
                )
            return False
        if record_termination_failure:
            self._termination_failed = True
        return False

    def _open_verified_cwd(
        self,
        cwd: Path | str,
        expected_identity: tuple[int, int],
    ) -> int:
        """Open cwd component-by-component and bind launch to its inode."""

        root = self.allowed_cwd_root
        try:
            cwd_path = Path(cwd).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ExecutionMeterError(
                "candidate cwd is unavailable or unsafe before exec"
            ) from exc
        try:
            relative = cwd_path.relative_to(root)
        except ValueError as exc:
            raise ExecutionMeterError("candidate cwd escaped the scratch root") from exc
        if not relative.parts:
            raise ExecutionMeterError("candidate cwd cannot be the scratch root")
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        directory_fd = os.open(root, flags)
        try:
            for component in relative.parts:
                next_fd = os.open(component, flags, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
            info = os.fstat(directory_fd)
            if (info.st_dev, info.st_ino) != expected_identity:
                raise ExecutionMeterError("candidate cwd changed before exec")
            # Keep the inherited cwd descriptor away from the three client
            # stdio descriptors even if the broker started with a closed
            # stdin/stdout/stderr.
            duplicate = fcntl.fcntl(
                directory_fd,
                fcntl.F_DUPFD_CLOEXEC,
                3,
            )
            os.close(directory_fd)
            directory_fd = duplicate
            return directory_fd
        except BaseException:
            os.close(directory_fd)
            raise

    def _launch_sandboxed(
        self,
        request: Mapping[str, Any],
        descriptors: Sequence[int],
        *,
        cwd_fd: int | None = None,
    ) -> tuple[str, int, int | None]:
        environment = dict(request["env"])
        environment.update(self.trusted_environment)
        if not self._remove_sandbox_processes():
            _write_marker(descriptors[2], "PB_EXEC_METER_RESIDUAL_PROCESS")
            return "cleanup_failed", METER_UNAVAILABLE_EXIT, None
        launch_status_read: int | None = None
        launch_status_write: int | None = None
        try:
            command = [FIXED_ARGV0, *request["args"]]
            executable = str(self.real_executable)
            launch_cwd = request["cwd"]
            pass_fds: tuple[int, ...] = ()
            if self.candidate_launcher is not None:
                command = [sys.executable, str(self.candidate_launcher), *request["args"]]
                executable = sys.executable
                if hasattr(os, "pipe2"):
                    launch_status_read, launch_status_write = os.pipe2(
                        getattr(os, "O_CLOEXEC", 0)
                    )
                else:
                    launch_status_read, launch_status_write = os.pipe()
                    os.set_inheritable(launch_status_read, False)
                    os.set_inheritable(launch_status_write, False)
                environment[LAUNCH_STATUS_ENV] = str(launch_status_write)
                pass_fds = (launch_status_write,)
                if cwd_fd is not None:
                    environment["PB_CANDIDATE_CWD_FD"] = str(cwd_fd)
                    # The trusted launcher performs fchdir() on the inherited
                    # descriptor before dropping privileges and exec'ing the
                    # fixed candidate.  Do not resolve cwd by path again.
                    launch_cwd = "/"
                    pass_fds = (cwd_fd, launch_status_write)
            process = subprocess.Popen(
                command,
                executable=executable,
                cwd=launch_cwd,
                env=environment,
                stdin=descriptors[0],
                stdout=descriptors[1],
                stderr=descriptors[2],
                close_fds=True,
                pass_fds=pass_fds,
                start_new_session=True,
            )
        except (OSError, ValueError) as exc:
            for descriptor in (launch_status_read, launch_status_write):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
            _write_marker(
                descriptors[2],
                f"PB_EXEC_METER_LAUNCH_FAILED: {type(exc).__name__}: {exc}",
            )
            return "launch_failed", METER_UNAVAILABLE_EXIT, None

        if launch_status_write is not None:
            os.close(launch_status_write)
            launch_status_write = None

        with self._active_lock:
            self._active_process = process
        if self._stop.is_set():
            self._terminate_active_process()
        try:
            if launch_status_read is not None:
                try:
                    launch_status = _read_launch_status(
                        launch_status_read,
                        timeout_seconds=min(
                            float(request["timeout_seconds"]),
                            self.timeout_seconds,
                        ),
                    )
                except ExecutionMeterError as exc:
                    launch_status = b""
                    launch_error = str(exc)
                else:
                    launch_error = (
                        None
                        if launch_status == LAUNCH_READY
                        else "candidate launcher reported a pre-exec failure"
                    )
                finally:
                    os.close(launch_status_read)
                    launch_status_read = None
                if launch_error is not None:
                    _write_marker(
                        descriptors[2],
                        "PB_EXEC_METER_LAUNCH_FAILED: " + launch_error,
                    )
                    self._kill_process_group(process.pid)
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self._termination_failed = True
                    if not self._remove_sandbox_processes():
                        return "cleanup_failed", METER_UNAVAILABLE_EXIT, process.pid
                    return "launch_failed", METER_UNAVAILABLE_EXIT, process.pid
            returncode = process.wait(
                timeout=min(float(request["timeout_seconds"]), self.timeout_seconds)
            )
            self._kill_process_group(process.pid)
            if not self._remove_sandbox_processes():
                _write_marker(descriptors[2], "PB_EXEC_METER_RESIDUAL_PROCESS")
                return "cleanup_failed", METER_UNAVAILABLE_EXIT, process.pid
            status = "terminated_on_shutdown" if self._stop.is_set() else "completed"
            return status, int(returncode), process.pid
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                self._termination_failed = True
            returncode = process.wait()
            if not self._remove_sandbox_processes():
                _write_marker(descriptors[2], "PB_EXEC_METER_RESIDUAL_PROCESS")
                return "cleanup_failed", METER_UNAVAILABLE_EXIT, process.pid
            _write_marker(descriptors[2], "PB_EXEC_METER_TIMEOUT")
            del returncode
            return "timed_out", TIMEOUT_EXIT, process.pid
        finally:
            if launch_status_read is not None:
                try:
                    os.close(launch_status_read)
                except OSError:
                    pass
            with self._active_lock:
                if self._active_process is process:
                    self._active_process = None

    def _launch(
        self,
        request: Mapping[str, Any],
        descriptors: Sequence[int],
        *,
        peer: Mapping[str, int] | None,
    ) -> tuple[str, int, int | None]:
        if self.candidate_sandbox_uid is None:
            return self._launch_sandboxed(request, descriptors)
        if peer is None or self.candidate_sandbox_gid is None:
            _write_marker(descriptors[2], "PB_EXEC_METER_MISSING_PEER_CREDENTIALS")
            return "launch_failed", METER_UNAVAILABLE_EXIT, None

        result: tuple[str, int, int | None] = (
            "launch_failed",
            METER_UNAVAILABLE_EXIT,
            None,
        )
        workspace_root: Path | None = None
        workspace_identity: tuple[int, int] | None = None
        cwd_identity: tuple[int, int] | None = None
        original_mode: int | None = None
        original_owner: tuple[int, int] | None = None
        handoff_started = False
        cwd_fd: int | None = None
        try:
            if "_workspace_root" in request:
                workspace_root = Path(str(request["_workspace_root"]))
                raw_workspace_identity = request.get("_workspace_identity")
                raw_cwd_identity = request.get("_cwd_identity")
                if (
                    not isinstance(raw_workspace_identity, (tuple, list))
                    or len(raw_workspace_identity) != 2
                    or not all(isinstance(item, int) for item in raw_workspace_identity)
                    or not isinstance(raw_cwd_identity, (tuple, list))
                    or len(raw_cwd_identity) != 2
                    or not all(isinstance(item, int) for item in raw_cwd_identity)
                ):
                    raise RequestValidationError("candidate workspace identity is invalid")
                workspace_identity = (
                    int(raw_workspace_identity[0]),
                    int(raw_workspace_identity[1]),
                )
                cwd_identity = (int(raw_cwd_identity[0]), int(raw_cwd_identity[1]))
            else:
                workspace_root, workspace_identity, cwd_identity = (
                    self._scenario_root_for_cwd(request["cwd"])
                )
            original_owner, original_mode = self._validate_workspace_lease(
                workspace_root=workspace_root,
                workspace_identity=workspace_identity,
                cwd=request["cwd"],
                cwd_identity=cwd_identity,
                peer=peer,
                validate_tree=False,
            )
            # Lease only this invocation's top-level workspace.  This makes a
            # mode-0700 mkdtemp parent and absolute argv/HOME/PATH paths work
            # without exposing unrelated scratch trees.
            handoff_started = True
            self._secure_chown_tree(
                workspace_root,
                uid=self.candidate_sandbox_uid,
                gid=self.candidate_sandbox_gid,
                only_uid=original_owner[0],
                include_root=True,
                expected_root_identity=workspace_identity,
            )
            if self.candidate_launcher is not None:
                cwd_fd = self._open_verified_cwd(request["cwd"], cwd_identity)
                result = self._launch_sandboxed(
                    request,
                    descriptors,
                    cwd_fd=cwd_fd,
                )
            else:
                result = self._launch_sandboxed(request, descriptors)
            if result[0] in {"completed", "timed_out"}:
                try:
                    self._secure_chown_tree(
                        workspace_root,
                        uid=self.candidate_sandbox_uid,
                        gid=self.candidate_sandbox_gid,
                        expected_root_identity=workspace_identity,
                        dry_run=True,
                    )
                except ExecutionMeterError as exc:
                    _write_marker(
                        descriptors[2],
                        "PB_EXEC_METER_POSTFLIGHT_REQUEST_INVALID: "
                        f"{type(exc).__name__}: {exc}",
                    )
                    result = (
                        "request_invalid",
                        METER_UNAVAILABLE_EXIT,
                        result[2],
                    )
                except OSError as exc:
                    _write_marker(
                        descriptors[2],
                        "PB_EXEC_METER_POSTFLIGHT_FAILED: "
                        f"{type(exc).__name__}: {exc}",
                    )
                    result = ("cleanup_failed", METER_UNAVAILABLE_EXIT, result[2])
        except ExecutionMeterError as exc:
            _write_marker(
                descriptors[2],
                f"PB_EXEC_METER_REQUEST_INVALID: {type(exc).__name__}: {exc}",
            )
            result = ("request_invalid", METER_UNAVAILABLE_EXIT, None)
        except (OSError, TypeError, ValueError) as exc:
            _write_marker(
                descriptors[2],
                f"PB_EXEC_METER_OWNERSHIP_HANDOFF_FAILED: {type(exc).__name__}: {exc}",
            )
            result = ("launch_failed", METER_UNAVAILABLE_EXIT, None)
        finally:
            if cwd_fd is not None:
                try:
                    os.close(cwd_fd)
                except OSError:
                    pass
            restored = True
            if (
                handoff_started
                and workspace_root is not None
                and original_mode is not None
                and workspace_identity is not None
            ):
                restored = self._restore_candidate_ownership(
                    workspace_root,
                    original_mode=original_mode,
                    restore_owner=original_owner,
                    expected_root_identity=workspace_identity,
                    diagnostic_fd=descriptors[2],
                    record_termination_failure=result[0] != "request_invalid",
                )
        if not restored:
            self._stop.set()
            _write_marker(descriptors[2], "PB_EXEC_METER_OWNERSHIP_RESTORE_FAILED")
            if result[0] == "request_invalid":
                return result
            return "cleanup_failed", METER_UNAVAILABLE_EXIT, result[2]
        if result[0] == "cleanup_failed":
            self._stop.set()
        return result

    def handle_connection(self, connection: socket.socket) -> None:
        """Handle one request; malformed requests do not reserve budget."""

        descriptors: list[int] = []
        try:
            packet, ancillary, flags, _address = connection.recvmsg(
                MAX_PACKET_BYTES,
                socket.CMSG_SPACE(4 * array.array("i").itemsize),
            )
            descriptors = _received_fds(ancillary)
            if flags & getattr(socket, "MSG_TRUNC", 0):
                raise RequestValidationError("request packet exceeds the byte limit")
            if flags & getattr(socket, "MSG_CTRUNC", 0):
                raise RequestValidationError("request descriptor data was truncated")
            if len(descriptors) != 3:
                raise RequestValidationError(
                    "run request must pass exactly stdin, stdout, and stderr"
                )
            peer = _peer_credentials(connection)
            if self.allowed_peer_uids is not None and (
                peer is None or peer["uid"] not in self.allowed_peer_uids
            ):
                raise RequestValidationError("broker peer UID is not authorized")
            request = validate_request(
                _decode_json_object(packet),
                allowed_cwd_root=self.allowed_cwd_root,
                allowed_env_names=self.allowed_env_names,
            )
            # Reject a mount-root cwd before reserving budget.  A sandboxed
            # launch must be attributable to one private top-level workspace.
            if self.candidate_sandbox_uid is not None:
                workspace_root, workspace_identity, cwd_identity = (
                    self._scenario_root_for_cwd(request["cwd"])
                )
                self._validate_workspace_lease(
                    workspace_root=workspace_root,
                    workspace_identity=workspace_identity,
                    cwd=request["cwd"],
                    cwd_identity=cwd_identity,
                    peer=peer,
                    validate_tree=True,
                )
                # These private fields are added only after public request
                # validation.  They bind the reservation to the same inodes
                # that were checked before budget is consumed.
                request["_workspace_root"] = str(workspace_root)
                request["_workspace_identity"] = workspace_identity
                request["_cwd_identity"] = cwd_identity
            authorization_limit = self._authorization_limit()
            reservation = self.ledger.reserve(
                request,
                peer=peer,
                authorization_limit=authorization_limit,
            )
            if not reservation.accepted:
                _write_marker(
                    descriptors[2],
                    "PB_EXEC_BUDGET_EXHAUSTED "
                    f"used={self.ledger.value['accepted']} "
                    f"limit={authorization_limit} "
                    f"reason={reservation.reason}",
                )
                _send_json(
                    connection,
                    {
                        "status": "rejected",
                        "reason": reservation.reason,
                        "returncode": BUDGET_EXHAUSTED_EXIT,
                    },
                )
                return

            status, returncode, pid = self._launch(
                request, descriptors, peer=peer
            )
            self.ledger.finish(
                reservation.event_index,
                status=status,
                returncode=returncode,
                pid=pid,
            )
            _send_json(
                connection,
                {"status": status, "returncode": returncode},
            )
        except RequestValidationError as exc:
            try:
                self.ledger.record_protocol_error(str(exc))
            except LedgerStateError:
                pass
            if len(descriptors) >= 3:
                _write_marker(
                    descriptors[2],
                    f"PB_EXEC_METER_PROTOCOL_ERROR: {exc}",
                )
            try:
                _send_json(
                    connection,
                    {
                        "status": "protocol_error",
                        "returncode": METER_UNAVAILABLE_EXIT,
                    },
                )
            except OSError:
                pass
        except (OSError, LedgerStateError) as exc:
            if len(descriptors) >= 3:
                _write_marker(
                    descriptors[2],
                    f"PB_EXEC_METER_INTERNAL_ERROR: {type(exc).__name__}: {exc}",
                )
            try:
                _send_json(
                    connection,
                    {
                        "status": "internal_error",
                        "returncode": METER_UNAVAILABLE_EXIT,
                    },
                )
            except OSError:
                pass
        finally:
            for descriptor in descriptors:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            connection.close()

    def serve_forever(self) -> None:
        """Serve synchronously until stopped, then seal the ledger."""

        if not self._started:
            self.start()
        clean = False
        reason = "normal_shutdown"
        try:
            while not self._stop.is_set():
                try:
                    assert self._server is not None
                    connection, _ = self._server.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    raise
                self.handle_connection(connection)
            clean = not self._termination_failed
            reason = "stop_requested" if self._stop.is_set() else "normal_shutdown"
        except BaseException:
            reason = "broker_exception"
            raise
        finally:
            self.shutdown(clean_shutdown=clean, reason=reason)

    def shutdown(self, *, clean_shutdown: bool, reason: str) -> dict[str, Any]:
        """Stop accepting work, kill any process group, and seal once."""

        with self._shutdown_lock:
            if self._closed:
                return self.ledger.value
            self._stop.set()
            self._terminate_active_process()
            if self._server is not None:
                try:
                    self._server.close()
                finally:
                    self._server = None
            self.socket_path.unlink(missing_ok=True)
            clean = bool(clean_shutdown) and not self._termination_failed
            sealed = self.ledger.seal(clean_shutdown=clean, reason=reason)
            self._closed = True
            return sealed


__all__ = [
    "BUDGET_EXHAUSTED_EXIT",
    "CandidateBroker",
    "ExecutionLedger",
    "ExecutionMeterError",
    "FAILURE_ATTRIBUTION_POLICY",
    "FIXED_ARGV0",
    "FIXED_CANDIDATE_ENV",
    "FORWARDED_ENV_NAMES",
    "LEDGER_SCHEMA_VERSION",
    "LedgerStateError",
    "MAX_PACKET_BYTES",
    "METER_UNAVAILABLE_EXIT",
    "READY_SCHEMA_VERSION",
    "RequestValidationError",
    "Reservation",
    "TIMEOUT_EXIT",
    "WORKSPACE_LEASE_PREFLIGHT",
    "WORKSPACE_LEASE_POSTFLIGHT",
    "sha256_file",
    "validate_request",
    "verify_ledger_seal",
]
