#!/usr/bin/env python3
"""Entry point for the private candidate-executor sidecar.

The sidecar owns the real Stage1 executable and the ledger.  It accepts no
shell command from the Stage2 model: only the fixed ``meter_client`` protocol
can reach the candidate.  The default mount paths are intentionally stable so
the AttemptRuntime can construct a small, auditable Docker command.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import signal
import stat
import sys
import threading
from pathlib import Path

# When this file is invoked directly from a bind-mounted source tree, add the
# repository root so the stable workflow module is importable.  The Docker
# runtime mounts the package read-only at the same relative layout.
if __package__ in {None, ""}:  # pragma: no cover - exercised by CLI smoke
    source_root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(source_root.parent))

from carrybench_testability.workflow.execution_meter import (  # noqa: E402
    CandidateBroker,
    ExecutionLedger,
    FIXED_ARGV0,
    sha256_file,
)


DEFAULT_SOCKET = "/pb_socket/candidate.sock"
DEFAULT_LEDGER = "/pb_ledger/execution_ledger.json"
DEFAULT_READY = "/pb_ledger/executor_ready.json"
DEFAULT_AUTHORIZATION = "/pb_ledger/candidate_authorization.json"
DEFAULT_CWD_ROOT = "/tmp"
DEFAULT_DELEGATED_SCOPE = "/tmp/pb-probe"
CONTROL_UID = 0
CONTROL_GID = 0
CANDIDATE_UID = 65532
CANDIDATE_GID = 65532
PR_SET_CHILD_SUBREAPER = 36
DOCKER_INTEGRATION_STATUS = "integration_unverified"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default=DEFAULT_SOCKET)
    parser.add_argument("--ledger", default=DEFAULT_LEDGER)
    parser.add_argument("--ready-file", default=DEFAULT_READY)
    parser.add_argument("--authorization-file", default=DEFAULT_AUTHORIZATION)
    parser.add_argument("--real-executable", default=FIXED_ARGV0)
    parser.add_argument("--allowed-cwd-root", default=DEFAULT_CWD_ROOT)
    parser.add_argument("--budget", type=int, required=True)
    parser.add_argument("--timeout-seconds", type=float, required=True)
    parser.add_argument("--container-timeout-seconds", type=float, required=True)
    parser.add_argument("--stage1-id", required=True)
    parser.add_argument("--executable-sha256", required=True)
    parser.add_argument("--publish-uid", type=int, required=True)
    parser.add_argument("--publish-gid", type=int, required=True)
    parser.add_argument("--socket-owner-uid", type=int, required=True)
    parser.add_argument("--socket-owner-gid", type=int, required=True)
    parser.add_argument("--allowed-peer-uid", type=int, action="append", required=True)
    parser.add_argument("--delegated-scope-root", required=True)
    parser.add_argument("--delegated-scope-owner-uid", type=int, required=True)
    parser.add_argument("--delegated-scope-owner-gid", type=int, required=True)
    parser.add_argument("--delegated-scope-peer-uid", type=int, required=True)
    parser.add_argument(
        "--trusted-env",
        action="append",
        default=[],
        help="evaluator-owned instrumentation KEY=VALUE; never model supplied",
    )
    return parser


def _trusted_environment(values: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        if (
            not isinstance(value, str)
            or "=" not in value
            or "\x00" in value
            or "\n" in value
            or "\r" in value
        ):
            raise ValueError("trusted instrumentation environment is invalid")
        name, item = value.split("=", 1)
        if not name or not item or name in result:
            raise ValueError("trusted instrumentation environment is invalid")
        result[name] = item
    return result


def _validate_mount_contract(args: argparse.Namespace) -> None:
    if args.real_executable != FIXED_ARGV0:
        raise ValueError("candidate executor only accepts /workspace/executable")
    if args.allowed_cwd_root != DEFAULT_CWD_ROOT:
        raise ValueError("candidate executor only accepts /tmp as cwd root")
    if args.delegated_scope_root != DEFAULT_DELEGATED_SCOPE:
        raise ValueError("candidate executor only delegates the fixed direct fixture root")
    digest = args.executable_sha256
    if (
        len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        raise ValueError("executable-sha256 must be a lowercase SHA-256 digest")
    if (
        args.budget < 1
        or not 0 < args.timeout_seconds <= 60
        or args.container_timeout_seconds <= 0
    ):
        raise ValueError("budget and timeout must be positive")
    numeric_ids = (
        args.publish_uid,
        args.publish_gid,
        args.socket_owner_uid,
        args.socket_owner_gid,
        *args.allowed_peer_uid,
        args.delegated_scope_owner_uid,
        args.delegated_scope_owner_gid,
        args.delegated_scope_peer_uid,
    )
    if any(value < 0 for value in numeric_ids):
        raise ValueError("UID/GID values must be non-negative")
    if CANDIDATE_UID in args.allowed_peer_uid:
        raise ValueError("candidate UID must not be an allowed broker peer")
    if args.delegated_scope_peer_uid not in args.allowed_peer_uid:
        raise ValueError("delegated scope peer must be an allowed broker peer")


def _initialize_delegated_scope(path: str, *, owner_uid: int, owner_gid: int) -> None:
    """Create the fixed runner-owned fixture root in a fresh scratch volume."""

    scope = Path(path)
    try:
        info = scope.lstat()
    except FileNotFoundError:
        scope.mkdir(mode=0o700)
        info = scope.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("delegated scope root must be a real directory")
    os.chown(scope, owner_uid, owner_gid, follow_symlinks=False)
    scope.chmod(0o700)


def _enable_subreaper() -> None:
    library = ctypes.CDLL(None, use_errno=True)
    if library.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    _validate_mount_contract(args)
    if os.getuid() != CONTROL_UID or os.getgid() != CONTROL_GID:
        raise RuntimeError("candidate executor must start as the fixed control UID 0:0")
    _enable_subreaper()
    _initialize_delegated_scope(
        args.delegated_scope_root,
        owner_uid=args.delegated_scope_owner_uid,
        owner_gid=args.delegated_scope_owner_gid,
    )
    real_executable = Path(args.real_executable)
    if not real_executable.is_file():
        raise FileNotFoundError(f"fixed candidate is missing: {real_executable}")
    try:
        executable_digest = sha256_file(real_executable)
    except PermissionError:
        if not os.access(real_executable, os.X_OK):
            raise ValueError("fixed candidate is neither readable nor executable")
        hash_verification = "trusted_readonly_admission"
    else:
        if executable_digest != args.executable_sha256:
            raise ValueError("fixed candidate executable hash mismatch")
        hash_verification = "executor_sha256"

    ledger = ExecutionLedger(
        path=args.ledger,
        limit=args.budget,
        stage1_id=args.stage1_id,
        executable_sha256=args.executable_sha256,
        publish_uid=args.publish_uid,
        publish_gid=args.publish_gid,
    )
    broker = CandidateBroker(
        socket_path=args.socket,
        ready_file=args.ready_file,
        ledger=ledger,
        real_executable=real_executable,
        allowed_cwd_root=args.allowed_cwd_root,
        timeout_seconds=args.timeout_seconds,
        executable_hash_preverified=True,
        executable_hash_verification=hash_verification,
        candidate_launcher=Path(__file__).with_name("candidate_launcher.py"),
        candidate_sandbox_uid=CANDIDATE_UID,
        candidate_sandbox_gid=CANDIDATE_GID,
        allowed_peer_uids=frozenset(args.allowed_peer_uid),
        scope_owner_delegations=frozenset(
            {
                (
                    args.delegated_scope_root,
                    args.delegated_scope_owner_uid,
                    args.delegated_scope_peer_uid,
                )
            }
        ),
        socket_owner_uid=args.socket_owner_uid,
        socket_owner_gid=args.socket_owner_gid,
        ready_owner_uid=args.publish_uid,
        ready_owner_gid=args.publish_gid,
        subreaper_enabled=True,
        docker_integration_status=DOCKER_INTEGRATION_STATUS,
        trusted_environment=_trusted_environment(args.trusted_env),
        authorization_file=args.authorization_file,
    )

    # A signal handler only sets the event and kills the active process group;
    # the broker's finally block performs the atomic seal and socket cleanup.
    def stop(_signum: int, _frame: object) -> None:
        broker.request_stop()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    watchdog = threading.Timer(args.container_timeout_seconds, broker.request_stop)
    watchdog.daemon = True
    watchdog.start()
    try:
        broker.serve_forever()
    except BaseException as exc:
        # ``serve_forever`` seals on its way out.  Keep a concise diagnostic for
        # the sidecar log while preserving the original traceback for callers.
        print(
            f"PB_EXEC_METER_EXECUTOR_ERROR: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        raise
    finally:
        watchdog.cancel()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
