#!/usr/bin/env python3
"""Run the fixed Stage2 harness entry point and emit one bounded result."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath


COVERAGE_EXECUTION_RECEIPT_SCHEMA = (
    "pb-testability-coverage-execution-receipt-v1"
)
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39

LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_ABI_MINIMUM = 2
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13

LANDLOCK_READ_EXECUTE = (
    LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
)
LANDLOCK_EXECUTABLE_FILE = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE
LANDLOCK_MUTABLE_WORKSPACE = (
    LANDLOCK_READ_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
)
LANDLOCK_DEVICE_ACCESS = (
    LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
)
LANDLOCK_SOCKET_DIRECTORY_ACCESS = LANDLOCK_ACCESS_FS_READ_DIR
LANDLOCK_HANDLED_ACCESS = sum(1 << bit for bit in range(14))

FIXED_LAUNCHER = "/workspace/.pb_harness_runner.py"
FIXED_METER_CLIENT = "/workspace/executable"

# Keep runtime allowlisting precise enough that image-bundled source trees are
# not exposed through broad roots such as /usr, /var, /opt, or /home.
LANDLOCK_READ_EXECUTE_ROOTS = (
    "/tests",
    "/testability_input",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib32",
    "/usr/libx32",
    "/usr/libexec",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/local/lib",
    "/usr/local/lib64",
    "/usr/local/share",
    "/usr/share",
    "/etc",
)
LANDLOCK_MUTABLE_ROOTS = ("/workspace", "/output", "/tmp")
LANDLOCK_DEVICE_ROOTS = ("/dev",)
LANDLOCK_SOCKET_ROOTS = ("/pb_socket",)
LANDLOCK_EXACT_FILES = (FIXED_LAUNCHER, FIXED_METER_CLIENT)
LANDLOCK_REQUIRED_PATHS = frozenset(
    {
        "/workspace",
        "/tests",
        "/testability_input",
        "/output",
        "/tmp",
        "/dev",
        "/usr/bin",
        "/pb_socket",
        FIXED_LAUNCHER,
        FIXED_METER_CLIENT,
    }
)
LANDLOCK_FORBIDDEN_ROOTS = (
    "/proc",
    "/sys",
    "/pb_runtime",
    "/pb_ledger",
    "/usr/src",
    "/home",
    "/root",
    "/opt",
    "/srv",
    "/var",
    "/app",
    "/src",
)


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def _libc() -> ctypes.CDLL:
    library = ctypes.CDLL(None, use_errno=True)
    library.prctl.restype = ctypes.c_int
    library.syscall.restype = ctypes.c_long
    return library


def _syscall(library: ctypes.CDLL, number: int, *args: object) -> int:
    ctypes.set_errno(0)
    result = library.syscall(ctypes.c_long(number), *args)
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return int(result)


def _landlock_abi(library: ctypes.CDLL) -> int:
    return _syscall(
        library,
        SYS_LANDLOCK_CREATE_RULESET,
        ctypes.c_void_p(),
        ctypes.c_size_t(0),
        ctypes.c_uint(LANDLOCK_CREATE_RULESET_VERSION),
    )


def _landlock_policy() -> tuple[tuple[str, int], ...]:
    policy = (
        tuple((path, LANDLOCK_READ_EXECUTE) for path in LANDLOCK_READ_EXECUTE_ROOTS)
        + tuple((path, LANDLOCK_MUTABLE_WORKSPACE) for path in LANDLOCK_MUTABLE_ROOTS)
        + tuple((path, LANDLOCK_DEVICE_ACCESS) for path in LANDLOCK_DEVICE_ROOTS)
        + tuple(
            (path, LANDLOCK_SOCKET_DIRECTORY_ACCESS) for path in LANDLOCK_SOCKET_ROOTS
        )
        + tuple((path, LANDLOCK_EXECUTABLE_FILE) for path in LANDLOCK_EXACT_FILES)
    )
    for path, _access in policy:
        if any(
            path == root or path.startswith(root.rstrip("/") + "/")
            for root in LANDLOCK_FORBIDDEN_ROOTS
        ):
            raise RuntimeError(f"forbidden path entered runner Landlock policy: {path}")
    return policy


def _add_landlock_path_rule(
    library: ctypes.CDLL, *, ruleset_fd: int, path: str, allowed_access: int
) -> tuple[int, int]:
    o_path = getattr(os, "O_PATH", 0)
    if not o_path:
        raise RuntimeError("O_PATH is unavailable for Landlock policy setup")
    descriptor = os.open(path, os.O_CLOEXEC | o_path)
    try:
        info = os.fstat(descriptor)
        if stat.S_ISREG(info.st_mode):
            directory_only_access = (
                LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_CHAR
                | LANDLOCK_ACCESS_FS_MAKE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_REG
                | LANDLOCK_ACCESS_FS_MAKE_SOCK
                | LANDLOCK_ACCESS_FS_MAKE_FIFO
                | LANDLOCK_ACCESS_FS_MAKE_BLOCK
                | LANDLOCK_ACCESS_FS_MAKE_SYM
                | LANDLOCK_ACCESS_FS_REFER
            )
            if allowed_access & directory_only_access:
                raise RuntimeError(
                    f"runner Landlock regular-file rule contains directory access: {path}"
                )
        elif not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(
                f"runner Landlock path is neither a directory nor regular file: {path}"
            )
        rule = _LandlockPathBeneathAttr(
            allowed_access=allowed_access,
            parent_fd=descriptor,
        )
        _syscall(
            library,
            SYS_LANDLOCK_ADD_RULE,
            ctypes.c_int(ruleset_fd),
            ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
            ctypes.byref(rule),
            ctypes.c_uint(0),
        )
        return int(info.st_dev), int(info.st_ino)
    finally:
        os.close(descriptor)


def _verify_landlock_boundary() -> None:
    probes = (("/proc/self/mountinfo", False),) + tuple(
        (root, True) for root in LANDLOCK_FORBIDDEN_ROOTS if root != "/proc"
    )
    for path, directory in probes:
        descriptor: int | None = None
        flags = os.O_RDONLY | os.O_CLOEXEC
        if directory:
            flags |= os.O_DIRECTORY
        try:
            descriptor = os.open(path, flags)
        except OSError:
            continue
        finally:
            if descriptor is not None:
                os.close(descriptor)
        raise RuntimeError(f"runner Landlock verification failed: {path} is readable")


def _restrict_filesystem() -> None:
    """Install the fail-closed runner filesystem allowlist."""

    library = _libc()
    abi = _landlock_abi(library)
    if abi < LANDLOCK_ABI_MINIMUM:
        raise RuntimeError(
            f"Landlock ABI {abi} is below required ABI {LANDLOCK_ABI_MINIMUM}"
        )
    if library.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1:
        raise RuntimeError("runner no_new_privs must precede Landlock restriction")

    ruleset = _LandlockRulesetAttr(handled_access_fs=LANDLOCK_HANDLED_ACCESS)
    ruleset_fd = _syscall(
        library,
        SYS_LANDLOCK_CREATE_RULESET,
        ctypes.byref(ruleset),
        ctypes.sizeof(ruleset),
        ctypes.c_uint(0),
    )
    installed: set[tuple[int, int, int]] = set()
    present: set[str] = set()
    try:
        for path, allowed_access in _landlock_policy():
            try:
                # Preserve nested bind-mount identities for the two exact files.
                resolved = (
                    path
                    if path in LANDLOCK_EXACT_FILES
                    else str(Path(path).resolve(strict=True))
                )
            except (OSError, RuntimeError):
                if path in LANDLOCK_REQUIRED_PATHS:
                    raise RuntimeError(
                        f"required runner Landlock path is absent: {path}"
                    )
                continue
            present.add(path)
            info = os.stat(resolved)
            identity = (int(info.st_dev), int(info.st_ino), allowed_access)
            if identity in installed:
                continue
            installed_identity = _add_landlock_path_rule(
                library,
                ruleset_fd=ruleset_fd,
                path=resolved,
                allowed_access=allowed_access,
            )
            installed.add((*installed_identity, allowed_access))

        missing = LANDLOCK_REQUIRED_PATHS.difference(present)
        if missing:
            raise RuntimeError(
                "required runner Landlock paths were not installed: "
                + ", ".join(sorted(missing))
            )
        _syscall(
            library,
            SYS_LANDLOCK_RESTRICT_SELF,
            ctypes.c_int(ruleset_fd),
            ctypes.c_uint(0),
        )
    finally:
        os.close(ruleset_fd)
    _verify_landlock_boundary()


def _relative(value: str) -> str:
    path = PurePosixPath(value)
    if (
        not value
        or path.is_absolute()
        or path == PurePosixPath(".")
        or path.as_posix() != value
        or ".." in path.parts
        or "\\" in value
    ):
        raise ValueError("result file must be a normalized relative POSIX path")
    return value


def _bounded(path: Path, maximum: int, *, tail: bool = False) -> tuple[bytes, bool]:
    if not path.is_file() or path.is_symlink():
        return b"", False
    size = path.stat().st_size
    with path.open("rb") as handle:
        if tail and size > maximum:
            handle.seek(size - maximum)
        data = handle.read(maximum + 1)
    return data[:maximum], size > maximum


def _coverage_log_digest(path: Path, maximum: int) -> dict[str, object]:
    data, truncated = _bounded(path, maximum, tail=True)
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    return {
        "size_bytes": size,
        "retained_bytes": len(data),
        "sha256": digest.hexdigest(),
        "truncated": truncated,
    }


def _coverage_execution_receipt(
    *,
    completed: subprocess.CompletedProcess[bytes],
    stdout_log: Path,
    stderr_log: Path,
    max_log_bytes: int,
) -> bytes:
    value = {
        "schema_version": COVERAGE_EXECUTION_RECEIPT_SCHEMA,
        "harness_exit_code": int(completed.returncode),
        "stdout": _coverage_log_digest(stdout_log, max_log_bytes),
        "stderr": _coverage_log_digest(stderr_log, max_log_bytes),
    }
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def _enable_no_new_privileges() -> None:
    """Irreversibly constrain this runner and every subsequently execed child."""

    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    state = libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
    if state < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    if state != 1:
        raise RuntimeError("kernel did not retain no_new_privs")


def _run_agent_shell(
    *, stdout_handle: object, stderr_handle: object
) -> subprocess.CompletedProcess[bytes]:
    _enable_no_new_privileges()
    _restrict_filesystem()
    return subprocess.run(
        ["/workspace/run_stage2_tests.sh"],
        cwd="/workspace",
        env=dict(os.environ),
        stdin=subprocess.DEVNULL,
        stdout=stdout_handle,
        stderr=stderr_handle,
        check=False,
    )


# Keep the descriptive name available to callers that want to make the
# shebang-aware behavior explicit while retaining the private helper name used
# by older integrations.
_run_agent_entrypoint = _run_agent_shell


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("observer", "coverage"),
        default="observer",
    )
    parser.add_argument("--result-file")
    parser.add_argument("--max-result-bytes", type=int, required=True)
    parser.add_argument("--max-log-bytes", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if args.max_result_bytes < 1 or args.max_log_bytes < 1:
            raise ValueError("byte limits must be positive")
        if args.mode == "observer":
            if args.result_file is None:
                raise ValueError("observer mode requires --result-file")
            relative = _relative(args.result_file)
        else:
            relative = None
        output_root = Path("/output")
        result_path = output_root / relative if relative is not None else None
        if result_path is not None:
            result_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_log = output_root / "harness.stdout"
        stderr_log = output_root / "harness.stderr"
        with (
            stdout_log.open("wb") as stdout_handle,
            stderr_log.open("wb") as stderr_handle,
        ):
            previous_umask = os.umask(0o002)
            try:
                completed = _run_agent_shell(
                    stdout_handle=stdout_handle,
                    stderr_handle=stderr_handle,
                )
            finally:
                os.umask(previous_umask)
        if args.mode == "coverage":
            result = _coverage_execution_receipt(
                completed=completed,
                stdout_log=stdout_log,
                stderr_log=stderr_log,
                max_log_bytes=args.max_log_bytes,
            )
            result_truncated = len(result) > args.max_result_bytes
            result = result[: args.max_result_bytes]
        else:
            assert result_path is not None
            result, result_truncated = _bounded(
                result_path, args.max_result_bytes
            )
        stdout_data, stdout_truncated = _bounded(
            stdout_log, args.max_log_bytes, tail=True
        )
        stderr_data, stderr_truncated = _bounded(
            stderr_log, args.max_log_bytes, tail=True
        )
        sys.stdout.buffer.write(result)
        for label, data, truncated in (
            ("stdout", stdout_data, stdout_truncated),
            ("stderr", stderr_data, stderr_truncated),
        ):
            if data:
                sys.stderr.buffer.write(f"[harness {label}]\n".encode())
                if truncated:
                    sys.stderr.buffer.write(b"[truncated to tail]\n")
                sys.stderr.buffer.write(data)
                if not data.endswith(b"\n"):
                    sys.stderr.buffer.write(b"\n")
        if result_truncated:
            print("PB_HARNESS_RESULT_TOO_LARGE", file=sys.stderr)
            return 2
        if args.mode == "coverage":
            return 0
        assert result_path is not None
        if not result_path.is_file() or result_path.is_symlink():
            print("PB_HARNESS_RESULT_MISSING", file=sys.stderr)
            return 2 if completed.returncode == 0 else int(completed.returncode)
        return int(completed.returncode)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"PB_HARNESS_RUNNER_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
