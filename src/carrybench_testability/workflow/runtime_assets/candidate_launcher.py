#!/usr/bin/env python3
"""Trusted fixed launcher that removes executor privileges before Stage1 exec."""

from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import stat
import sys
from pathlib import Path


FIXED_EXECUTABLE = "/workspace/executable"
FIXED_ARGV0 = "/workspace/executable"
CANDIDATE_UID = 65532
CANDIDATE_GID = 65532
LAUNCH_FAILURE_EXIT = 126
LAUNCH_STATUS_ENV = "PB_CANDIDATE_LAUNCH_STATUS_FD"
LAUNCH_READY = b"PB_CANDIDATE_LAUNCH_READY\n"
LAUNCH_ERROR = b"PB_CANDIDATE_LAUNCH_ERROR\n"

PR_SET_DUMPABLE = 4
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
LINUX_CAPABILITY_VERSION_3 = 0x20080522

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
LANDLOCK_EXECUTABLE_FILE = (
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE
)
LANDLOCK_TEST_WORKSPACE = (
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
LANDLOCK_HANDLED_ACCESS = sum(1 << bit for bit in range(14))

# These roots contain only the immutable Stage1 tree or image-provided runtime
# files.  Candidate-created fixtures and outputs are confined to /tmp.
LANDLOCK_READ_EXECUTE_ROOTS = (
    "/workspace",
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
LANDLOCK_TEST_WORKSPACE_ROOTS = ("/tmp",)
LANDLOCK_DEVICE_ROOTS = ("/dev",)
COVERAGE_OUTPUT_ROOT = "/pb_coverage"
COVERAGE_SUPPORT_ROOT = "/pb_coverage_support"
LANDLOCK_REQUIRED_ROOTS = frozenset({"/workspace", "/usr/bin", "/tmp", "/dev"})
LANDLOCK_REQUIRED_PATHS = LANDLOCK_REQUIRED_ROOTS | frozenset({FIXED_EXECUTABLE})
LANDLOCK_FORBIDDEN_ROOTS = (
    "/proc",
    "/sys",
    "/pb_runtime",
    "/pb_socket",
    "/pb_ledger",
    "/usr/src",
)


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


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
    library.capset.restype = ctypes.c_int
    library.syscall.restype = ctypes.c_long
    return library


def _prctl(library: ctypes.CDLL, option: int, arg2: int = 0) -> int:
    result = library.prctl(option, arg2, 0, 0, 0)
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return int(result)


def _drop_bounding_set(library: ctypes.CDLL) -> None:
    # Linux capability numbers are dense. EINVAL marks the first unsupported
    # number; every supported entry before it must be removed.
    for capability in range(0, 256):
        try:
            _prctl(library, PR_CAPBSET_DROP, capability)
        except OSError as exc:
            if exc.errno == errno.EINVAL:
                return
            raise
    raise RuntimeError("capability bounding-set enumeration did not terminate")


def _clear_capability_sets(library: ctypes.CDLL) -> None:
    header = _CapHeader(version=LINUX_CAPABILITY_VERSION_3, pid=0)
    values = (_CapData * 2)()
    if library.capset(ctypes.byref(header), ctypes.byref(values)) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    _prctl(library, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)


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


def _coverage_paths() -> tuple[tuple[str, int], ...]:
    configured = os.environ.get("PB_COVERAGE_OUTPUT_ROOT")
    if configured is None:
        return ()
    if configured != COVERAGE_OUTPUT_ROOT:
        raise RuntimeError("trusted coverage output root is invalid")
    if not Path(COVERAGE_OUTPUT_ROOT).is_dir():
        raise RuntimeError("trusted coverage output root is absent")
    values: list[tuple[str, int]] = [
        (COVERAGE_OUTPUT_ROOT, LANDLOCK_TEST_WORKSPACE)
    ]
    if Path(COVERAGE_SUPPORT_ROOT).is_dir():
        values.append((COVERAGE_SUPPORT_ROOT, LANDLOCK_READ_EXECUTE))
    return tuple(values)


def _set_coverage_output_umask() -> None:
    """Make native profile trees removable by the host after candidate exit."""

    configured = os.environ.get("PB_COVERAGE_OUTPUT_ROOT")
    if configured is None:
        return
    if configured != COVERAGE_OUTPUT_ROOT:
        raise RuntimeError("trusted coverage output root is invalid")
    os.umask(0)


def _landlock_policy() -> tuple[tuple[str, int], ...]:
    policy = tuple(
        (path, LANDLOCK_READ_EXECUTE) for path in LANDLOCK_READ_EXECUTE_ROOTS
    ) + tuple(
        (path, LANDLOCK_TEST_WORKSPACE) for path in LANDLOCK_TEST_WORKSPACE_ROOTS
    ) + tuple(
        (path, LANDLOCK_DEVICE_ACCESS) for path in LANDLOCK_DEVICE_ROOTS
    ) + ((FIXED_EXECUTABLE, LANDLOCK_EXECUTABLE_FILE),) + _coverage_paths()
    for path, _access in policy:
        if any(
            path == root or path.startswith(root.rstrip("/") + "/")
            for root in LANDLOCK_FORBIDDEN_ROOTS
        ) or (
            path.startswith("/pb_")
            and path not in {COVERAGE_OUTPUT_ROOT, COVERAGE_SUPPORT_ROOT}
        ):
            raise RuntimeError(f"forbidden path entered Landlock policy: {path}")
    return policy


def _add_landlock_path_rule(
    library: ctypes.CDLL, *, ruleset_fd: int, path: str, allowed_access: int
) -> tuple[int, int]:
    flags = os.O_CLOEXEC | getattr(os, "O_PATH", 0)
    if not getattr(os, "O_PATH", 0):
        raise RuntimeError("O_PATH is unavailable for Landlock policy setup")
    descriptor = os.open(path, flags)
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
                    f"Landlock regular-file rule contains directory access: {path}"
                )
        elif not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(
                f"Landlock policy path is neither a directory nor regular file: {path}"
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
        return (int(info.st_dev), int(info.st_ino))
    finally:
        os.close(descriptor)


def _verify_landlock_boundary() -> None:
    descriptor: int | None = None
    try:
        descriptor = os.open("/proc/self/mountinfo", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return
    finally:
        if descriptor is not None:
            os.close(descriptor)
    raise RuntimeError("Landlock verification failed: /proc/self/mountinfo is readable")


def _restrict_filesystem() -> None:
    """Install the fail-closed candidate filesystem allowlist."""

    library = _libc()
    abi = _landlock_abi(library)
    if abi < LANDLOCK_ABI_MINIMUM:
        raise RuntimeError(
            f"Landlock ABI {abi} is below required ABI {LANDLOCK_ABI_MINIMUM}"
        )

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
                # Preserve the exact nested bind-mount inode.  Resolving the
                # fixed file through pathlib can fail or identify its parent
                # mount instead of the over-mounted candidate object.
                resolved = (
                    path
                    if path == FIXED_EXECUTABLE
                    else str(Path(path).resolve(strict=True))
                )
            except (OSError, RuntimeError):
                if path in LANDLOCK_REQUIRED_PATHS:
                    raise RuntimeError(f"required Landlock policy path is absent: {path}")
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
                "required Landlock policy paths were not installed: "
                + ", ".join(sorted(missing))
            )
        _prctl(library, PR_SET_NO_NEW_PRIVS, 1)
        _syscall(
            library,
            SYS_LANDLOCK_RESTRICT_SELF,
            ctypes.c_int(ruleset_fd),
            ctypes.c_uint(0),
        )
    finally:
        os.close(ruleset_fd)
    _verify_landlock_boundary()


def _status_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key] = value.strip()
    return fields


def _verify_sandbox_status(text: str, *, uid: int, gid: int) -> None:
    fields = _status_fields(text)
    if fields.get("Uid", "").split() != [str(uid)] * 4:
        raise RuntimeError("candidate UID drop was incomplete")
    if fields.get("Gid", "").split() != [str(gid)] * 4:
        raise RuntimeError("candidate GID drop was incomplete")
    if fields.get("Groups", "").split():
        raise RuntimeError("candidate supplementary groups were not cleared")
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if int(fields.get(name, "-1"), 16) != 0:
            raise RuntimeError(f"candidate {name} was not cleared")
    if fields.get("NoNewPrivs") != "1":
        raise RuntimeError("candidate no_new_privs was not enabled")


def _drop_privileges(*, uid: int = CANDIDATE_UID, gid: int = CANDIDATE_GID) -> None:
    library = _libc()
    _prctl(library, PR_SET_NO_NEW_PRIVS, 1)
    _drop_bounding_set(library)
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    _clear_capability_sets(library)
    _prctl(library, PR_SET_DUMPABLE, 0)
    if _prctl(library, PR_GET_NO_NEW_PRIVS) != 1:
        raise RuntimeError("candidate no_new_privs verification failed")
    _verify_sandbox_status(
        Path("/proc/self/status").read_text(encoding="utf-8"), uid=uid, gid=gid
    )


def _enter_verified_cwd() -> None:
    """Use the broker-pinned cwd FD before dropping executor privileges."""

    raw_fd = os.environ.pop("PB_CANDIDATE_CWD_FD", "")
    if not raw_fd:
        return
    try:
        descriptor = int(raw_fd)
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("candidate cwd descriptor is not a directory")
        os.fchdir(descriptor)
    except (OSError, ValueError, RuntimeError) as exc:
        raise RuntimeError(f"candidate cwd descriptor is invalid: {exc}") from exc
    finally:
        try:
            os.close(descriptor)
        except UnboundLocalError:
            pass


def _launch_status_fd() -> int:
    """Arm the trusted exec handshake and remove its control variable."""

    raw_fd = os.environ.pop(LAUNCH_STATUS_ENV, "")
    if not raw_fd:
        raise RuntimeError("candidate launch status descriptor is missing")
    try:
        descriptor = int(raw_fd)
        flags = fcntl.fcntl(descriptor, fcntl.F_GETFD)
        fcntl.fcntl(descriptor, fcntl.F_SETFD, flags | fcntl.FD_CLOEXEC)
        os.write(descriptor, LAUNCH_READY)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"candidate launch status descriptor is invalid: {exc}") from exc
    return descriptor


def _open_fixed_executable() -> tuple[int, bool]:
    """Pin the already authenticated candidate before installing Landlock.

    Linux 5.19 can deny path-based ELF execution for a single-file bind nested
    beneath an allowed directory even when the exact file has its own Landlock
    rule.  Opening the fixed read-only mount as the candidate UID before
    restriction and executing that descriptor preserves the authenticated
    inode without widening the post-restriction path policy.
    """

    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(FIXED_EXECUTABLE, flags)
    except OSError as exc:
        raise RuntimeError(f"fixed candidate pre-open failed: {exc}") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("fixed candidate executable is not a regular file")
        magic = os.pread(descriptor, 2, 0)
        return descriptor, magic == b"#!"
    except BaseException:
        os.close(descriptor)
        raise


def main(candidate_args: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if candidate_args is None else candidate_args)
    status_fd: int | None = None
    executable_fd: int | None = None
    executable_is_script = False
    try:
        status_fd = _launch_status_fd()
        _enter_verified_cwd()
        _set_coverage_output_umask()
        _drop_privileges()
        executable_fd, executable_is_script = _open_fixed_executable()
        if executable_is_script:
            # Path execution preserves the public argv0 as the script's $0.
            # fexecve would expose /dev/fd/N and break wrappers that locate
            # adjacent production files relative to their own path.
            os.close(executable_fd)
            executable_fd = None
        _restrict_filesystem()
        try:
            os.execve(
                FIXED_EXECUTABLE if executable_is_script else executable_fd,
                [FIXED_ARGV0, *args],
                dict(os.environ),
            )
        except OSError as exc:
            raise RuntimeError(f"fixed candidate descriptor exec failed: {exc}") from exc
    except BaseException as exc:
        if executable_fd is not None:
            try:
                os.close(executable_fd)
            except OSError:
                pass
        if status_fd is not None:
            try:
                os.write(status_fd, LAUNCH_ERROR)
            except OSError:
                pass
            try:
                os.close(status_fd)
            except OSError:
                pass
        print(
            f"PB_CANDIDATE_PRIVILEGE_DROP_FAILED: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return LAUNCH_FAILURE_EXIT
    return LAUNCH_FAILURE_EXIT


if __name__ == "__main__":
    raise SystemExit(main())
