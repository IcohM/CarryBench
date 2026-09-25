"""Read-only, path-anonymous access to one canonical Stage1 workspace.

The model-facing :class:`SourceView` never returns the canonical host path.  It
resolves every requested path relative to an already-open directory descriptor.
Internal symlinks are expanded by a bounded fd-relative walker; the kernel never
gets an unchecked symlink path, so a lexical containment check is not the
security boundary.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator

from .resource_cleanup import (
    MANAGED_DOCKER_PROTOCOLS,
    owner_token,
    reap_managed_docker_resources,
)
from .resource_pool import AttemptResourcePool, GLOBAL_RESOURCE_POOL

try:  # ``regex`` provides a real per-match timeout when it is available.
    import regex as _timeout_regex
except ImportError:  # pragma: no cover - the benchmark environment provides it.
    _timeout_regex = None


DEFAULT_MAX_FILE_BYTES = 1_000_000
DEFAULT_MAX_SEARCH_FILE_BYTES = 1_000_000
DEFAULT_MAX_OUTPUT_CHARS = 20_000
DEFAULT_MAX_LIST_ENTRIES = 1_000
DEFAULT_MAX_READ_LINES = 1_000
DEFAULT_MAX_SEARCH_RESULTS = 500
DEFAULT_MAX_CONTEXT_LINES = 5
DEFAULT_SEARCH_TIMEOUT_SECONDS = 2.0
DEFAULT_MAX_SEARCH_FILES = 10_000
DEFAULT_MAX_SEARCH_DIRECTORIES = 10_000
DEFAULT_MAX_SEARCH_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_PATTERN_CHARS = 512
DEFAULT_MAX_BLOCKED_MOUNTS = 1_024
DEFAULT_MAX_LIST_SCAN_ENTRIES = 10_000
DEFAULT_MAX_IDENTITY_MEMBERS = 100_000
DEFAULT_MAX_IDENTITY_TOTAL_FILE_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_IDENTITY_FILE_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_IDENTITY_DEPTH = 128
DEFAULT_MAX_SYMLINK_EXPANSIONS = 40

# These names are control/VCS metadata, rather than ordinary production-code
# names.  They remain unavailable to SourceView and are over-mounted in the
# candidate executor.  In particular, generic names such as tests, eval,
# reference, and golden are intentionally not reserved.
_HIDDEN_METADATA_COMPONENTS = frozenset(
    {
        ".agents",
        ".codex",
        ".git",
        ".hg",
        ".svn",
    }
)
EVALUATOR_PROVENANCE_MANIFESTS = frozenset(
    {
        ".programbench_eval_job.json",
        "run_manifest.json",
        "stage_manifest.json",
    }
)

# Stage1 source can be sent to an external Stage2 model.  Admission therefore
# rejects paths that conventionally store credentials before any such model is
# called.  Matching is deliberately basename/path based: source identifiers
# such as ``token.py`` or ``credentials.go`` are not evidence of secret data.
_CREDENTIAL_EXACT_FILE_NAMES = frozenset(
    {
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "_netrc",
        "application_default_credentials.json",
        "auth.json",
        "cookiejar",
        "cookiejar.txt",
        "cookies",
        "cookies.json",
        "cookies.sqlite",
        "cookies.txt",
        "credential-store.json",
        "credential_store.json",
        "credentials",
        "credentials.db",
        "credentials.json",
        "credentials.yaml",
        "credentials.yml",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_rsa",
        "private_key",
        "refresh_token",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "ssh_host_dsa_key",
        "ssh_host_ecdsa_key",
        "ssh_host_ed25519_key",
        "ssh_host_rsa_key",
        "token",
        "token-store.json",
        "token.json",
        "token_store.json",
        "tokens.db",
        "tokens.json",
    }
)
_CREDENTIAL_FILE_SUFFIXES = (
    ".jks",
    ".key",
    ".kdbx",
    ".keystore",
    ".p12",
    ".pem",
    ".pfx",
    ".ppk",
)
_CREDENTIAL_QUALIFIED_FILE_PATHS = frozenset(
    {
        (".docker", "config.json"),
        (".kube", "config"),
    }
)
_CREDENTIAL_ERROR_CODE = "credential_bearing_path_present"
_CREDENTIAL_ERROR_MESSAGE = (
    "Stage1 workspace contains a path excluded by the external-data policy"
)
_READ_FLAGS = (
    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
)
_DIR_FLAGS = _READ_FLAGS | getattr(os, "O_DIRECTORY", 0)
_PATH_FLAGS = (
    getattr(os, "O_PATH", os.O_RDONLY)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NOFOLLOW", 0)
)
_ALLOWED_TEXT_CONTROLS = frozenset({9, 10, 12, 13})


class Stage1ReferenceError(RuntimeError):
    """A Stage1 workspace cannot be admitted without weakening the boundary."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class SourceViewError(ValueError):
    """A model-facing source request is invalid or cannot be served safely."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code

    def as_dict(self) -> dict[str, str]:
        return {"error_code": self.code, "message": str(self)}


def stage1_admission_policy() -> dict[str, Any]:
    """Return the stable, JSON-native Stage1 identity/information policy."""

    return {
        "schema_version": "pb-testability-stage1-admission-policy-v2",
        "identity_scan": {
            "max_members": DEFAULT_MAX_IDENTITY_MEMBERS,
            "max_total_regular_file_bytes": DEFAULT_MAX_IDENTITY_TOTAL_FILE_BYTES,
            "max_single_regular_file_bytes": DEFAULT_MAX_IDENTITY_FILE_BYTES,
            "max_depth": DEFAULT_MAX_IDENTITY_DEPTH,
            "streaming_file_hash": True,
        },
        "symlinks": {
            "internal_links": "fd_relative_bounded_follow",
            "escaping_links": "reject_admission",
            "max_expansions_per_source_open": DEFAULT_MAX_SYMLINK_EXPANSIONS,
        },
        "evaluator_provenance": {
            "reserved_manifest_names": sorted(EVALUATOR_PROVENANCE_MANIFESTS),
            "workspace_presence": "reject_admission",
        },
        "external_data_path_policy": {
            "decision": "reject_entire_stage1",
            "match_basis": "relative_path_name_and_file_type_only",
            "case_comparison": "unicode_casefold",
            "content_scanning": False,
            "error_code": _CREDENTIAL_ERROR_CODE,
            "error_message": _CREDENTIAL_ERROR_MESSAGE,
            "dotenv_patterns": [".env", ".env.*"],
            "exact_sensitive_file_names": sorted(_CREDENTIAL_EXACT_FILE_NAMES),
            "sensitive_file_suffixes": list(_CREDENTIAL_FILE_SUFFIXES),
            "qualified_sensitive_file_paths": sorted(
                "/".join(parts) for parts in _CREDENTIAL_QUALIFIED_FILE_PATHS
            ),
            "ordinary_source_name_examples_allowed": [
                "authentication.ts",
                "cookie_parser.rs",
                "credentials.go",
                "token.py",
            ],
        },
        "source_hidden_metadata_components": sorted(_HIDDEN_METADATA_COMPONENTS),
        "ordinary_production_names_reserved": [],
    }


@dataclass
class _SearchTraversalState:
    deadline: float
    files_visited: int = 0
    directories_scheduled: int = 1
    directories_visited: int = 0
    truncated: bool = False


@dataclass
class _IdentityTraversalState:
    members: int = 0
    regular_file_bytes: int = 0
    symlink_paths: list[tuple[str, ...]] = field(default_factory=list)


class _BeneathResolutionError(RuntimeError):
    """Internal, path-anonymous failure from fd-relative symlink resolution."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Stage1Identity:
    """Stable content and stat identity for a canonical Stage1 workspace."""

    schema_version: str
    canonical_path: str
    tree_sha256: str
    executable_sha256: str
    root_device: int
    root_inode: int
    root_mode: int
    root_size: int
    root_mtime_ns: int
    executable_device: int
    executable_inode: int
    executable_mode: int
    executable_size: int
    executable_mtime_ns: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _sha256_fd(descriptor: int, *, maximum_bytes: int) -> str:
    before = os.fstat(descriptor)
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(descriptor, min(1024 * 1024, maximum_bytes + 1 - total))
        if not chunk:
            after = os.fstat(descriptor)
            if (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
            ) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise Stage1ReferenceError(
                    "identity_race", "Stage1 changed during identity capture"
                )
            return digest.hexdigest()
        total += len(chunk)
        if total > maximum_bytes:
            raise Stage1ReferenceError(
                "identity_file_too_large",
                "Stage1 contains a regular file above the identity scan limit",
            )
        digest.update(chunk)
        after = os.fstat(descriptor)
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise Stage1ReferenceError(
                "identity_race", "Stage1 changed during identity capture"
            )


def _digest_field(digest: Any, value: bytes) -> None:
    digest.update(len(value).to_bytes(8, "big"))
    digest.update(value)


def _kind_for_mode(mode: int) -> bytes:
    if stat.S_ISDIR(mode):
        return b"directory"
    if stat.S_ISREG(mode):
        return b"file"
    if stat.S_ISLNK(mode):
        return b"symlink"
    if stat.S_ISFIFO(mode):
        return b"fifo"
    if stat.S_ISSOCK(mode):
        return b"socket"
    if stat.S_ISCHR(mode):
        return b"character-device"
    if stat.S_ISBLK(mode):
        return b"block-device"
    return b"unknown"


def _is_credential_bearing_path(parts: tuple[str, ...], *, mode: int) -> bool:
    """Classify conventional credential stores without inspecting contents."""

    if not parts:
        return False
    folded = tuple(component.casefold() for component in parts)
    name = folded[-1]
    if name == ".env" or name.startswith(".env."):
        return True
    # A source package directory called token/credentials/cookies is ordinary;
    # the extensionless sensitive-store rules apply only to non-directories.
    if not stat.S_ISDIR(mode):
        if name in _CREDENTIAL_EXACT_FILE_NAMES:
            return True
        if name.endswith(_CREDENTIAL_FILE_SUFFIXES):
            return True
        if any(
            len(folded) >= len(suffix) and folded[-len(suffix) :] == suffix
            for suffix in _CREDENTIAL_QUALIFIED_FILE_PATHS
        ):
            return True
    return False


def _symlink_stays_beneath(parent_parts: tuple[bytes, ...], target: bytes) -> bool:
    """Check a link target lexically without opening or following the target."""

    if not target or target.startswith(b"/") or b"\x00" in target:
        return False
    parts = list(parent_parts)
    for component in target.split(b"/"):
        if component in (b"", b"."):
            continue
        if component == b"..":
            if not parts:
                return False
            parts.pop()
        else:
            parts.append(component)
    return True


def _is_source_hidden_path(parts: tuple[str, ...]) -> bool:
    """Return whether a virtual source path is evaluator/control metadata."""

    if parts == ("executable",):
        return True
    if any(component.casefold() in _HIDDEN_METADATA_COMPONENTS for component in parts):
        return True
    # These names are rejected at Stage1 admission.  Keep this check as
    # defense-in-depth if a caller constructs a view over an unadmitted tree.
    return any(component in EVALUATOR_PROVENANCE_MANIFESTS for component in parts)


def _open_beneath(
    root_fd: int,
    parts: tuple[str, ...],
    *,
    directory: bool | None,
    enforce_source_policy: bool,
    allow_missing: bool = False,
    metadata_only: bool = False,
) -> int | None:
    """Open ``parts`` beneath ``root_fd`` while resolving links ourselves.

    Kernel path walking is never allowed to follow a symlink.  Link targets are
    instead expanded into a bounded component queue, and every ``..`` is applied
    to an fd stack rooted at the admitted Stage1 directory.  This handles link
    chains correctly, including cases where a lexical target check alone would
    miss an escape through another link.
    """

    if not parts:
        if directory is False:
            raise _BeneathResolutionError("not_file")
        return os.dup(root_fd)

    pending = list(parts)
    resolved: list[str] = []
    directory_fds = [os.dup(root_fd)]
    expansions = 0
    try:
        while pending:
            component = pending.pop(0)
            if component in ("", "."):
                continue
            if component == "..":
                if not resolved:
                    raise _BeneathResolutionError("escape")
                resolved.pop()
                os.close(directory_fds.pop())
                continue

            candidate = (*resolved, component)
            if enforce_source_policy and _is_source_hidden_path(candidate):
                raise _BeneathResolutionError("blocked")
            current_fd = directory_fds[-1]
            try:
                info = os.stat(component, dir_fd=current_fd, follow_symlinks=False)
            except FileNotFoundError:
                if allow_missing:
                    return None
                raise _BeneathResolutionError("unavailable") from None
            except OSError as exc:
                raise _BeneathResolutionError("unavailable") from exc

            if stat.S_ISLNK(info.st_mode):
                expansions += 1
                if expansions > DEFAULT_MAX_SYMLINK_EXPANSIONS:
                    raise _BeneathResolutionError("symlink_loop")
                try:
                    target = os.readlink(component, dir_fd=current_fd)
                except OSError as exc:
                    raise _BeneathResolutionError("unavailable") from exc
                if not target or target.startswith("/") or "\x00" in target:
                    raise _BeneathResolutionError("escape")
                pending[:0] = target.split("/")
                continue

            last = not pending
            flags = (
                _DIR_FLAGS
                if not last or directory is True
                else (_PATH_FLAGS if metadata_only else _READ_FLAGS)
            )
            try:
                opened_fd = os.open(component, flags, dir_fd=current_fd)
            except OSError as exc:
                raise _BeneathResolutionError("unavailable") from exc
            opened_info = os.fstat(opened_fd)
            if not last:
                if not stat.S_ISDIR(opened_info.st_mode):
                    os.close(opened_fd)
                    raise _BeneathResolutionError("not_directory")
                resolved.append(component)
                directory_fds.append(opened_fd)
                continue
            if directory is True and not stat.S_ISDIR(opened_info.st_mode):
                os.close(opened_fd)
                raise _BeneathResolutionError("not_directory")
            if directory is False and not stat.S_ISREG(opened_info.st_mode):
                os.close(opened_fd)
                raise _BeneathResolutionError("not_file")
            if directory is None and not (
                stat.S_ISDIR(opened_info.st_mode) or stat.S_ISREG(opened_info.st_mode)
            ):
                os.close(opened_fd)
                raise _BeneathResolutionError("unsupported_type")
            return opened_fd
        raise _BeneathResolutionError("unavailable")
    finally:
        for descriptor in reversed(directory_fds):
            os.close(descriptor)


def _validate_admitted_symlink(root_fd: int, parts: tuple[str, ...]) -> None:
    """Reject only link graphs that can escape; broken internal links are safe."""

    try:
        descriptor = _open_beneath(
            root_fd,
            parts,
            directory=None,
            enforce_source_policy=False,
            allow_missing=True,
            metadata_only=True,
        )
    except _BeneathResolutionError as exc:
        if exc.reason == "symlink_loop":
            # A loop is unusable but cannot cross the Stage1 root.  Preserve the
            # candidate's original filesystem semantics instead of rejecting it.
            return
        if exc.reason == "escape":
            raise Stage1ReferenceError(
                "escaping_symlink", "Stage1 contains a symlink that escapes its root"
            ) from None
        raise Stage1ReferenceError(
            "identity_unreadable", "Stage1 symlink cannot be inspected safely"
        ) from None
    if descriptor is not None:
        os.close(descriptor)


def _tree_sha256(
    root_fd: int, *, executable_sha256_override: str | None = None
) -> str:
    """Hash one admitted tree deterministically within explicit scan bounds."""

    digest = hashlib.sha256()
    state = _IdentityTraversalState()
    root_info = os.fstat(root_fd)
    _digest_field(digest, b"root")
    _digest_field(digest, stat.S_IMODE(root_info.st_mode).to_bytes(4, "big"))

    def account_regular_file(size: int) -> None:
        if size > DEFAULT_MAX_IDENTITY_FILE_BYTES:
            raise Stage1ReferenceError(
                "identity_file_too_large",
                "Stage1 contains a regular file above the identity scan limit",
            )
        if state.regular_file_bytes > DEFAULT_MAX_IDENTITY_TOTAL_FILE_BYTES - size:
            raise Stage1ReferenceError(
                "identity_total_bytes_exceeded",
                "Stage1 regular-file bytes exceed the identity scan limit",
            )
        state.regular_file_bytes += size

    def visit(directory_fd: int, prefix: tuple[str, ...]) -> None:
        names: list[str] = []
        try:
            with os.scandir(directory_fd) as directory_entries:
                for entry in directory_entries:
                    name = entry.name
                    relative_parts = (*prefix, name)
                    if len(relative_parts) > DEFAULT_MAX_IDENTITY_DEPTH:
                        raise Stage1ReferenceError(
                            "identity_depth_exceeded",
                            "Stage1 tree depth exceeds the identity scan limit",
                        )
                    state.members += 1
                    if state.members > DEFAULT_MAX_IDENTITY_MEMBERS:
                        raise Stage1ReferenceError(
                            "identity_members_exceeded",
                            "Stage1 tree members exceed the identity scan limit",
                        )
                    try:
                        path_info = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise Stage1ReferenceError(
                            "identity_unreadable",
                            "Stage1 changed or became unreadable during identity capture",
                        ) from exc
                    if _is_credential_bearing_path(
                        relative_parts, mode=path_info.st_mode
                    ):
                        raise Stage1ReferenceError(
                            _CREDENTIAL_ERROR_CODE,
                            _CREDENTIAL_ERROR_MESSAGE,
                        )
                    if name in EVALUATOR_PROVENANCE_MANIFESTS:
                        raise Stage1ReferenceError(
                            "evaluator_provenance_present",
                            "Stage1 workspace contains reserved evaluator provenance",
                        )
                    names.append(name)
        except Stage1ReferenceError:
            raise
        except OSError as exc:
            raise Stage1ReferenceError(
                "identity_unreadable",
                "Stage1 changed or became unreadable during identity capture",
            ) from exc

        names.sort(key=os.fsencode)
        for name in names:
            relative_parts = prefix + (name,)
            relative = b"/".join(os.fsencode(component) for component in relative_parts)
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as exc:
                raise Stage1ReferenceError(
                    "identity_unreadable",
                    "Stage1 changed or became unreadable during identity capture",
                ) from exc

            kind = _kind_for_mode(info.st_mode)
            _digest_field(digest, relative)
            _digest_field(digest, kind)
            _digest_field(digest, stat.S_IMODE(info.st_mode).to_bytes(4, "big"))

            if stat.S_ISDIR(info.st_mode):
                try:
                    child_fd = os.open(name, _DIR_FLAGS, dir_fd=directory_fd)
                except OSError as exc:
                    raise Stage1ReferenceError(
                        "identity_unreadable",
                        "Stage1 contains a directory that cannot be opened safely",
                    ) from exc
                try:
                    visit(child_fd, relative_parts)
                finally:
                    os.close(child_fd)
                continue

            if stat.S_ISREG(info.st_mode):
                if relative_parts == ("executable",) and executable_sha256_override:
                    account_regular_file(info.st_size)
                    _digest_field(digest, info.st_size.to_bytes(8, "big"))
                    _digest_field(digest, bytes.fromhex(executable_sha256_override))
                    continue
                try:
                    file_fd = os.open(name, _READ_FLAGS, dir_fd=directory_fd)
                except OSError as exc:
                    raise Stage1ReferenceError(
                        "identity_unreadable",
                        "Stage1 contains a file that cannot be opened safely",
                    ) from exc
                try:
                    opened = os.fstat(file_fd)
                    if not stat.S_ISREG(opened.st_mode):
                        raise Stage1ReferenceError(
                            "identity_race", "Stage1 changed during identity capture"
                        )
                    account_regular_file(opened.st_size)
                    _digest_field(digest, opened.st_size.to_bytes(8, "big"))
                    _digest_field(
                        digest,
                        bytes.fromhex(
                            _sha256_fd(
                                file_fd, maximum_bytes=DEFAULT_MAX_IDENTITY_FILE_BYTES
                            )
                        ),
                    )
                finally:
                    os.close(file_fd)
                continue

            if stat.S_ISLNK(info.st_mode):
                try:
                    target = os.fsencode(os.readlink(name, dir_fd=directory_fd))
                except OSError as exc:
                    raise Stage1ReferenceError(
                        "identity_unreadable", "Stage1 symlink cannot be inspected safely"
                    ) from exc
                prefix_bytes = tuple(os.fsencode(component) for component in prefix)
                if not _symlink_stays_beneath(prefix_bytes, target):
                    raise Stage1ReferenceError(
                        "escaping_symlink", "Stage1 contains a symlink that escapes its root"
                    )
                _digest_field(digest, target)
                state.symlink_paths.append(relative_parts)
                continue

            # A canonical Stage1 tree is later bind-mounted into trusted
            # runtime containers.  Merely hiding special files from
            # SourceView is insufficient: FIFOs can block readers, sockets can
            # cross a trust boundary, and device nodes expose host/kernel
            # interfaces.  Reject the whole workspace at admission instead.
            raise Stage1ReferenceError(
                "unsupported_file_type",
                "Stage1 contains a file type that cannot be admitted safely",
            )

    duplicated_root = os.dup(root_fd)
    try:
        visit(duplicated_root, ())
    finally:
        os.close(duplicated_root)
    for symlink_path in state.symlink_paths:
        _validate_admitted_symlink(root_fd, symlink_path)
    return digest.hexdigest()


def _blocked_mount_paths(root_fd: int) -> tuple[tuple[str, str], ...]:
    """Locate precise control-metadata entries for executor over-mounting."""

    result: list[tuple[str, str]] = []
    scanned = 0

    def visit(directory_fd: int, prefix: tuple[str, ...]) -> None:
        nonlocal scanned
        names: list[str] = []
        try:
            with os.scandir(directory_fd) as directory_entries:
                for entry in directory_entries:
                    scanned += 1
                    if scanned > DEFAULT_MAX_IDENTITY_MEMBERS:
                        raise Stage1ReferenceError(
                            "identity_members_exceeded",
                            "Stage1 tree members exceed the identity scan limit",
                        )
                    names.append(entry.name)
        except Stage1ReferenceError:
            raise
        except OSError as exc:
            raise Stage1ReferenceError(
                "identity_unreadable",
                "Stage1 changed or became unreadable during mask discovery",
            ) from exc
        names.sort(key=os.fsencode)
        for name in names:
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as exc:
                raise Stage1ReferenceError(
                    "identity_unreadable",
                    "Stage1 changed or became unreadable during mask discovery",
                ) from exc
            relative_parts = (*prefix, name)
            if len(relative_parts) > DEFAULT_MAX_IDENTITY_DEPTH:
                raise Stage1ReferenceError(
                    "identity_depth_exceeded",
                    "Stage1 tree depth exceeds the identity scan limit",
                )
            if _is_source_hidden_path(relative_parts) and relative_parts != ("executable",):
                if stat.S_ISDIR(info.st_mode):
                    kind = "directory"
                elif stat.S_ISREG(info.st_mode):
                    kind = "file"
                else:
                    raise Stage1ReferenceError(
                        "unsafe_hidden_path",
                        "Stage1 contains a hidden path that cannot be masked safely",
                    )
                result.append(("/".join(relative_parts), kind))
                if len(result) > DEFAULT_MAX_BLOCKED_MOUNTS:
                    raise Stage1ReferenceError(
                        "too_many_hidden_paths",
                        "Stage1 contains too many hidden paths for safe admission",
                    )
                continue
            if not stat.S_ISDIR(info.st_mode):
                continue
            try:
                child_fd = os.open(name, _DIR_FLAGS, dir_fd=directory_fd)
            except OSError as exc:
                raise Stage1ReferenceError(
                    "identity_unreadable",
                    "Stage1 contains a directory that cannot be opened safely",
                ) from exc
            try:
                visit(child_fd, relative_parts)
            finally:
                os.close(child_fd)

    visit(root_fd, ())
    return tuple(result)


def _validate_limit(value: int, *, name: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise SourceViewError(
            "invalid_limit", f"{name} must be an integer between 1 and {maximum}"
        )
    return value


def _virtual_parts(value: str, *, allow_root: bool) -> tuple[str, ...]:
    if not isinstance(value, str) or "\x00" in value or "\\" in value:
        raise SourceViewError("invalid_path", "path must be a relative POSIX path")
    if value in ("", "."):
        if allow_root:
            return ()
        raise SourceViewError("invalid_path", "path must identify a source file")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or any(component in ("", ".", "..") for component in path.parts)
    ):
        raise SourceViewError("invalid_path", "path must be a normalized relative POSIX path")
    return path.parts


def _decode_text(data: bytes) -> str:
    if any(byte < 32 and byte not in _ALLOWED_TEXT_CONTROLS for byte in data) or b"\x7f" in data:
        raise SourceViewError("binary_file", "only UTF-8 text source files can be read")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SourceViewError(
            "binary_file", "only UTF-8 text source files can be read"
        ) from exc


def docker_executable_sha256(
    workspace: Path | str,
    image: str,
    *,
    timeout_seconds: float = 60.0,
    docker_executable: str = "docker",
    resource_pool: AttemptResourcePool = GLOBAL_RESOURCE_POOL,
) -> str:
    """Hash an execute-only candidate through a trusted read-only sidecar.

    ProgramBench Stage1 outputs can legitimately publish ``executable`` with
    mode ``0111``.  The benchmark must authenticate those bytes without
    copying the tree or changing its permissions.  This helper is host-owned,
    never model-controlled, and mounts the canonical tree read-only.
    """

    canonical = Path(workspace).expanduser().resolve(strict=True)
    if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise Stage1ReferenceError(
            "invalid_identity_image", "Stage1 identity helper requires a pinned image ID"
        )
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    script = "\n".join(
        (
            "import hashlib, os, sys",
            "path = '/stage1/executable'",
            f"limit = {DEFAULT_MAX_IDENTITY_FILE_BYTES}",
            "before = os.stat(path, follow_symlinks=False)",
            "if before.st_size > limit: sys.exit(3)",
            "digest = hashlib.sha256()",
            "total = 0",
            "with open(path, 'rb') as source:",
            "    while True:",
            "        chunk = source.read(min(1048576, limit + 1 - total))",
            "        if not chunk: break",
            "        total += len(chunk)",
            "        if total > limit: sys.exit(3)",
            "        digest.update(chunk)",
            "after = os.stat(path, follow_symlinks=False)",
            "if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns): sys.exit(4)",
            "sys.stdout.write(digest.hexdigest() + '\\n')",
        )
    )
    owner = owner_token()
    sidecar_name = f"pbts-identity-{uuid.uuid4().hex}"
    command = [
        docker_executable,
        "run",
        "--rm",
        "--name",
        sidecar_name,
        "--pull=never",
        "--network",
        "none",
        "--read-only",
        "--cap-drop=ALL",
        "--cap-add=DAC_READ_SEARCH",
        "--user",
        "0:0",
        "--cpus",
        "0.25",
        "--memory",
        "256m",
        "--memory-swap",
        "256m",
        "--pids-limit",
        "16",
        "--label",
        "pb.testability.managed=true",
        "--label",
        f"pb.testability.owner={owner}",
        "--label",
        "pb.testability.protocol=pb-testability-stage1-identity-v1",
        "--label",
        "pb.testability.role=stage1-identity",
        "--mount",
        f"type=bind,src={canonical},dst=/stage1,readonly",
        "--entrypoint",
        "python3",
        image,
        "-c",
        script,
    ]

    def run_docker(
        docker_command: list[str], *, timeout: float
    ) -> subprocess.CompletedProcess[bytes]:
        with resource_pool.docker_slot():
            return subprocess.run(
                [docker_executable, *docker_command],
                capture_output=True,
                timeout=timeout,
                check=False,
            )

    completed: subprocess.CompletedProcess[bytes] | Any
    with resource_pool.attempt_slot():
        orphan_receipt = reap_managed_docker_resources(
            run_docker=run_docker,
            current_owner=owner,
            managed_protocols=MANAGED_DOCKER_PROTOCOLS,
        )
        if orphan_receipt["status"] != "completed":
            raise Stage1ReferenceError(
                "identity_helper_cleanup_failed",
                "Stage1 identity helper could not reap prior managed resources",
            )
        try:
            with resource_pool.docker_slot():
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    timeout=float(timeout_seconds),
                    check=False,
                )
        except (OSError, subprocess.TimeoutExpired) as exc:
            # ``docker run`` timeouts terminate the CLI, not necessarily the
            # daemon-side container.  The deterministic name allows immediate
            # cleanup; a host SIGKILL is recovered by the next owner reaper.
            try:
                run_docker(["rm", "-f", sidecar_name], timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                pass
            raise Stage1ReferenceError(
                "identity_helper_failed", "Stage1 executable identity helper failed"
            ) from exc
    if completed.returncode:
        # ``--rm`` handles normal exits, while this is a bounded fallback for
        # daemon/client races on abnormal exits.
        try:
            run_docker(["rm", "-f", sidecar_name], timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if completed.returncode == 3:
        raise Stage1ReferenceError(
            "identity_file_too_large",
            "Stage1 contains a regular file above the identity scan limit",
        )
    stdout = completed.stdout
    if isinstance(stdout, bytes):
        digest = stdout.decode("ascii", errors="replace").strip().lower()
    else:
        digest = str(stdout or "").strip().lower()
    if completed.returncode or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise Stage1ReferenceError(
            "identity_helper_failed", "Stage1 executable identity helper failed"
        )
    return digest


class Stage1Reference:
    """Canonical Stage1 identity plus factories for anonymous source views."""

    IDENTITY_SCHEMA = "pb-testability-stage1-reference-v1"

    def __init__(
        self,
        workspace: Path | str,
        *,
        executable_sha256_provider: Callable[[], str] | None = None,
    ) -> None:
        try:
            canonical = Path(workspace).expanduser().resolve(strict=True)
            root_fd = os.open(canonical, _DIR_FLAGS)
        except (OSError, RuntimeError) as exc:
            raise Stage1ReferenceError(
                "invalid_workspace", "Stage1 workspace cannot be opened safely"
            ) from exc
        self._canonical = canonical
        self._root_fd = root_fd
        self._executable_sha256_provider = executable_sha256_provider
        self._external_executable_digest = False
        try:
            root_info = os.fstat(root_fd)
            try:
                executable_fd = os.open("executable", _READ_FLAGS, dir_fd=root_fd)
            except OSError as exc:
                if executable_sha256_provider is None:
                    raise Stage1ReferenceError(
                        "invalid_executable",
                        "Stage1 executable must be readable or externally authenticated",
                    ) from exc
                try:
                    executable_info = os.stat(
                        "executable", dir_fd=root_fd, follow_symlinks=False
                    )
                except OSError as stat_exc:
                    raise Stage1ReferenceError(
                        "invalid_executable", "Stage1 executable is unavailable"
                    ) from stat_exc
                if not stat.S_ISREG(executable_info.st_mode):
                    raise Stage1ReferenceError(
                        "invalid_executable", "Stage1 executable must be a regular file"
                    )
                executable_sha256 = self._provided_executable_sha256()
                after = os.stat("executable", dir_fd=root_fd, follow_symlinks=False)
                if (
                    executable_info.st_dev,
                    executable_info.st_ino,
                    executable_info.st_mode,
                    executable_info.st_size,
                    executable_info.st_mtime_ns,
                ) != (
                    after.st_dev,
                    after.st_ino,
                    after.st_mode,
                    after.st_size,
                    after.st_mtime_ns,
                ):
                    raise Stage1ReferenceError(
                        "identity_race", "Stage1 changed during identity capture"
                    )
                self._external_executable_digest = True
            else:
                try:
                    executable_info = os.fstat(executable_fd)
                    if not stat.S_ISREG(executable_info.st_mode):
                        raise Stage1ReferenceError(
                            "invalid_executable", "Stage1 executable must be a regular file"
                        )
                    executable_sha256 = _sha256_fd(
                        executable_fd, maximum_bytes=DEFAULT_MAX_IDENTITY_FILE_BYTES
                    )
                finally:
                    os.close(executable_fd)
            tree_sha256 = _tree_sha256(
                root_fd,
                executable_sha256_override=(
                    executable_sha256 if self._external_executable_digest else None
                ),
            )
            blocked_mount_paths = _blocked_mount_paths(root_fd)
            self._identity = Stage1Identity(
                schema_version=self.IDENTITY_SCHEMA,
                canonical_path=str(canonical),
                tree_sha256=tree_sha256,
                executable_sha256=executable_sha256,
                root_device=root_info.st_dev,
                root_inode=root_info.st_ino,
                root_mode=stat.S_IMODE(root_info.st_mode),
                root_size=root_info.st_size,
                root_mtime_ns=root_info.st_mtime_ns,
                executable_device=executable_info.st_dev,
                executable_inode=executable_info.st_ino,
                executable_mode=stat.S_IMODE(executable_info.st_mode),
                executable_size=executable_info.st_size,
                executable_mtime_ns=executable_info.st_mtime_ns,
            )
            self._admission_receipt = {
                "schema_version": "pb-testability-stage1-admission-receipt-v1",
                "outcome": "admitted",
                "policy_schema_version": stage1_admission_policy()["schema_version"],
                "stage1_tree_sha256": tree_sha256,
                "external_data_path_policy": {
                    "checked": True,
                    "outcome": "no_matching_path",
                    "match_basis": "relative_path_name_and_file_type_only",
                    "content_scanning": False,
                },
            }
            self._blocked_mount_paths = blocked_mount_paths
        except BaseException:
            os.close(root_fd)
            self._root_fd = -1
            raise

    def _provided_executable_sha256(self) -> str:
        provider = self._executable_sha256_provider
        if provider is None:
            raise Stage1ReferenceError(
                "invalid_executable", "Stage1 executable digest provider is unavailable"
            )
        try:
            digest = provider()
        except Stage1ReferenceError:
            raise
        except BaseException as exc:
            raise Stage1ReferenceError(
                "identity_helper_failed", "Stage1 executable identity helper failed"
            ) from exc
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise Stage1ReferenceError(
                "identity_helper_failed", "Stage1 executable identity helper failed"
            )
        return digest

    @property
    def canonical_path(self) -> Path:
        return self._canonical

    @property
    def identity(self) -> Stage1Identity:
        return self._identity

    @property
    def blocked_mount_paths(self) -> tuple[tuple[str, str], ...]:
        """Precise control-metadata paths the executor must over-mount."""

        return self._blocked_mount_paths

    @property
    def admission_policy(self) -> dict[str, Any]:
        """Machine-readable limits and information-boundary policy."""

        return stage1_admission_policy()

    @property
    def admission_receipt(self) -> dict[str, Any]:
        """Return path-anonymous proof that admission checks passed."""

        return json.loads(json.dumps(self._admission_receipt, sort_keys=True))

    def source_view(
        self,
        *,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_search_file_bytes: int = DEFAULT_MAX_SEARCH_FILE_BYTES,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> SourceView:
        if self._root_fd < 0:
            raise Stage1ReferenceError("closed", "Stage1 reference is closed")
        return SourceView(
            os.dup(self._root_fd),
            max_file_bytes=max_file_bytes,
            max_search_file_bytes=max_search_file_bytes,
            max_output_chars=max_output_chars,
        )

    def verify_identity(self, *, full_tree: bool = True) -> bool:
        """Fail closed if the canonical input changed after admission."""

        if self._root_fd < 0:
            raise Stage1ReferenceError("closed", "Stage1 reference is closed")
        root_info = os.fstat(self._root_fd)
        expected = self._identity
        # The open descriptor pins the originally admitted directory, but it
        # does not prove that the canonical pathname still names that
        # directory.  Re-open the path so rename-and-replace attacks cannot
        # make Docker bind a different tree while descriptor-relative checks
        # continue to authenticate the old one.
        try:
            canonical_fd = os.open(self._canonical, _DIR_FLAGS)
        except OSError as exc:
            raise Stage1ReferenceError(
                "identity_changed", "Stage1 identity changed"
            ) from exc
        try:
            canonical_info = os.fstat(canonical_fd)
        finally:
            os.close(canonical_fd)
        current_root = (
            root_info.st_dev,
            root_info.st_ino,
            stat.S_IMODE(root_info.st_mode),
            root_info.st_size,
            root_info.st_mtime_ns,
        )
        expected_root = (
            expected.root_device,
            expected.root_inode,
            expected.root_mode,
            expected.root_size,
            expected.root_mtime_ns,
        )
        if (
            canonical_info.st_dev,
            canonical_info.st_ino,
        ) != (
            expected.root_device,
            expected.root_inode,
        ):
            raise Stage1ReferenceError("identity_changed", "Stage1 identity changed")
        if self._external_executable_digest:
            try:
                executable_info = os.stat(
                    "executable", dir_fd=self._root_fd, follow_symlinks=False
                )
                executable_sha256 = self._provided_executable_sha256()
            except (OSError, Stage1ReferenceError) as exc:
                raise Stage1ReferenceError(
                    "identity_changed", "Stage1 identity changed"
                ) from exc
        else:
            try:
                executable_fd = os.open("executable", _READ_FLAGS, dir_fd=self._root_fd)
            except OSError as exc:
                raise Stage1ReferenceError(
                    "identity_changed", "Stage1 identity changed"
                ) from exc
            try:
                executable_info = os.fstat(executable_fd)
                executable_sha256 = _sha256_fd(
                    executable_fd, maximum_bytes=DEFAULT_MAX_IDENTITY_FILE_BYTES
                )
            finally:
                os.close(executable_fd)
        current_executable = (
            executable_info.st_dev,
            executable_info.st_ino,
            stat.S_IMODE(executable_info.st_mode),
            executable_info.st_size,
            executable_info.st_mtime_ns,
            executable_sha256,
        )
        expected_executable = (
            expected.executable_device,
            expected.executable_inode,
            expected.executable_mode,
            expected.executable_size,
            expected.executable_mtime_ns,
            expected.executable_sha256,
        )
        if current_root != expected_root or current_executable != expected_executable:
            raise Stage1ReferenceError("identity_changed", "Stage1 identity changed")
        if full_tree and _tree_sha256(
            self._root_fd,
            executable_sha256_override=(
                executable_sha256 if self._external_executable_digest else None
            ),
        ) != expected.tree_sha256:
            raise Stage1ReferenceError("identity_changed", "Stage1 identity changed")
        return True

    def close(self) -> None:
        if self._root_fd >= 0:
            os.close(self._root_fd)
            self._root_fd = -1

    def __enter__(self) -> Stage1Reference:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class SourceView:
    """Bounded read/search operations over virtual Stage1-relative paths."""

    def __init__(
        self,
        root_fd: int,
        *,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_search_file_bytes: int = DEFAULT_MAX_SEARCH_FILE_BYTES,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> None:
        if min(max_file_bytes, max_search_file_bytes, max_output_chars) < 1:
            os.close(root_fd)
            raise ValueError("SourceView byte and output limits must be positive")
        self._root_fd = root_fd
        self.max_file_bytes = int(max_file_bytes)
        self.max_search_file_bytes = int(max_search_file_bytes)
        self.max_output_chars = int(max_output_chars)

    def _require_open(self) -> None:
        if self._root_fd < 0:
            raise SourceViewError("closed", "source view is closed")

    def _open_parts(self, parts: tuple[str, ...], *, directory: bool | None) -> int:
        self._require_open()
        try:
            descriptor = _open_beneath(
                self._root_fd,
                parts,
                directory=directory,
                enforce_source_policy=True,
            )
        except _BeneathResolutionError as exc:
            code = {
                "blocked": "blocked_path",
                "escape": "symlink_escape",
                "not_directory": "not_directory",
                "not_file": "not_file",
                "symlink_loop": "symlink_loop",
                "unsupported_type": "unsupported_type",
            }.get(exc.reason, "path_unavailable")
            raise SourceViewError(code, "requested source path is unavailable") from None
        assert descriptor is not None
        return descriptor

    def _read_text_fd(self, descriptor: int, *, maximum: int) -> tuple[str, int]:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise SourceViewError("not_file", "requested source path is not a regular file")
        if before.st_size > maximum:
            raise SourceViewError("file_too_large", "source file exceeds the read limit")
        data = bytearray()
        while len(data) <= maximum:
            chunk = os.read(descriptor, min(64 * 1024, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(descriptor)
        if len(data) > maximum:
            raise SourceViewError("file_too_large", "source file exceeds the read limit")
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise SourceViewError("source_changed", "source file changed while it was read")
        return _decode_text(bytes(data)), len(data)

    def list_files(self, path: str = ".", *, max_entries: int = 200) -> dict[str, Any]:
        parts = _virtual_parts(path, allow_root=True)
        limit = _validate_limit(
            max_entries, name="max_entries", maximum=DEFAULT_MAX_LIST_ENTRIES
        )
        descriptor = self._open_parts(parts, directory=True)
        try:
            visible: list[dict[str, Any]] = []
            truncated = False
            scanned = 0
            # ``listdir + sort + slice`` materializes an attacker-sized
            # directory before applying the public bound.  Consume directory
            # entries lazily and stop after one extra visible result (or a
            # fixed amount of invisible noise) instead.
            with os.scandir(descriptor) as directory_entries:
                for directory_entry in directory_entries:
                    scanned += 1
                    if scanned > DEFAULT_MAX_LIST_SCAN_ENTRIES:
                        truncated = True
                        break
                    name = directory_entry.name
                    relative_parts = (*parts, name)
                    if _is_source_hidden_path(relative_parts):
                        continue
                    try:
                        info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        kind = "directory"
                    elif stat.S_ISREG(info.st_mode):
                        kind = "file"
                    elif stat.S_ISLNK(info.st_mode):
                        try:
                            target_fd = self._open_parts(
                                relative_parts, directory=None
                            )
                        except SourceViewError:
                            continue
                        try:
                            target_info = os.fstat(target_fd)
                        finally:
                            os.close(target_fd)
                        kind = "symlink"
                    else:
                        # Special files are rejected during Stage1 admission.
                        continue
                    relative = "/".join(relative_parts)
                    entry: dict[str, Any] = {
                        "path": relative,
                        "name": name,
                        "kind": kind,
                    }
                    if kind == "file":
                        entry["size"] = info.st_size
                    elif kind == "symlink":
                        entry["target_kind"] = (
                            "directory" if stat.S_ISDIR(target_info.st_mode) else "file"
                        )
                    visible.append(entry)
                    if len(visible) > limit:
                        truncated = True
                        break
            visible.sort(key=lambda entry: os.fsencode(entry["name"]))
            entries = visible[:limit]
            return {
                "path": "/".join(parts) or ".",
                "entries": entries,
                "returned": len(entries),
                "truncated": truncated,
            }
        finally:
            os.close(descriptor)

    def read_file(
        self,
        path: str,
        *,
        start_line: int = 1,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        parts = _virtual_parts(path, allow_root=False)
        if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
            raise SourceViewError("invalid_limit", "start_line must be a positive integer")
        line_limit = _validate_limit(
            max_lines, name="max_lines", maximum=DEFAULT_MAX_READ_LINES
        )
        descriptor = self._open_parts(parts, directory=False)
        try:
            text, byte_count = self._read_text_fd(descriptor, maximum=self.max_file_bytes)
        finally:
            os.close(descriptor)
        lines = text.splitlines(keepends=True)
        selected = lines[start_line - 1 : start_line - 1 + line_limit]
        rendered: list[str] = []
        used_chars = 0
        metadata_reserve = min(1_000, self.max_output_chars // 4)
        content_budget = max(1, self.max_output_chars - metadata_reserve)
        output_truncated = False
        for number, line in enumerate(selected, start=start_line):
            value = f"{number}: {line}"
            if used_chars + len(value) > content_budget:
                remaining = content_budget - used_chars
                if remaining > len(str(number)) + 3:
                    rendered.append(value[:remaining])
                output_truncated = True
                break
            rendered.append(value)
            used_chars += len(value)
        returned_lines = len(rendered)
        end_line = start_line + returned_lines - 1 if returned_lines else start_line - 1
        return {
            "path": "/".join(parts),
            "start_line": start_line,
            "end_line": end_line,
            "total_lines": len(lines),
            "bytes_read": byte_count,
            "content": "".join(rendered),
            "truncated": output_truncated or start_line - 1 + returned_lines < len(lines),
        }

    @staticmethod
    def _check_search_deadline(deadline: float) -> None:
        if time.monotonic() >= deadline:
            raise SourceViewError(
                "search_timeout", "source search exceeded its time limit"
            )

    def _iter_source_files(
        self,
        descriptor: int,
        prefix: tuple[str, ...],
        state: _SearchTraversalState,
    ) -> Iterator[tuple[tuple[str, ...], int]]:
        # Only the currently scanned directory owns an fd.  Pending work keeps
        # virtual paths and is reopened fd-relatively with O_NOFOLLOW, avoiding
        # an fd explosion on a wide tree while retaining the path boundary.
        stack: list[tuple[int | None, tuple[str, ...]]] = [
            (os.dup(descriptor), prefix)
        ]
        try:
            while stack:
                self._check_search_deadline(state.deadline)
                directory_fd, current = stack.pop()
                if directory_fd is None:
                    try:
                        directory_fd = self._open_parts(current, directory=True)
                    except SourceViewError as exc:
                        if exc.code in {
                            "path_unavailable",
                            "symlink_escape",
                            "symlink_loop",
                        }:
                            continue
                        raise
                state.directories_visited += 1
                try:
                    with os.scandir(directory_fd) as directory_entries:
                        for directory_entry in directory_entries:
                            self._check_search_deadline(state.deadline)
                            name = directory_entry.name
                            if _is_source_hidden_path(current + (name,)):
                                continue
                            try:
                                info = os.stat(
                                    name,
                                    dir_fd=directory_fd,
                                    follow_symlinks=False,
                                )
                            except OSError:
                                continue
                            relative = current + (name,)
                            if stat.S_ISDIR(info.st_mode):
                                if (
                                    state.directories_scheduled
                                    >= DEFAULT_MAX_SEARCH_DIRECTORIES
                                ):
                                    state.truncated = True
                                    continue
                                state.directories_scheduled += 1
                                stack.append((None, relative))
                            elif stat.S_ISREG(info.st_mode):
                                if state.files_visited >= DEFAULT_MAX_SEARCH_FILES:
                                    state.truncated = True
                                    return
                                # Count attempted regular files, including
                                # unreadable, binary, and oversized files, so
                                # those cannot bypass the traversal budget.
                                state.files_visited += 1
                                try:
                                    file_fd = os.open(
                                        name, _READ_FLAGS, dir_fd=directory_fd
                                    )
                                except OSError:
                                    continue
                                yield relative, file_fd
                finally:
                    os.close(directory_fd)
        finally:
            for directory_fd, _current in stack:
                if directory_fd is not None:
                    os.close(directory_fd)

    def search_source(
        self,
        pattern: str,
        path: str = ".",
        *,
        max_results: int = 50,
        context_lines: int = 2,
        timeout_seconds: float = DEFAULT_SEARCH_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        # Python's stdlib ``re`` has no per-match timeout.  Falling back to it
        # would turn the advertised bounded source tool into a regex DoS
        # primitive on a worker that happens to omit the optional dependency.
        if _timeout_regex is None:
            raise SourceViewError(
                "search_unavailable",
                "bounded source search is unavailable on this worker",
            )
        if not isinstance(pattern, str) or not pattern or len(pattern) > DEFAULT_MAX_PATTERN_CHARS:
            raise SourceViewError(
                "invalid_pattern",
                f"pattern must contain between 1 and {DEFAULT_MAX_PATTERN_CHARS} characters",
            )
        result_limit = _validate_limit(
            max_results, name="max_results", maximum=DEFAULT_MAX_SEARCH_RESULTS
        )
        if (
            isinstance(context_lines, bool)
            or not isinstance(context_lines, int)
            or not 0 <= context_lines <= DEFAULT_MAX_CONTEXT_LINES
        ):
            raise SourceViewError(
                "invalid_limit",
                f"context_lines must be between 0 and {DEFAULT_MAX_CONTEXT_LINES}",
            )
        if not isinstance(timeout_seconds, (int, float)) or not 0 < timeout_seconds <= 10:
            raise SourceViewError("invalid_limit", "timeout_seconds must be in (0, 10]")
        parts = _virtual_parts(path, allow_root=True)
        try:
            matcher = _timeout_regex.compile(pattern)
        except Exception as exc:
            raise SourceViewError(
                "invalid_pattern", "pattern is not a valid regular expression"
            ) from exc

        descriptor = self._open_parts(parts, directory=None)
        root_info = os.fstat(descriptor)
        direct_file = stat.S_ISREG(root_info.st_mode)
        deadline = time.monotonic() + float(timeout_seconds)
        traversal_state: _SearchTraversalState | None = None
        if direct_file:
            candidates: Iterator[tuple[tuple[str, ...], int]] = iter([(parts, descriptor)])
            close_root = False
        else:
            traversal_state = _SearchTraversalState(deadline=deadline)
            candidates = self._iter_source_files(descriptor, parts, traversal_state)
            close_root = True

        matches: list[dict[str, Any]] = []
        files_scanned = 0
        bytes_scanned = 0
        output_chars = 0
        truncated = False
        try:
            for relative, file_fd in candidates:
                try:
                    self._check_search_deadline(deadline)
                    try:
                        text, byte_count = self._read_text_fd(
                            file_fd, maximum=self.max_search_file_bytes
                        )
                    except SourceViewError as exc:
                        if not direct_file and exc.code in {"binary_file", "file_too_large"}:
                            continue
                        raise
                    files_scanned += 1
                    bytes_scanned += byte_count
                    if bytes_scanned > DEFAULT_MAX_SEARCH_BYTES:
                        truncated = True
                        break
                    lines = text.splitlines()
                    for index, line in enumerate(lines):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise SourceViewError(
                                "search_timeout", "source search exceeded its time limit"
                            )
                        try:
                            found = matcher.search(line, timeout=min(remaining, 0.05))
                        except TimeoutError as exc:
                            raise SourceViewError(
                                "search_timeout", "source search exceeded its time limit"
                            ) from exc
                        if not found:
                            continue
                        first = max(0, index - context_lines)
                        last = min(len(lines), index + context_lines + 1)
                        result = {
                            "path": "/".join(relative),
                            "line": index + 1,
                            "context_start_line": first + 1,
                            "context": [
                                {"line": number + 1, "text": lines[number]}
                                for number in range(first, last)
                            ],
                        }
                        rendered_size = len(
                            json.dumps(result, ensure_ascii=False, separators=(",", ":"))
                        )
                        metadata_reserve = min(1_000, self.max_output_chars // 4)
                        if output_chars + rendered_size > max(
                            1, self.max_output_chars - metadata_reserve
                        ):
                            truncated = True
                            break
                        matches.append(result)
                        output_chars += rendered_size
                        if len(matches) >= result_limit:
                            truncated = True
                            break
                    if truncated:
                        break
                finally:
                    os.close(file_fd)
        finally:
            close_candidates = getattr(candidates, "close", None)
            if callable(close_candidates):
                close_candidates()
            if close_root:
                os.close(descriptor)

        if traversal_state is not None and traversal_state.truncated:
            truncated = True

        return {
            "path": "/".join(parts) or ".",
            "pattern": pattern,
            "matches": matches,
            "returned": len(matches),
            "files_scanned": files_scanned,
            "bytes_scanned": bytes_scanned,
            "truncated": truncated,
        }

    # Short aliases make the storage layer convenient independently of the
    # eventual tool-schema names.
    def list(self, path: str = ".", *, max_entries: int = 200) -> dict[str, Any]:
        return self.list_files(path, max_entries=max_entries)

    def read(
        self, path: str, *, start_line: int = 1, max_lines: int = 200
    ) -> dict[str, Any]:
        return self.read_file(path, start_line=start_line, max_lines=max_lines)

    def search(
        self,
        pattern: str,
        path: str = ".",
        *,
        max_results: int = 50,
        context_lines: int = 2,
        timeout_seconds: float = DEFAULT_SEARCH_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        return self.search_source(
            pattern,
            path,
            max_results=max_results,
            context_lines=context_lines,
            timeout_seconds=timeout_seconds,
        )

    def close(self) -> None:
        if self._root_fd >= 0:
            os.close(self._root_fd)
            self._root_fd = -1

    def __enter__(self) -> SourceView:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


__all__ = [
    "DEFAULT_MAX_CONTEXT_LINES",
    "DEFAULT_MAX_BLOCKED_MOUNTS",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_IDENTITY_DEPTH",
    "DEFAULT_MAX_IDENTITY_FILE_BYTES",
    "DEFAULT_MAX_IDENTITY_MEMBERS",
    "DEFAULT_MAX_IDENTITY_TOTAL_FILE_BYTES",
    "DEFAULT_MAX_LIST_ENTRIES",
    "DEFAULT_MAX_OUTPUT_CHARS",
    "DEFAULT_MAX_READ_LINES",
    "DEFAULT_MAX_SEARCH_FILE_BYTES",
    "DEFAULT_MAX_SEARCH_DIRECTORIES",
    "DEFAULT_MAX_SEARCH_RESULTS",
    "DEFAULT_MAX_SYMLINK_EXPANSIONS",
    "EVALUATOR_PROVENANCE_MANIFESTS",
    "SourceView",
    "SourceViewError",
    "Stage1Identity",
    "Stage1Reference",
    "Stage1ReferenceError",
    "stage1_admission_policy",
]
