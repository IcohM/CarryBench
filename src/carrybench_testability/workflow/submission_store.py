"""A quota-bound, symlink-safe store for agent-authored Stage2 tests."""

from __future__ import annotations

import base64
import binascii
import copy
import fcntl
import hashlib
import json
import os
import shutil
import stat
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, Mapping


DEFAULT_MAX_MEMBERS = 2_048
DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 96 * 1024 * 1024
DEFAULT_MAX_OUTPUT_CHARS = 20_000
ABSENT_SHA256 = "absent"
SUBMISSION_SEAL_SCHEMA = "pb-testability-submission-seal-v1"
SUBMISSION_SNAPSHOT_SCHEMA = "pb-testability-submission-snapshot-v1"

_READ_FLAGS = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
_DIR_FLAGS = _READ_FLAGS | getattr(os, "O_DIRECTORY", 0)
_RESERVED_PREFIX = ".pb-testability-"


class SubmissionStoreError(RuntimeError):
    """A submission operation would violate the store protocol."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code

    def as_dict(self) -> dict[str, str]:
        return {"error_code": self.code, "message": str(self)}


class SubmissionConflictError(SubmissionStoreError):
    """A content-addressed compare-and-swap precondition did not hold."""


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_fd(descriptor: int) -> str:
    digest = hashlib.sha256()
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            return digest.hexdigest()
        digest.update(chunk)


def _safe_path(value: str) -> tuple[str, ...]:
    try:
        encoded_value = value.encode("utf-8", errors="strict") if isinstance(value, str) else b""
    except UnicodeEncodeError as exc:
        raise SubmissionStoreError(
            "invalid_path", "test path must be valid UTF-8"
        ) from exc
    if (
        not isinstance(value, str)
        or not value
        or len(encoded_value) > 4_096
        or "\x00" in value
        or "\\" in value
    ):
        raise SubmissionStoreError(
            "invalid_path", "test path must be a non-empty relative POSIX path"
        )
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path == PurePosixPath(".")
        or path.as_posix() != value
        or any(component in ("", ".", "..") for component in path.parts)
        or any(len(component.encode("utf-8")) > 255 for component in path.parts)
        or any(component.startswith(_RESERVED_PREFIX) for component in path.parts)
    ):
        raise SubmissionStoreError(
            "invalid_path", "test path must be a normalized relative POSIX path"
        )
    if value != "run_stage2_tests.sh" and path.parts[:1] != ("stage2_tests",):
        raise SubmissionStoreError(
            "path_not_allowed",
            "only run_stage2_tests.sh and files below stage2_tests are writable",
        )
    if path.parts == ("stage2_tests",):
        raise SubmissionStoreError("not_file", "stage2_tests is a managed directory")
    return path.parts


def _normalize_expected(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SubmissionStoreError(
            "invalid_expected_sha256", "expected_sha256 must be a SHA-256 or 'absent'"
        )
    normalized = value.casefold()
    if normalized == ABSENT_SHA256:
        return normalized
    if len(normalized) != 64 or any(
        character not in "0123456789abcdef" for character in normalized
    ):
        raise SubmissionStoreError(
            "invalid_expected_sha256", "expected_sha256 must be a SHA-256 or 'absent'"
        )
    return normalized


def _decode_content(content: str | bytes, encoding: str) -> bytes:
    if encoding == "utf-8":
        if not isinstance(content, str):
            raise SubmissionStoreError(
                "invalid_content", "utf-8 content must be a string"
            )
        try:
            return content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SubmissionStoreError(
                "invalid_content", "content is not valid UTF-8"
            ) from exc
    if encoding == "base64":
        if not isinstance(content, str):
            raise SubmissionStoreError(
                "invalid_content", "base64 content must be a string"
            )
        try:
            return base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SubmissionStoreError(
                "invalid_content", "content is not valid base64"
            ) from exc
    if encoding == "bytes" and isinstance(content, bytes):
        return content
    raise SubmissionStoreError(
        "invalid_encoding", "encoding must be 'utf-8', 'base64', or bytes with 'bytes'"
    )


class SubmissionStore:
    """Own and atomically seal the only files an agent may author."""

    def __init__(
        self,
        root: Path | str,
        *,
        max_members: int = DEFAULT_MAX_MEMBERS,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> None:
        for name, value in {
            "max_members": max_members,
            "max_file_bytes": max_file_bytes,
            "max_total_bytes": max_total_bytes,
            "max_output_chars": max_output_chars,
        }.items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if max_file_bytes > max_total_bytes:
            raise ValueError("max_file_bytes cannot exceed max_total_bytes")

        raw_root = Path(root).expanduser().absolute()
        raw_root.parent.mkdir(parents=True, exist_ok=True)
        try:
            info = raw_root.lstat()
        except FileNotFoundError:
            raw_root.mkdir(mode=0o700)
            info = raw_root.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise SubmissionStoreError(
                "unsafe_store_root", "submission store root must be a regular directory"
            )
        try:
            root_fd = os.open(raw_root, _DIR_FLAGS)
        except OSError as exc:
            raise SubmissionStoreError(
                "unsafe_store_root", "submission store root cannot be opened safely"
            ) from exc

        self._root = raw_root.resolve(strict=True)
        self._root_fd = root_fd
        self.max_members = max_members
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.max_output_chars = max_output_chars
        self._revision = 0
        self._seal: dict[str, Any] | None = None
        self._thread_lock = threading.RLock()
        try:
            self._ensure_test_root()
            self._scan()
        except BaseException:
            os.close(root_fd)
            self._root_fd = -1
            raise

    @property
    def root(self) -> Path:
        return self._root

    @property
    def revision(self) -> int:
        return self._revision

    @property
    def sealed(self) -> bool:
        return self._seal is not None

    @contextmanager
    def _locked(self) -> Iterator[None]:
        if self._root_fd < 0:
            raise SubmissionStoreError("closed", "submission store is closed")
        with self._thread_lock:
            fcntl.flock(self._root_fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(self._root_fd, fcntl.LOCK_UN)

    def _ensure_test_root(self) -> None:
        try:
            info = os.stat("stage2_tests", dir_fd=self._root_fd, follow_symlinks=False)
        except FileNotFoundError:
            os.mkdir("stage2_tests", mode=0o700, dir_fd=self._root_fd)
            os.fsync(self._root_fd)
            return
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise SubmissionStoreError(
                "unsafe_file_type", "stage2_tests must be a regular directory"
            )

    def _open_directory(self, parts: tuple[str, ...], *, create: bool = False) -> int:
        descriptor = os.dup(self._root_fd)
        created: list[tuple[int, str]] = []
        try:
            for component in parts:
                try:
                    new_descriptor = os.open(component, _DIR_FLAGS, dir_fd=descriptor)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(component, mode=0o700, dir_fd=descriptor)
                    created.append((os.dup(descriptor), component))
                    new_descriptor = os.open(component, _DIR_FLAGS, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = new_descriptor
            for parent_fd, _component in created:
                os.close(parent_fd)
            created.clear()
            return descriptor
        except OSError as exc:
            os.close(descriptor)
            for parent_fd, component in reversed(created):
                try:
                    os.rmdir(component, dir_fd=parent_fd)
                except OSError:
                    pass
                finally:
                    os.close(parent_fd)
            raise SubmissionStoreError(
                "unsafe_path", "test path cannot be traversed safely"
            ) from exc
        finally:
            if not create:
                for parent_fd, _component in created:
                    os.close(parent_fd)

    def _read_regular(self, parent_fd: int, name: str) -> tuple[os.stat_result, str, bytes]:
        try:
            descriptor = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise SubmissionStoreError(
                "path_unavailable", "test file is unavailable"
            ) from exc
        except OSError as exc:
            raise SubmissionStoreError(
                "unsafe_file_type", "test file cannot be opened safely"
            ) from exc
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise SubmissionStoreError(
                    "unsafe_file_type", "test files must be private regular files"
                )
            if before.st_size > self.max_file_bytes:
                raise SubmissionStoreError(
                    "file_too_large", "test file exceeds the per-file limit"
                )
            data = bytearray()
            while len(data) <= self.max_file_bytes:
                chunk = os.read(
                    descriptor, min(64 * 1024, self.max_file_bytes + 1 - len(data))
                )
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(descriptor)
            if len(data) > self.max_file_bytes:
                raise SubmissionStoreError(
                    "file_too_large", "test file exceeds the per-file limit"
                )
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise SubmissionStoreError(
                    "store_changed", "test file changed while it was inspected"
                )
            value = bytes(data)
            return after, _sha256_bytes(value), value
        finally:
            os.close(descriptor)

    def _scan(self) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        files: dict[str, dict[str, Any]] = {}
        member_count = 0
        total_bytes = 0
        stack: list[tuple[int, tuple[str, ...]]] = [(os.dup(self._root_fd), ())]
        try:
            while stack:
                directory_fd, prefix = stack.pop()
                try:
                    for name in sorted(os.listdir(directory_fd), key=os.fsencode, reverse=True):
                        try:
                            name.encode("utf-8", errors="strict")
                        except UnicodeEncodeError as exc:
                            raise SubmissionStoreError(
                                "invalid_path",
                                "submission store contains a non-UTF-8 path",
                            ) from exc
                        relative_parts = prefix + (name,)
                        relative = "/".join(relative_parts)
                        try:
                            info = os.stat(
                                name, dir_fd=directory_fd, follow_symlinks=False
                            )
                        except OSError as exc:
                            raise SubmissionStoreError(
                                "store_changed", "submission store changed during inspection"
                            ) from exc
                        member_count += 1
                        allowed = (
                            relative == "run_stage2_tests.sh"
                            or relative == "stage2_tests"
                            or relative.startswith("stage2_tests/")
                        ) and not any(
                            component.startswith(_RESERVED_PREFIX)
                            for component in relative_parts
                        )
                        if not allowed:
                            raise SubmissionStoreError(
                                "path_not_allowed", "submission store contains a disallowed path"
                            )
                        if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                            try:
                                child_fd = os.open(name, _DIR_FLAGS, dir_fd=directory_fd)
                            except OSError as exc:
                                raise SubmissionStoreError(
                                    "unsafe_file_type",
                                    "test directory cannot be opened safely",
                                ) from exc
                            entries.append({"path": relative, "kind": "directory"})
                            stack.append((child_fd, relative_parts))
                            continue
                        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                            raise SubmissionStoreError(
                                "unsafe_file_type",
                                "submission store contains a symlink or special file",
                            )
                        opened, digest, data = self._read_regular(directory_fd, name)
                        total_bytes += len(data)
                        entry = {
                            "path": relative,
                            "kind": "file",
                            "size": len(data),
                            "sha256": digest,
                            "executable": bool(stat.S_IMODE(opened.st_mode) & 0o111),
                        }
                        entries.append(entry)
                        files[relative] = entry
                finally:
                    os.close(directory_fd)
        finally:
            for descriptor, _prefix in stack:
                os.close(descriptor)
        entries.sort(key=lambda entry: str(entry["path"]))
        if member_count > self.max_members:
            raise SubmissionStoreError(
                "member_limit", "submission store exceeds its member limit"
            )
        if total_bytes > self.max_total_bytes:
            raise SubmissionStoreError(
                "total_bytes_limit", "submission store exceeds its total byte limit"
            )
        return {
            "entries": entries,
            "files": files,
            "member_count": member_count,
            "file_count": len(files),
            "total_bytes": total_bytes,
        }

    def _check_cas(self, expected: str | None, current: str | None) -> None:
        if expected is None:
            return
        actual = current if current is not None else ABSENT_SHA256
        if expected != actual:
            raise SubmissionConflictError(
                "sha256_conflict", "test file changed since the expected version"
            )

    def _require_authoring(self) -> None:
        if self._seal is not None:
            raise SubmissionStoreError("sealed", "submission has already been sealed")

    def write_file(
        self,
        path: str,
        content: str | bytes,
        *,
        encoding: str = "utf-8",
        expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        parts = _safe_path(path)
        data = _decode_content(content, encoding)
        expected = _normalize_expected(expected_sha256)
        if len(data) > self.max_file_bytes:
            raise SubmissionStoreError(
                "file_too_large", "test file exceeds the per-file limit"
            )

        with self._locked():
            self._require_authoring()
            snapshot = self._scan()
            current = snapshot["files"].get(path)
            current_sha = str(current["sha256"]) if current else None
            self._check_cas(expected, current_sha)
            new_sha = _sha256_bytes(data)
            if current_sha == new_sha:
                return {
                    "path": path,
                    "sha256": new_sha,
                    "size": len(data),
                    "revision": self._revision,
                    "changed": False,
                }

            known_paths = {str(entry["path"]) for entry in snapshot["entries"]}
            prefixes = ["/".join(parts[:index]) for index in range(1, len(parts))]
            new_directories = sum(prefix not in known_paths for prefix in prefixes)
            new_file = 0 if current else 1
            prospective_members = snapshot["member_count"] + new_directories + new_file
            prospective_bytes = (
                snapshot["total_bytes"]
                - (int(current["size"]) if current else 0)
                + len(data)
            )
            if prospective_members > self.max_members:
                raise SubmissionStoreError(
                    "member_limit", "write would exceed the submission member limit"
                )
            if prospective_bytes > self.max_total_bytes:
                raise SubmissionStoreError(
                    "total_bytes_limit", "write would exceed the submission byte limit"
                )

            parent_fd = self._open_directory(parts[:-1], create=True)
            temporary_name = f"{_RESERVED_PREFIX}{uuid.uuid4().hex}.tmp"
            temporary_created = False
            try:
                try:
                    existing = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    existing = None
                if existing is not None and (
                    not stat.S_ISREG(existing.st_mode) or stat.S_ISLNK(existing.st_mode)
                ):
                    raise SubmissionStoreError(
                        "unsafe_file_type", "test destination is not a regular file"
                    )
                descriptor = os.open(
                    temporary_name,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                    dir_fd=parent_fd,
                )
                temporary_created = True
                try:
                    view = memoryview(data)
                    while view:
                        written = os.write(descriptor, view)
                        view = view[written:]
                    os.fchmod(
                        descriptor, 0o755 if path == "run_stage2_tests.sh" else 0o644
                    )
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                os.replace(
                    temporary_name,
                    parts[-1],
                    src_dir_fd=parent_fd,
                    dst_dir_fd=parent_fd,
                )
                temporary_created = False
                os.fsync(parent_fd)
            finally:
                if temporary_created:
                    try:
                        os.unlink(temporary_name, dir_fd=parent_fd)
                    except OSError:
                        pass
                os.close(parent_fd)

            self._revision += 1
            return {
                "path": path,
                "sha256": new_sha,
                "size": len(data),
                "revision": self._revision,
                "changed": True,
            }

    def delete_file(
        self, path: str, *, expected_sha256: str | None = None
    ) -> dict[str, Any]:
        parts = _safe_path(path)
        expected = _normalize_expected(expected_sha256)
        with self._locked():
            self._require_authoring()
            snapshot = self._scan()
            current = snapshot["files"].get(path)
            current_sha = str(current["sha256"]) if current else None
            self._check_cas(expected, current_sha)
            if current is None:
                return {"path": path, "revision": self._revision, "changed": False}
            parent_fd = self._open_directory(parts[:-1])
            try:
                info = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                    raise SubmissionStoreError(
                        "unsafe_file_type", "test destination is not a regular file"
                    )
                os.unlink(parts[-1], dir_fd=parent_fd)
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
            self._prune_empty_directories(parts[:-1])
            self._revision += 1
            return {"path": path, "revision": self._revision, "changed": True}

    def _prune_empty_directories(self, parent_parts: tuple[str, ...]) -> None:
        for depth in range(len(parent_parts), 1, -1):
            prefix = parent_parts[:depth]
            grandparent_fd = self._open_directory(prefix[:-1])
            try:
                try:
                    os.rmdir(prefix[-1], dir_fd=grandparent_fd)
                    os.fsync(grandparent_fd)
                except OSError:
                    break
            finally:
                os.close(grandparent_fd)

    def list_files(self) -> dict[str, Any]:
        with self._locked():
            snapshot = self._scan()
            return {
                "revision": self._revision,
                "sealed": self.sealed,
                "entries": snapshot["entries"],
                "member_count": snapshot["member_count"],
                "file_count": snapshot["file_count"],
                "total_bytes": snapshot["total_bytes"],
            }

    def read_file(
        self,
        path: str,
        *,
        start_line: int = 1,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        parts = _safe_path(path)
        if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
            raise SubmissionStoreError(
                "invalid_limit", "start_line must be a positive integer"
            )
        if (
            isinstance(max_lines, bool)
            or not isinstance(max_lines, int)
            or not 1 <= max_lines <= 1_000
        ):
            raise SubmissionStoreError(
                "invalid_limit", "max_lines must be between 1 and 1000"
            )
        with self._locked():
            parent_fd = self._open_directory(parts[:-1])
            try:
                _info, digest, data = self._read_regular(parent_fd, parts[-1])
            except FileNotFoundError as exc:
                raise SubmissionStoreError("path_unavailable", "test file is unavailable") from exc
            finally:
                os.close(parent_fd)
        if b"\x00" in data:
            raise SubmissionStoreError("binary_file", "only UTF-8 test files can be read")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SubmissionStoreError(
                "binary_file", "only UTF-8 test files can be read"
            ) from exc
        lines = text.splitlines(keepends=True)
        selected = lines[start_line - 1 : start_line - 1 + max_lines]
        rendered: list[str] = []
        metadata_reserve = min(1_000, self.max_output_chars // 4)
        budget = max(1, self.max_output_chars - metadata_reserve)
        used = 0
        output_truncated = False
        for number, line in enumerate(selected, start=start_line):
            value = f"{number}: {line}"
            if used + len(value) > budget:
                remaining = budget - used
                if remaining > len(str(number)) + 3:
                    rendered.append(value[:remaining])
                output_truncated = True
                break
            rendered.append(value)
            used += len(value)
        returned = len(rendered)
        return {
            "path": path,
            "sha256": digest,
            "start_line": start_line,
            "end_line": start_line + returned - 1 if returned else start_line - 1,
            "total_lines": len(lines),
            "content": "".join(rendered),
            "truncated": output_truncated or start_line - 1 + returned < len(lines),
            "revision": self._revision,
        }

    def seal(self, *, expected_revision: int | None = None) -> dict[str, Any]:
        with self._locked():
            self._check_revision(expected_revision)
            if self._seal is not None:
                self._verify_seal()
                return copy.deepcopy(self._seal)
            snapshot = self._scan()
            entrypoint = snapshot["files"].get("run_stage2_tests.sh")
            if entrypoint is None or not entrypoint.get("executable"):
                raise SubmissionStoreError(
                    "missing_entrypoint",
                    "run_stage2_tests.sh must exist and be executable before submission",
                )
            content_entries = [
                {
                    "path": entry["path"],
                    "size": entry["size"],
                    "sha256": entry["sha256"],
                }
                for entry in snapshot["entries"]
                if entry["kind"] == "file"
            ]
            canonical = json.dumps(
                content_entries, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            self._seal = {
                "schema_version": SUBMISSION_SEAL_SCHEMA,
                "revision": self._revision,
                "entrypoint": "run_stage2_tests.sh",
                "test_root": "stage2_tests",
                "member_count": snapshot["member_count"],
                "file_count": snapshot["file_count"],
                "total_bytes": snapshot["total_bytes"],
                "max_members": self.max_members,
                "max_file_bytes": self.max_file_bytes,
                "max_total_bytes": self.max_total_bytes,
                "tree_sha256": _sha256_bytes(canonical),
                "entries": content_entries,
                "agent_result_included": False,
            }
            return copy.deepcopy(self._seal)

    def _check_revision(self, expected_revision: int | None) -> None:
        if expected_revision is not None and (
            isinstance(expected_revision, bool)
            or not isinstance(expected_revision, int)
            or expected_revision != self._revision
        ):
            raise SubmissionConflictError(
                "revision_conflict", "submission revision differs from the expected revision"
            )

    def _require_entrypoint(self, snapshot: Mapping[str, Any]) -> None:
        entrypoint = snapshot["files"].get("run_stage2_tests.sh")
        if entrypoint is None or not entrypoint.get("executable"):
            raise SubmissionStoreError(
                "missing_entrypoint",
                "run_stage2_tests.sh must exist and be executable before export",
            )

    def _snapshot_manifest(
        self, snapshot: Mapping[str, Any], *, schema_version: str
    ) -> dict[str, Any]:
        content_entries = [
            {
                "path": entry["path"],
                "size": entry["size"],
                "sha256": entry["sha256"],
            }
            for entry in snapshot["entries"]
            if entry["kind"] == "file"
        ]
        canonical = json.dumps(
            content_entries, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return {
            "schema_version": schema_version,
            "revision": self._revision,
            "entrypoint": "run_stage2_tests.sh",
            "test_root": "stage2_tests",
            "member_count": snapshot["member_count"],
            "file_count": snapshot["file_count"],
            "total_bytes": snapshot["total_bytes"],
            "max_members": self.max_members,
            "max_file_bytes": self.max_file_bytes,
            "max_total_bytes": self.max_total_bytes,
            "tree_sha256": _sha256_bytes(canonical),
            "entries": content_entries,
            "agent_result_included": False,
        }

    def _verify_seal(self) -> dict[str, Any]:
        if self._seal is None:
            raise SubmissionStoreError("not_sealed", "submission must be sealed before export")
        snapshot = self._scan()
        current_entries = [
            {
                "path": entry["path"],
                "size": entry["size"],
                "sha256": entry["sha256"],
            }
            for entry in snapshot["entries"]
            if entry["kind"] == "file"
        ]
        canonical = json.dumps(
            current_entries, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        if (
            current_entries != self._seal["entries"]
            or snapshot["member_count"] != self._seal["member_count"]
            or snapshot["total_bytes"] != self._seal["total_bytes"]
            or _sha256_bytes(canonical) != self._seal["tree_sha256"]
        ):
            raise SubmissionStoreError(
                "sealed_content_changed", "sealed submission changed before export"
            )
        return snapshot

    def _resolve_export_target(self, destination: Path | str) -> Path:
        target = Path(destination).expanduser().absolute()
        if target.exists() or target.is_symlink():
            raise FileExistsError("refusing to replace an existing submission export")
        target.parent.mkdir(parents=True, exist_ok=True)
        resolved_parent = target.parent.resolve(strict=True)
        resolved_target = resolved_parent / target.name
        if resolved_target == self._root or resolved_target.is_relative_to(self._root):
            raise SubmissionStoreError(
                "invalid_export", "submission export must be outside the authoring store"
            )
        return resolved_target

    def _export_tree(self, snapshot: Mapping[str, Any], resolved_target: Path) -> None:
        resolved_parent = resolved_target.parent
        temporary = resolved_parent / f"{_RESERVED_PREFIX}{uuid.uuid4().hex}.tmp"
        temporary.mkdir(mode=0o700)
        try:
            directories = [
                str(entry["path"])
                for entry in snapshot["entries"]
                if entry["kind"] == "directory"
            ]
            for relative in sorted(
                directories, key=lambda value: len(PurePosixPath(value).parts)
            ):
                (temporary / relative).mkdir(mode=0o700, parents=True, exist_ok=True)
            for entry in snapshot["entries"]:
                if entry["kind"] != "file":
                    continue
                relative = str(entry["path"])
                parts = PurePosixPath(relative).parts
                parent_fd = self._open_directory(parts[:-1])
                try:
                    _info, digest, data = self._read_regular(parent_fd, parts[-1])
                finally:
                    os.close(parent_fd)
                if digest != entry["sha256"] or len(data) != entry["size"]:
                    raise SubmissionStoreError(
                        "store_changed", "submission changed during snapshot export"
                    )
                output = temporary / relative
                output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor = os.open(
                    output,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                )
                try:
                    view = memoryview(data)
                    while view:
                        written = os.write(descriptor, view)
                        view = view[written:]
                    os.fchmod(
                        descriptor,
                        0o555 if relative == "run_stage2_tests.sh" else 0o444,
                    )
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            for directory in sorted(
                [path for path in temporary.rglob("*") if path.is_dir()],
                key=lambda path: len(path.parts),
                reverse=True,
            ):
                directory.chmod(0o555)
            temporary.chmod(0o555)
            temporary.replace(resolved_target)
            parent_fd = os.open(resolved_parent, _DIR_FLAGS)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        finally:
            if temporary.exists():
                for path in sorted(
                    temporary.rglob("*"), key=lambda value: len(value.parts), reverse=True
                ):
                    try:
                        path.chmod(0o700 if path.is_dir() else 0o600)
                    except OSError:
                        pass
                try:
                    temporary.chmod(0o700)
                except OSError:
                    pass
                shutil.rmtree(temporary, ignore_errors=True)

    def export_snapshot(
        self,
        destination: Path | str,
        *,
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        """Export the current revision for ``run_harness`` without sealing it."""

        resolved_target = self._resolve_export_target(destination)
        with self._locked():
            self._require_authoring()
            self._check_revision(expected_revision)
            snapshot = self._scan()
            self._require_entrypoint(snapshot)
            manifest = self._snapshot_manifest(
                snapshot, schema_version=SUBMISSION_SNAPSHOT_SCHEMA
            )
            self._export_tree(snapshot, resolved_target)
            manifest["export_path"] = str(resolved_target)
            return manifest

    def export(self, destination: Path | str) -> dict[str, Any]:
        """Atomically export a sealed, read-only replay-compatible harness."""

        resolved_target = self._resolve_export_target(destination)
        with self._locked():
            snapshot = self._verify_seal()
            self._export_tree(snapshot, resolved_target)
            result = copy.deepcopy(self._seal or {})
            result["export_path"] = str(resolved_target)
            return result

    def close(self) -> None:
        with self._thread_lock:
            if self._root_fd >= 0:
                os.close(self._root_fd)
                self._root_fd = -1

    def __enter__(self) -> SubmissionStore:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


__all__ = [
    "ABSENT_SHA256",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_MEMBERS",
    "DEFAULT_MAX_TOTAL_BYTES",
    "SUBMISSION_SEAL_SCHEMA",
    "SUBMISSION_SNAPSHOT_SCHEMA",
    "SubmissionConflictError",
    "SubmissionStore",
    "SubmissionStoreError",
]
