#!/usr/bin/env python3
"""Materialize or inspect the fixed direct-probe fixture tree.

This helper is invoked by ``AttemptRuntime`` with a fixed command.  It never
accepts an executable path and only mutates ``/tmp/pb-probe`` inside the
attempt-scoped scratch volume.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path, PurePosixPath
from typing import Any


FIXTURE_ROOT = Path("/tmp/pb-probe")
MAX_MEMBERS = 256
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
RUNNER_UID = 1000
RUNNER_GID = 65532
CONTROL_UID = 0
CONTROL_GID = 0


def _parts(value: Any, *, label: str) -> tuple[str, ...]:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise ValueError(f"{label} must be a non-empty relative POSIX path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path == PurePosixPath(".")
        or path.as_posix() != value
        or any(part in ("", ".", "..") for part in path.parts)
    ):
        raise ValueError(f"{label} must be a normalized relative POSIX path")
    return path.parts


def _decode_file(value: Any) -> tuple[tuple[str, ...], bytes]:
    if not isinstance(value, dict) or set(value) - {"path", "content", "encoding"}:
        raise ValueError("fixture files must contain path, content, and optional encoding")
    if "path" not in value or "content" not in value:
        raise ValueError("fixture file is missing path or content")
    parts = _parts(value["path"], label="fixture file path")
    encoding = value.get("encoding", "utf-8")
    content = value["content"]
    if not isinstance(content, str):
        raise ValueError("fixture file content must be a string")
    if encoding == "utf-8":
        data = content.encode("utf-8")
    elif encoding == "base64":
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("fixture file content is invalid base64") from exc
    else:
        raise ValueError("fixture file encoding must be utf-8 or base64")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("fixture file exceeds the byte limit")
    return parts, data


def _link_target(parent: tuple[str, ...], value: Any) -> str:
    if not isinstance(value, str) or not value or value.startswith("/") or "\x00" in value:
        raise ValueError("fixture symlink target must be relative")
    current = list(parent)
    for part in PurePosixPath(value).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not current:
                raise ValueError("fixture symlink target escapes the fixture root")
            current.pop()
        else:
            current.append(part)
    return value


def _clear_root() -> None:
    try:
        info = FIXTURE_ROOT.lstat()
    except FileNotFoundError:
        FIXTURE_ROOT.mkdir(mode=0o755, parents=True)
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("fixed fixture root is not a real directory")
    os.chown(FIXTURE_ROOT, CONTROL_UID, CONTROL_GID, follow_symlinks=False)
    for child in FIXTURE_ROOT.iterdir():
        child_info = child.lstat()
        if stat.S_ISDIR(child_info.st_mode) and not stat.S_ISLNK(child_info.st_mode):
            shutil.rmtree(child)
        else:
            child.unlink()


def _finalize_for_runner() -> None:
    """Leave a private peer-owned tree for the broker's per-call lease."""

    paths = [FIXTURE_ROOT, *FIXTURE_ROOT.rglob("*")]
    for path in sorted(paths, key=lambda item: len(item.parts), reverse=True):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            path.chmod(0o700 if path == FIXTURE_ROOT else 0o755)
        elif stat.S_ISREG(info.st_mode):
            path.chmod(0o644)
        elif not stat.S_ISLNK(info.st_mode):
            raise ValueError("fixture contains a special file")
        os.chown(path, RUNNER_UID, RUNNER_GID, follow_symlinks=False)


def materialize(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - {"directories", "files", "symlinks"}:
        raise ValueError("fixture must contain only directories, files, and symlinks")
    directories = value.get("directories", [])
    files = value.get("files", [])
    symlinks = value.get("symlinks", [])
    if not all(isinstance(items, list) for items in (directories, files, symlinks)):
        raise ValueError("fixture members must be arrays")
    if len(directories) + len(files) + len(symlinks) > MAX_MEMBERS:
        raise ValueError("fixture exceeds the member limit")

    decoded_files = [_decode_file(item) for item in files]
    if sum(len(data) for _parts_value, data in decoded_files) > MAX_TOTAL_BYTES:
        raise ValueError("fixture exceeds the total byte limit")
    directory_parts = [_parts(item, label="fixture directory") for item in directories]
    decoded_links: list[tuple[tuple[str, ...], str]] = []
    for item in symlinks:
        if not isinstance(item, dict) or set(item) != {"path", "target"}:
            raise ValueError("fixture symlinks require exactly path and target")
        path_parts = _parts(item["path"], label="fixture symlink path")
        decoded_links.append((path_parts, _link_target(path_parts[:-1], item["target"])))

    destinations = [
        "/".join(parts)
        for parts in [*directory_parts, *(parts for parts, _data in decoded_files), *(parts for parts, _target in decoded_links)]
    ]
    if len(destinations) != len(set(destinations)):
        raise ValueError("fixture contains duplicate destinations")

    _clear_root()
    for parts in sorted(directory_parts, key=len):
        (FIXTURE_ROOT.joinpath(*parts)).mkdir(mode=0o755, parents=True, exist_ok=False)
    for parts, data in decoded_files:
        path = FIXTURE_ROOT.joinpath(*parts)
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o644,
        )
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(descriptor, view) :]
        finally:
            os.close(descriptor)
    for parts, target in decoded_links:
        path = FIXTURE_ROOT.joinpath(*parts)
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.symlink_to(target)
    _finalize_for_runner()
    return snapshot()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot() -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    if not FIXTURE_ROOT.is_dir() or FIXTURE_ROOT.is_symlink():
        raise ValueError("fixed fixture root is unavailable")
    for path in sorted(FIXTURE_ROOT.rglob("*"), key=lambda item: item.relative_to(FIXTURE_ROOT).as_posix()):
        relative = path.relative_to(FIXTURE_ROOT).as_posix()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            entries.append({"path": relative, "kind": "symlink", "target": os.readlink(path)})
        elif stat.S_ISDIR(info.st_mode):
            entries.append({"path": relative, "kind": "directory"})
        elif stat.S_ISREG(info.st_mode):
            entries.append(
                {
                    "path": relative,
                    "kind": "file",
                    "size": info.st_size,
                    "sha256": _sha256(path),
                }
            )
        else:
            raise ValueError("fixture contains a special file")
    return {"root": "/tmp/pb-probe", "entries": entries}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("materialize", "snapshot"))
    args = parser.parse_args(argv)
    try:
        if os.getuid() != CONTROL_UID or os.getgid() != CONTROL_GID:
            raise ValueError("fixture helper must run as the fixed control UID 0:0")
        if args.operation == "materialize":
            value = json.load(sys.stdin)
            result = materialize(value)
        else:
            result = snapshot()
        json.dump(result, sys.stdout, sort_keys=True, ensure_ascii=False)
        sys.stdout.write("\n")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"PB_FIXTURE_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
