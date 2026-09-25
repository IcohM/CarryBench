"""Protocol-neutral sealing for one Stage2-authored test harness.

The current coverage workflow needs immutable test files, but it does not need
the deprecated replay observer, private inputs, result schema, or correctness
comparison.  Keeping sealing here prevents those legacy modules from entering
the active import graph.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


SEAL_SCHEMA = "pb-testability-harness-seal-v1"
DEFAULT_MAX_HARNESS_FILES = 2_048
DEFAULT_MAX_HARNESS_BYTES = 64 * 1024 * 1024


class HarnessSealError(RuntimeError):
    """The submitted Stage2 harness cannot be sealed safely."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _atomic_write(path: Path, value: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _atomic_write_json(path: Path, value: Mapping[str, Any]) -> None:
    rendered = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _atomic_write(path, rendered.encode("utf-8"))


def _source_entries(
    root: Path, relative_root: str
) -> tuple[list[dict[str, Any]], int, int]:
    """Inspect a tree without following links and allow regular files only."""

    entries: list[dict[str, Any]] = []
    file_count = 0
    total_bytes = 0
    stack: list[tuple[Path, str]] = [(root, relative_root)]
    while stack:
        current, relative = stack.pop()
        try:
            info = current.lstat()
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISLNK(info.st_mode):
                raise HarnessSealError(f"harness path is a symlink: {relative}")
            if stat.S_ISDIR(info.st_mode):
                entries.append({"path": relative, "kind": "directory", "mode": mode})
                children = sorted(
                    current.iterdir(), key=lambda path: path.name, reverse=True
                )
                for child in children:
                    stack.append((child, f"{relative}/{child.name}"))
                continue
            if not stat.S_ISREG(info.st_mode):
                raise HarnessSealError(
                    f"harness path is not a regular file: {relative}"
                )
            digest = _sha256_file(current)
        except OSError as exc:
            raise HarnessSealError(
                f"harness path cannot be read safely: {relative}: {exc}"
            ) from exc
        file_count += 1
        total_bytes += info.st_size
        entries.append(
            {
                "path": relative,
                "kind": "file",
                "mode": mode,
                "size": info.st_size,
                "sha256": digest,
            }
        )
    entries.sort(key=lambda entry: str(entry["path"]))
    return entries, file_count, total_bytes


def _sealed_entries(root: Path) -> tuple[list[dict[str, Any]], int, int]:
    script_entries, script_count, script_bytes = _source_entries(
        root / "run_stage2_tests.sh", "run_stage2_tests.sh"
    )
    test_entries, test_count, test_bytes = _source_entries(
        root / "stage2_tests", "stage2_tests"
    )
    entries = sorted(
        script_entries + test_entries, key=lambda entry: str(entry["path"])
    )
    return entries, script_count + test_count, script_bytes + test_bytes


def _tree_sha256(entries: list[dict[str, Any]]) -> str:
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    return _sha256_bytes(canonical.encode("utf-8"))


def _readonly_mode(path: Path, *, force_executable: bool = False) -> int:
    mode = stat.S_IMODE(path.stat().st_mode)
    executable = mode & 0o111
    if force_executable:
        executable |= 0o111
    return 0o444 | executable


def _make_seal_readonly(root: Path) -> None:
    files: list[Path] = []
    directories: list[Path] = []
    for path in root.rglob("*"):
        info = path.lstat()
        if stat.S_ISREG(info.st_mode):
            files.append(path)
        elif stat.S_ISDIR(info.st_mode):
            directories.append(path)
        else:
            raise HarnessSealError(
                f"sealed harness contains an unsupported path: {path.relative_to(root)}"
            )
    for path in files:
        path.chmod(
            _readonly_mode(
                path,
                force_executable=(
                    path.relative_to(root).as_posix() == "run_stage2_tests.sh"
                ),
            )
        )
    for path in sorted(directories, key=lambda value: len(value.parts), reverse=True):
        path.chmod(0o555)
    root.chmod(0o555)


def seal_harness(
    output_workspace: Path | str,
    seal_dir: Path | str,
    *,
    max_files: int = DEFAULT_MAX_HARNESS_FILES,
    max_bytes: int = DEFAULT_MAX_HARNESS_BYTES,
) -> dict[str, Any]:
    """Copy only the submitted entrypoint/tests into an immutable seal."""

    source = Path(output_workspace).expanduser().resolve()
    destination = Path(seal_dir).expanduser().resolve()
    if max_files < 1 or max_bytes < 1:
        raise ValueError("harness limits must be positive")
    if not source.is_dir():
        raise HarnessSealError(f"Stage2 output workspace does not exist: {source}")
    if destination.exists():
        raise FileExistsError(f"refusing to replace harness seal: {destination}")
    if destination == source or destination.is_relative_to(source):
        raise HarnessSealError(
            "harness seal must be outside the Stage2 output workspace"
        )

    script = source / "run_stage2_tests.sh"
    tests = source / "stage2_tests"
    if script.is_symlink() or not script.is_file():
        raise HarnessSealError("run_stage2_tests.sh must be a regular file")
    if not (script.stat().st_mode & 0o111):
        raise HarnessSealError("run_stage2_tests.sh must be executable")
    if tests.is_symlink() or not tests.is_dir():
        raise HarnessSealError("stage2_tests must be a regular directory")

    source_entries, file_count, total_bytes = _sealed_entries(source)
    if file_count > max_files:
        raise HarnessSealError(
            f"harness has {file_count} files; limit is {max_files}"
        )
    if total_bytes > max_bytes:
        raise HarnessSealError(
            f"harness has {total_bytes} bytes; limit is {max_bytes}"
        )

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.parent / f".{destination.name}.{uuid.uuid4().hex}.tmp"
    temporary.mkdir(mode=0o700)
    try:
        shutil.copy2(
            script, temporary / "run_stage2_tests.sh", follow_symlinks=False
        )
        shutil.copytree(tests, temporary / "stage2_tests", symlinks=False)
        _make_seal_readonly(temporary)

        sealed_entries, sealed_count, sealed_bytes = _sealed_entries(temporary)
        if sealed_count != file_count or sealed_bytes != total_bytes:
            raise HarnessSealError("sealed harness size changed while copying")
        source_content = {
            (entry["path"], entry.get("size"), entry.get("sha256"))
            for entry in source_entries
            if entry["kind"] == "file"
        }
        sealed_content = {
            (entry["path"], entry.get("size"), entry.get("sha256"))
            for entry in sealed_entries
            if entry["kind"] == "file"
        }
        if source_content != sealed_content:
            raise HarnessSealError("sealed harness bytes differ from the submission")

        manifest: dict[str, Any] = {
            "schema_version": SEAL_SCHEMA,
            "created_at": _utc_now(),
            "source_workspace": str(source),
            "seal_dir": str(destination),
            "entrypoint": "run_stage2_tests.sh",
            "test_root": "stage2_tests",
            "file_count": sealed_count,
            "total_bytes": sealed_bytes,
            "max_files": max_files,
            "max_bytes": max_bytes,
            "tree_sha256": _tree_sha256(sealed_entries),
            "entries": sealed_entries,
            "agent_result_included": False,
        }
        temporary.chmod(0o755)
        _atomic_write_json(temporary / "seal_manifest.json", manifest)
        _make_seal_readonly(temporary)
        temporary.replace(destination)
    finally:
        if temporary.exists():
            for path in sorted(
                temporary.rglob("*"), key=lambda value: len(value.parts), reverse=True
            ):
                try:
                    if path.is_dir() and not path.is_symlink():
                        path.chmod(0o700)
                    elif not path.is_symlink():
                        path.chmod(0o600)
                except OSError:
                    pass
            try:
                temporary.chmod(0o700)
            except OSError:
                pass
            shutil.rmtree(temporary, ignore_errors=True)

    result = verify_sealed_harness(destination)
    result["manifest_path"] = str(destination / "seal_manifest.json")
    result["manifest_sha256"] = _sha256_file(
        destination / "seal_manifest.json"
    )
    return result


def verify_sealed_harness(seal_dir: Path | str) -> dict[str, Any]:
    """Fail closed if a previously sealed harness changed on disk."""

    root = Path(seal_dir).expanduser().resolve()
    manifest_path = root / "seal_manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HarnessSealError(f"invalid harness seal manifest: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != SEAL_SCHEMA:
        raise HarnessSealError("unsupported harness seal manifest")
    entries, file_count, total_bytes = _sealed_entries(root)
    if any(int(entry["mode"]) & 0o222 for entry in entries):
        raise HarnessSealError("sealed harness contains a writable path")
    if stat.S_IMODE(root.stat().st_mode) & 0o222:
        raise HarnessSealError("sealed harness root is writable")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise HarnessSealError("seal_manifest.json must be a regular file")
    if stat.S_IMODE(manifest_path.stat().st_mode) & 0o222:
        raise HarnessSealError("seal_manifest.json is writable")
    expected = {
        "file_count": file_count,
        "total_bytes": total_bytes,
        "tree_sha256": _tree_sha256(entries),
        "entries": entries,
    }
    for field, value in expected.items():
        if manifest.get(field) != value:
            raise HarnessSealError(
                f"sealed harness {field} differs from its manifest"
            )
    return dict(manifest)


__all__ = [
    "DEFAULT_MAX_HARNESS_BYTES",
    "DEFAULT_MAX_HARNESS_FILES",
    "HarnessSealError",
    "SEAL_SCHEMA",
    "seal_harness",
    "verify_sealed_harness",
]
