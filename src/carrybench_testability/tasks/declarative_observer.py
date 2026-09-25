"""Deterministic declarative golden observer for black-box task packs.

Task-local golden entrypoints can stay deliberately small::

    result = observe(executable, spec)
    write_result(result, output)

The public specification owns fixtures, commands, observations, and a small
set of cross-observation relations.  This module owns the safety bounds and a
small optional semantic description for each scenario.  The semantic text is
public task guidance and is ignored by execution.  This module owns the safety
bounds and a fixed result schema.  Candidate failures are observations; malformed trusted
specifications are authoring errors and fail closed before any candidate is
started.
"""

from __future__ import annotations

import base64
import binascii
import csv
import io
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

try:  # Installed beside the helper in a sealed golden harness.
    from golden_observer_support import bounded_run, failure_name
except ImportError:  # Source-tree unit tests.
    from .golden_observer_support import bounded_run, failure_name


OBSERVER_SCHEMA_VERSION = 1
RESULT_FIELDS = frozenset({"status", "scenario_order", "scenarios", "relations"})

MAX_SCENARIOS = 64
MAX_COMMANDS = 128
MAX_OBSERVATIONS_PER_COMMAND = 64
MAX_RELATIONS = 128
MAX_FIXTURE_MEMBERS = 256
MAX_FIXTURE_FILE_BYTES = 1024 * 1024
MAX_FIXTURE_TOTAL_BYTES = 16 * 1024 * 1024
MAX_OBSERVED_FILE_BYTES = 1024 * 1024
MAX_ARGUMENTS = 256
MAX_ARGUMENT_BYTES = 128 * 1024
MAX_STDIN_BYTES = 1024 * 1024
MAX_ENVIRONMENT_BYTES = 64 * 1024
MAX_REGEX_RULES = 32
MAX_REGEX_PATTERN_CHARS = 512
MAX_SCENARIO_SEMANTIC_CHARS = 2_000
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024

_ID = re.compile(r"[a-z][a-z0-9_]{0,63}")
# Fault domains are evaluator-owned labels rather than public result IDs.  A
# dotted hierarchy makes shared implementation boundaries auditable (for
# example ``input.single_path``) while scenario/command IDs remain strict
# underscore-only identifiers.
_FAULT_DOMAIN_ID = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")
_ANSI = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))"
)
_REGEX_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
_FORMATS = frozenset({"raw", "lines", "json", "jsonl", "csv"})
_SOURCES = frozenset({"stdout", "stderr", "file"})
_RELATION_OPERATIONS = frozenset({"equal", "set_difference", "same_order"})
_ALLOWED_ENV_NAMES = frozenset(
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


class DeclarativeObserverError(ValueError):
    """The trusted declarative observer specification is invalid."""


@dataclass(frozen=True)
class _Fixture:
    directories: frozenset[str]
    files: Mapping[str, bytes]
    symlinks: Mapping[str, str]


@dataclass(frozen=True)
class _Normalization:
    strip_ansi: bool
    fixture_path_replacement: str
    regex: tuple[tuple[re.Pattern[str], str], ...]


def _author_error(message: str) -> DeclarativeObserverError:
    return DeclarativeObserverError(message)


def _exact_fields(value: Mapping[str, Any], allowed: set[str], label: str) -> None:
    unknown = set(value) - allowed
    if unknown:
        raise _author_error(f"{label} has unknown fields: {sorted(unknown)}")


def _identifier(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise _author_error(f"{label} must match {_ID.pattern!r}")
    return value


def _fault_domain_identifier(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 64
        or not _FAULT_DOMAIN_ID.fullmatch(value)
    ):
        raise _author_error(f"{label} must match {_FAULT_DOMAIN_ID.pattern!r}")
    return value


def _relative_path(value: Any, label: str, *, allow_root: bool = False) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise _author_error(f"{label} must be a normalized relative POSIX path")
    path = PurePosixPath(value)
    if allow_root and path == PurePosixPath("."):
        return "."
    if (
        path.is_absolute()
        or path == PurePosixPath(".")
        or path.as_posix() != value
        or any(part in ("", ".", "..") for part in path.parts)
    ):
        raise _author_error(f"{label} must be a normalized relative POSIX path")
    return value


def _decode_content(value: Mapping[str, Any], label: str) -> bytes:
    _exact_fields(dict(value), {"path", "content", "encoding"}, label)
    if "path" not in value or "content" not in value:
        raise _author_error(f"{label} requires path and content")
    content = value["content"]
    if not isinstance(content, str):
        raise _author_error(f"{label}.content must be a string")
    encoding = value.get("encoding", "utf-8")
    if encoding == "utf-8":
        data = content.encode("utf-8")
    elif encoding == "base64":
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise _author_error(f"{label}.content is invalid base64") from exc
    else:
        raise _author_error(f"{label}.encoding must be utf-8 or base64")
    if len(data) > MAX_FIXTURE_FILE_BYTES:
        raise _author_error(f"{label} exceeds the per-file byte limit")
    return data


def _symlink_target(parent: PurePosixPath, value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or value.startswith("/") or "\x00" in value:
        raise _author_error(f"{label} must be a relative symlink target")
    current = list(parent.parts)
    for part in PurePosixPath(value).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not current:
                raise _author_error(f"{label} escapes the fixture root")
            current.pop()
        else:
            current.append(part)
    return value


def _parse_fixture(raw: Any, label: str) -> _Fixture:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise _author_error(f"{label} must be an object")
    _exact_fields(raw, {"directories", "files", "symlinks"}, label)
    directories_raw = raw.get("directories", [])
    files_raw = raw.get("files", [])
    symlinks_raw = raw.get("symlinks", [])
    if not all(isinstance(items, list) for items in (directories_raw, files_raw, symlinks_raw)):
        raise _author_error(f"{label} members must be arrays")
    if len(directories_raw) + len(files_raw) + len(symlinks_raw) > MAX_FIXTURE_MEMBERS:
        raise _author_error(f"{label} exceeds the fixture member limit")

    directories: set[str] = set()
    files: dict[str, bytes] = {}
    symlinks: dict[str, str] = {}
    for index, item in enumerate(directories_raw):
        path = _relative_path(item, f"{label}.directories[{index}]")
        if path in directories:
            raise _author_error(f"{label} contains duplicate destination {path!r}")
        directories.add(path)
    for index, item in enumerate(files_raw):
        if not isinstance(item, dict):
            raise _author_error(f"{label}.files[{index}] must be an object")
        path = _relative_path(item.get("path"), f"{label}.files[{index}].path")
        if path in files:
            raise _author_error(f"{label} contains duplicate destination {path!r}")
        files[path] = _decode_content(item, f"{label}.files[{index}]")
    for index, item in enumerate(symlinks_raw):
        item_label = f"{label}.symlinks[{index}]"
        if not isinstance(item, dict) or set(item) != {"path", "target"}:
            raise _author_error(f"{item_label} requires exactly path and target")
        path = _relative_path(item["path"], f"{item_label}.path")
        if path in symlinks:
            raise _author_error(f"{label} contains duplicate destination {path!r}")
        symlinks[path] = _symlink_target(
            PurePosixPath(path).parent, item["target"], f"{item_label}.target"
        )
    _validate_fixture(_Fixture(frozenset(directories), files, symlinks), label)
    return _Fixture(frozenset(directories), files, symlinks)


def _validate_fixture(fixture: _Fixture, label: str) -> None:
    destinations = set(fixture.directories) | set(fixture.files) | set(fixture.symlinks)
    count = len(fixture.directories) + len(fixture.files) + len(fixture.symlinks)
    if len(destinations) != count:
        raise _author_error(f"{label} uses one destination for multiple member kinds")
    if count > MAX_FIXTURE_MEMBERS:
        raise _author_error(f"{label} exceeds the fixture member limit")
    if sum(len(data) for data in fixture.files.values()) > MAX_FIXTURE_TOTAL_BYTES:
        raise _author_error(f"{label} exceeds the fixture total byte limit")
    non_directories = set(fixture.files) | set(fixture.symlinks)
    for destination in destinations:
        parts = PurePosixPath(destination).parts
        for index in range(1, len(parts)):
            parent = PurePosixPath(*parts[:index]).as_posix()
            if parent in non_directories:
                raise _author_error(
                    f"{label} destination {destination!r} traverses non-directory {parent!r}"
                )


def _merge_fixture(base: _Fixture, overlay: _Fixture, label: str) -> _Fixture:
    directories = set(base.directories) | set(overlay.directories)
    files = dict(base.files)
    symlinks = dict(base.symlinks)
    for path, data in overlay.files.items():
        if path in directories or path in symlinks:
            raise _author_error(f"{label} cannot replace a different member kind at {path!r}")
        files[path] = data
    for path, target in overlay.symlinks.items():
        if path in directories or path in files:
            raise _author_error(f"{label} cannot replace a different member kind at {path!r}")
        symlinks[path] = target
    fixture = _Fixture(frozenset(directories), files, symlinks)
    _validate_fixture(fixture, label)
    return fixture


def _materialize_fixture(root: Path, fixture: _Fixture) -> None:
    for relative in sorted(fixture.directories, key=lambda item: (len(PurePosixPath(item).parts), item)):
        root.joinpath(*PurePosixPath(relative).parts).mkdir(
            mode=0o755, parents=True, exist_ok=False
        )
    for relative, data in sorted(fixture.files.items()):
        path = root.joinpath(*PurePosixPath(relative).parts)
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
    for relative, target in sorted(fixture.symlinks.items()):
        path = root.joinpath(*PurePosixPath(relative).parts)
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.symlink_to(target)


def _normalization(raw: Any) -> _Normalization:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise _author_error("normalization must be an object")
    _exact_fields(raw, {"strip_ansi", "fixture_path_replacement", "regex"}, "normalization")
    strip_ansi = raw.get("strip_ansi", True)
    replacement = raw.get("fixture_path_replacement", "<FIXTURE>")
    rules = raw.get("regex", [])
    if not isinstance(strip_ansi, bool):
        raise _author_error("normalization.strip_ansi must be boolean")
    if not isinstance(replacement, str) or "\x00" in replacement:
        raise _author_error("normalization.fixture_path_replacement must be text")
    if not isinstance(rules, list) or len(rules) > MAX_REGEX_RULES:
        raise _author_error("normalization.regex exceeds its rule limit")
    compiled: list[tuple[re.Pattern[str], str]] = []
    for index, rule in enumerate(rules):
        label = f"normalization.regex[{index}]"
        if not isinstance(rule, dict):
            raise _author_error(f"{label} must be an object")
        _exact_fields(rule, {"pattern", "replacement", "flags"}, label)
        pattern = rule.get("pattern")
        target = rule.get("replacement")
        flags_value = rule.get("flags", "")
        if (
            not isinstance(pattern, str)
            or not pattern
            or len(pattern) > MAX_REGEX_PATTERN_CHARS
            or not isinstance(target, str)
            or not isinstance(flags_value, str)
            or len(set(flags_value)) != len(flags_value)
            or set(flags_value) - set(_REGEX_FLAGS)
        ):
            raise _author_error(f"{label} has invalid pattern, replacement, or flags")
        flags = 0
        for name in flags_value:
            flags |= _REGEX_FLAGS[name]
        try:
            compiled.append((re.compile(pattern, flags), target))
        except re.error as exc:
            raise _author_error(f"{label} contains invalid regex: {exc}") from exc
    return _Normalization(strip_ansi, replacement, tuple(compiled))


def _normalize_text(data: bytes, root: Path, policy: _Normalization) -> str:
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    if policy.strip_ansi:
        text = _ANSI.sub("", text)
    text = text.replace(root.as_posix(), policy.fixture_path_replacement)
    for pattern, replacement in policy.regex:
        text = pattern.sub(replacement, text)
    return text


def _stdin_bytes(raw: Any, root: Path, label: str) -> bytes | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        data = raw.replace("{ROOT}", root.as_posix()).encode("utf-8")
    elif isinstance(raw, dict):
        _exact_fields(raw, {"content", "encoding"}, label)
        content = raw.get("content")
        encoding = raw.get("encoding", "utf-8")
        if not isinstance(content, str):
            raise _author_error(f"{label}.content must be text")
        if encoding == "utf-8":
            data = content.replace("{ROOT}", root.as_posix()).encode("utf-8")
        elif encoding == "base64":
            try:
                data = base64.b64decode(content, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise _author_error(f"{label}.content is invalid base64") from exc
        else:
            raise _author_error(f"{label}.encoding must be utf-8 or base64")
    else:
        raise _author_error(f"{label} must be text, an encoded object, or null")
    if len(data) > MAX_STDIN_BYTES:
        raise _author_error(f"{label} exceeds the stdin byte limit")
    return data


def _arguments(raw: Any, root: Path, label: str) -> list[str]:
    if not isinstance(raw, list) or len(raw) > MAX_ARGUMENTS:
        raise _author_error(f"{label} must be an array within the argument limit")
    if any(not isinstance(item, str) or "\x00" in item for item in raw):
        raise _author_error(f"{label} entries must be NUL-free strings")
    result = [item.replace("{ROOT}", root.as_posix()) for item in raw]
    if sum(len(item.encode("utf-8")) for item in result) > MAX_ARGUMENT_BYTES:
        raise _author_error(f"{label} exceeds the argument byte limit")
    return result


def _environment(raw: Any, root: Path, label: str) -> dict[str, str]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise _author_error(f"{label} must be an object")
    invalid = set(raw) - set(_ALLOWED_ENV_NAMES)
    if invalid:
        raise _author_error(f"{label} has unsupported names: {sorted(invalid)}")
    result = {
        "HOME": root.as_posix(),
        "LANG": "C",
        "LC_ALL": "C",
        "NO_COLOR": "1",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "TERM": "dumb",
        "TZ": "UTC",
        "XDG_CONFIG_HOME": (root / ".config").as_posix(),
    }
    for name, value in raw.items():
        if not isinstance(name, str) or not isinstance(value, str) or "\x00" in value:
            raise _author_error(f"{label} values must be NUL-free strings")
        result[name] = value.replace("{ROOT}", root.as_posix())
    if sum(len(key.encode()) + len(value.encode()) for key, value in result.items()) > MAX_ENVIRONMENT_BYTES:
        raise _author_error(f"{label} exceeds the environment byte limit")
    return result


def _timeout(raw: Any, label: str) -> float:
    value = DEFAULT_TIMEOUT_SECONDS if raw is None else raw
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not 0.05 <= float(value) <= MAX_TIMEOUT_SECONDS
    ):
        raise _author_error(f"{label} must be between 0.05 and {MAX_TIMEOUT_SECONDS}")
    return float(value)


def _safe_cwd(root: Path, raw: Any, label: str) -> Path:
    relative = _relative_path("." if raw is None else raw, label, allow_root=True)
    path = root if relative == "." else root.joinpath(*PurePosixPath(relative).parts)
    current = root
    if relative != ".":
        for component in PurePosixPath(relative).parts:
            current = current / component
            try:
                info = current.lstat()
            except OSError as exc:
                raise _author_error(f"{label} is unavailable") from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise _author_error(f"{label} must traverse real fixture directories")
    return path


def _read_file_beneath(root: Path, relative: str) -> tuple[bytes | None, str | None]:
    parts = PurePosixPath(relative).parts
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptors: list[int] = []
    try:
        current = os.open(root, directory_flags)
        descriptors.append(current)
        for component in parts[:-1]:
            current = os.open(component, directory_flags, dir_fd=current)
            descriptors.append(current)
        descriptor = os.open(
            parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=current
        )
        descriptors.append(descriptor)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            return None, "not_regular_file"
        if info.st_nlink != 1:
            return None, "hard_link_rejected"
        if info.st_size > MAX_OBSERVED_FILE_BYTES:
            return None, "file_too_large"
        data = bytearray()
        while len(data) <= MAX_OBSERVED_FILE_BYTES:
            chunk = os.read(descriptor, min(64 * 1024, MAX_OBSERVED_FILE_BYTES + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > MAX_OBSERVED_FILE_BYTES:
            return None, "file_too_large"
        return bytes(data), None
    except FileNotFoundError:
        return None, "missing_file"
    except OSError as exc:
        return None, f"file_error:{type(exc).__name__}"
    finally:
        for descriptor in reversed(descriptors):
            try:
                os.close(descriptor)
            except OSError:
                pass


def _canonical(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _canonical(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    return value


def _decode_pointer(pointer: Any, label: str) -> list[str]:
    if not isinstance(pointer, str) or not pointer.startswith("/"):
        raise _author_error(f"{label} must be a non-root JSON Pointer")
    result: list[str] = []
    for raw in pointer[1:].split("/"):
        index = 0
        decoded = ""
        while index < len(raw):
            if raw[index] != "~":
                decoded += raw[index]
                index += 1
                continue
            if index + 1 >= len(raw) or raw[index + 1] not in "01":
                raise _author_error(f"{label} contains invalid JSON Pointer escaping")
            decoded += "/" if raw[index + 1] == "1" else "~"
            index += 2
        result.append(decoded)
    return result


def _resolve_pointer(value: Any, pointer: str) -> tuple[Any | None, str | None]:
    try:
        parts = _decode_pointer(pointer, "relation pointer")
    except DeclarativeObserverError:
        return None, "invalid_pointer"
    current = value
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None, "pointer_not_found"
    return current, None


def _parse_json(text: str) -> Any:
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON constant {value}")

    return json.loads(text, parse_constant=reject_constant)


def _observation_error(source: str, format_name: str, error: str) -> dict[str, Any]:
    return {
        "status": "error",
        "source": source,
        "format": format_name,
        "value": None,
        "error": error,
    }


def _parse_observation(
    declaration: Mapping[str, Any],
    data: bytes,
    *,
    root: Path,
    policy: _Normalization,
) -> dict[str, Any]:
    source = str(declaration["source"])
    format_name = str(declaration["format"])
    text = _normalize_text(data, root, policy)
    try:
        if format_name == "raw":
            value: Any = text
        elif format_name == "lines":
            value = text.splitlines()
        elif format_name == "json":
            value = _canonical(_parse_json(text))
            pointer = declaration.get("json_pointer")
            if pointer is not None:
                selected, error = _resolve_pointer(value, str(pointer))
                if error is not None:
                    return _observation_error(source, format_name, f"json_{error}")
                value = selected
        elif format_name == "jsonl":
            value = [_canonical(_parse_json(line)) for line in text.splitlines() if line.strip()]
        elif format_name == "csv":
            delimiter = str(declaration.get("delimiter", ","))
            rows = [list(row) for row in csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)]
            if bool(declaration.get("header", True)) and rows:
                value = {"header": rows[0], "rows": rows[1:]}
            else:
                value = {"header": [], "rows": rows}
        else:  # Guarded by validation.
            raise AssertionError(format_name)
    except (csv.Error, json.JSONDecodeError, TypeError, ValueError) as exc:
        return _observation_error(source, format_name, f"decode_error:{type(exc).__name__}")
    return {
        "status": "ok",
        "source": source,
        "format": format_name,
        "value": value,
        "error": None,
    }


def _validate_observation(raw: Any, label: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _author_error(f"{label} must be an object")
    _exact_fields(
        raw,
        {"id", "source", "format", "path", "json_pointer", "delimiter", "header"},
        label,
    )
    identifier = _identifier(raw.get("id"), f"{label}.id")
    source = raw.get("source")
    format_name = raw.get("format")
    if source not in _SOURCES or format_name not in _FORMATS:
        raise _author_error(f"{label} has unsupported source or format")
    result = dict(raw)
    result["id"] = identifier
    if source == "file":
        result["path"] = _relative_path(raw.get("path"), f"{label}.path")
    elif "path" in raw:
        raise _author_error(f"{label}.path is only valid for file observations")
    if "json_pointer" in raw:
        if format_name != "json":
            raise _author_error(f"{label}.json_pointer requires json format")
        _decode_pointer(raw["json_pointer"], f"{label}.json_pointer")
    if "delimiter" in raw or "header" in raw:
        if format_name != "csv":
            raise _author_error(f"{label} CSV options require csv format")
        delimiter = raw.get("delimiter", ",")
        header = raw.get("header", True)
        if not isinstance(delimiter, str) or len(delimiter) != 1 or delimiter in "\r\n\0":
            raise _author_error(f"{label}.delimiter must be one safe character")
        if not isinstance(header, bool):
            raise _author_error(f"{label}.header must be boolean")
    return result


def _validate_command(raw: Any, label: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _author_error(f"{label} must be an object")
    _exact_fields(
        raw,
        {
            "id",
            "args",
            "stdin",
            "stdin_mode",
            "env",
            "cwd",
            "timeout_seconds",
            "observations",
        },
        label,
    )
    identifier = _identifier(raw.get("id"), f"{label}.id")
    stdin_mode = raw.get("stdin_mode", "pipe" if "stdin" in raw else "null")
    if stdin_mode not in {"pipe", "null", "tty_eof"}:
        raise _author_error(f"{label}.stdin_mode must be pipe, null, or tty_eof")
    if stdin_mode in {"null", "tty_eof"} and "stdin" in raw:
        raise _author_error(
            f"{label}.stdin_mode {stdin_mode} cannot include stdin data"
        )
    if not isinstance(raw.get("args", []), list):
        raise _author_error(f"{label}.args must be an array")
    observations = raw.get("observations", [])
    if not isinstance(observations, list) or len(observations) > MAX_OBSERVATIONS_PER_COMMAND:
        raise _author_error(f"{label}.observations exceeds its limit")
    parsed = [_validate_observation(item, f"{label}.observations[{index}]") for index, item in enumerate(observations)]
    identifiers = [item["id"] for item in parsed]
    if len(set(identifiers)) != len(identifiers):
        raise _author_error(f"{label}.observations contains duplicate ids")
    result = dict(raw)
    result["id"] = identifier
    result["stdin_mode"] = stdin_mode
    result["observations"] = parsed
    return result


def _validate_spec(spec: Mapping[str, Any]) -> tuple[_Fixture, _Normalization, list[dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(spec, dict):
        raise _author_error("observer spec must be an object")
    _exact_fields(
        spec,
        {
            "observer_schema_version",
            "case_id",
            "description",
            "fixture",
            "normalization",
            "scenarios",
            "relations",
            "fault_domain_sharing",
        },
        "observer spec",
    )
    if spec.get("observer_schema_version") != OBSERVER_SCHEMA_VERSION:
        raise _author_error("observer spec has unsupported observer_schema_version")
    if "case_id" in spec and not isinstance(spec["case_id"], str):
        raise _author_error("observer spec case_id must be text")
    if "description" in spec and not isinstance(spec["description"], str):
        raise _author_error("observer spec description must be text")
    sharing = spec.get("fault_domain_sharing", {})
    if not isinstance(sharing, dict) or not all(
        isinstance(key, str)
        and _ID.fullmatch(key)
        and isinstance(value, str)
        and value.strip()
        for key, value in sharing.items()
    ):
        raise _author_error(
            "observer spec fault_domain_sharing must map identifiers to non-empty text"
        )
    base = _parse_fixture(spec.get("fixture", {}), "fixture")
    policy = _normalization(spec.get("normalization", {}))
    scenarios_raw = spec.get("scenarios")
    if not isinstance(scenarios_raw, list) or not scenarios_raw or len(scenarios_raw) > MAX_SCENARIOS:
        raise _author_error("scenarios must be a non-empty bounded array")
    scenarios: list[dict[str, Any]] = []
    total_commands = 0
    for index, raw in enumerate(scenarios_raw):
        label = f"scenarios[{index}]"
        if not isinstance(raw, dict):
            raise _author_error(f"{label} must be an object")
        _exact_fields(
            raw,
            {"id", "semantic", "fault_domain", "fixture", "commands"},
            label,
        )
        identifier = _identifier(raw.get("id"), f"{label}.id")
        if "semantic" in raw and (
            not isinstance(raw["semantic"], str)
            or not raw["semantic"].strip()
            or len(raw["semantic"]) > MAX_SCENARIO_SEMANTIC_CHARS
            or "\x00" in raw["semantic"]
        ):
            raise _author_error(
                f"{label}.semantic must be non-empty bounded NUL-free text"
            )
        if "fault_domain" in raw:
            _fault_domain_identifier(raw.get("fault_domain"), f"{label}.fault_domain")
        commands_raw = raw.get("commands")
        if not isinstance(commands_raw, list) or not commands_raw:
            raise _author_error(f"{label}.commands must be a non-empty array")
        commands = [_validate_command(item, f"{label}.commands[{position}]") for position, item in enumerate(commands_raw)]
        command_ids = [command["id"] for command in commands]
        if len(set(command_ids)) != len(command_ids):
            raise _author_error(f"{label}.commands contains duplicate ids")
        total_commands += len(commands)
        scenarios.append(
            {
                "id": identifier,
                "fixture": _parse_fixture(raw.get("fixture", {}), f"{label}.fixture"),
                "commands": commands,
            }
        )
    scenario_ids = [scenario["id"] for scenario in scenarios]
    if len(set(scenario_ids)) != len(scenario_ids):
        raise _author_error("scenarios contains duplicate ids")
    if total_commands > MAX_COMMANDS:
        raise _author_error("observer spec exceeds the total command limit")

    relations_raw = spec.get("relations", [])
    if not isinstance(relations_raw, list) or len(relations_raw) > MAX_RELATIONS:
        raise _author_error("relations exceeds its limit")
    relations: list[dict[str, Any]] = []
    for index, raw in enumerate(relations_raw):
        label = f"relations[{index}]"
        if not isinstance(raw, dict):
            raise _author_error(f"{label} must be an object")
        _exact_fields(raw, {"id", "op", "left", "right"}, label)
        identifier = _identifier(raw.get("id"), f"{label}.id")
        operation = raw.get("op")
        if operation not in _RELATION_OPERATIONS:
            raise _author_error(f"{label}.op is unsupported")
        left = raw.get("left")
        right = raw.get("right")
        for name, pointer in (("left", left), ("right", right)):
            _decode_pointer(pointer, f"{label}.{name}")
            if not str(pointer).startswith("/scenarios/"):
                raise _author_error(f"{label}.{name} must refer to scenario results")
        relations.append({"id": identifier, "op": operation, "left": left, "right": right})
    relation_ids = [relation["id"] for relation in relations]
    if len(set(relation_ids)) != len(relation_ids):
        raise _author_error("relations contains duplicate ids")
    return base, policy, scenarios, relations


def _run_command(
    executable: Path,
    declaration: Mapping[str, Any],
    *,
    root: Path,
    policy: _Normalization,
) -> dict[str, Any]:
    label = f"command {declaration['id']!r}"
    args = _arguments(declaration.get("args", []), root, f"{label}.args")
    stdin = _stdin_bytes(declaration.get("stdin"), root, f"{label}.stdin")
    env = _environment(declaration.get("env", {}), root, f"{label}.env")
    cwd = _safe_cwd(root, declaration.get("cwd", "."), f"{label}.cwd")
    timeout = _timeout(declaration.get("timeout_seconds"), f"{label}.timeout_seconds")
    completed = bounded_run(
        [executable, *args],
        cwd=cwd,
        env=env,
        input_bytes=stdin,
        stdin_is_tty=declaration.get("stdin_mode") == "tty_eof",
        timeout=timeout,
        max_output_bytes=DEFAULT_MAX_OUTPUT_BYTES,
    )
    failure = failure_name(completed)
    observations: dict[str, Any] = {}
    for declaration_item in declaration["observations"]:
        observation_id = str(declaration_item["id"])
        source = str(declaration_item["source"])
        format_name = str(declaration_item["format"])
        if failure is not None:
            observations[observation_id] = _observation_error(
                source, format_name, f"candidate_failure:{failure}"
            )
            continue
        if source == "stdout":
            data, error = completed.stdout, None
        elif source == "stderr":
            data, error = completed.stderr, None
        else:
            data, error = _read_file_beneath(root, str(declaration_item["path"]))
        if error is not None or data is None:
            observations[observation_id] = _observation_error(
                source, format_name, error or "unavailable"
            )
        else:
            observations[observation_id] = _parse_observation(
                declaration_item, data, root=root, policy=policy
            )
    return {
        "outcome": "exited" if failure is None else "candidate_failure",
        "exit_code": completed.returncode,
        "failure": failure,
        "observations": observations,
    }


def _json_key(value: Any) -> str:
    return json.dumps(_canonical(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _relation_error(operation: str, error: str) -> dict[str, Any]:
    return {"status": "error", "op": operation, "value": None, "error": error}


def _evaluate_relation(root: Mapping[str, Any], declaration: Mapping[str, Any]) -> dict[str, Any]:
    operation = str(declaration["op"])
    left, left_error = _resolve_pointer(root, str(declaration["left"]))
    right, right_error = _resolve_pointer(root, str(declaration["right"]))
    if left_error is not None or right_error is not None:
        return _relation_error(operation, left_error or right_error or "pointer_not_found")
    if operation == "equal":
        value: Any = left == right
    elif operation == "set_difference":
        if not isinstance(left, list) or not isinstance(right, list):
            return _relation_error(operation, "operands_must_be_arrays")
        right_keys = {_json_key(item) for item in right}
        unique = {_json_key(item): _canonical(item) for item in left if _json_key(item) not in right_keys}
        value = [unique[key] for key in sorted(unique)]
    elif operation == "same_order":
        if not isinstance(left, list) or not isinstance(right, list):
            return _relation_error(operation, "operands_must_be_arrays")
        left_keys = [_json_key(item) for item in left]
        right_keys = [_json_key(item) for item in right]
        shared = set(left_keys) & set(right_keys)
        left_common = list(dict.fromkeys(item for item in left_keys if item in shared))
        right_common = list(dict.fromkeys(item for item in right_keys if item in shared))
        value = left_common == right_common
    else:  # Guarded by validation.
        raise AssertionError(operation)
    return {"status": "ok", "op": operation, "value": value, "error": None}


def observe(executable: str | os.PathLike[str], spec: Mapping[str, Any]) -> dict[str, Any]:
    """Run a validated declarative observer and return the fixed result schema."""

    base, policy, scenario_specs, relation_specs = _validate_spec(spec)
    executable_path = Path(executable).expanduser().resolve(strict=False)
    scenarios: dict[str, Any] = {}
    for scenario in scenario_specs:
        scenario_id = str(scenario["id"])
        fixture = _merge_fixture(base, scenario["fixture"], f"scenario {scenario_id!r} fixture")
        with tempfile.TemporaryDirectory(prefix="pb-declarative-") as temporary:
            root = Path(temporary)
            _materialize_fixture(root, fixture)
            commands = {
                str(command["id"]): _run_command(
                    executable_path, command, root=root, policy=policy
                )
                for command in scenario["commands"]
            }
        scenarios[scenario_id] = {
            "command_order": [str(command["id"]) for command in scenario["commands"]],
            "commands": commands,
        }
    relation_root = {"scenarios": scenarios}
    relations = {
        str(declaration["id"]): _evaluate_relation(relation_root, declaration)
        for declaration in relation_specs
    }
    result = {
        "status": "completed",
        "scenario_order": [str(scenario["id"]) for scenario in scenario_specs],
        "scenarios": scenarios,
        "relations": relations,
    }
    assert set(result) == RESULT_FIELDS
    return result


def render_result(result: Mapping[str, Any]) -> str:
    """Render one result canonically for byte-identical golden replays."""

    if set(result) != RESULT_FIELDS:
        raise DeclarativeObserverError("result does not match the fixed observer schema")
    return json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_result(result: Mapping[str, Any], output: str | os.PathLike[str] | None) -> None:
    """Write canonical JSON to ``output`` or stdout when it is ``None``."""

    rendered = render_result(result)
    if output is None:
        print(rendered, end="")
    else:
        Path(output).write_text(rendered, encoding="utf-8")


__all__ = [
    "DeclarativeObserverError",
    "OBSERVER_SCHEMA_VERSION",
    "RESULT_FIELDS",
    "observe",
    "render_result",
    "write_result",
]
