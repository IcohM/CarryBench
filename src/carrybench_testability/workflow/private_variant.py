"""Fail-closed interpreter for task-local private replay variants.

Task authors describe private fixture mutations in
``requirements/golden/private_variant.json``.  The file is evaluator-owned and
is never included in the Stage2 support bundle.  Keeping the adapter
declarative avoids importing task-authored Python into the workflow process and
lets a new task provide its private replay policy without editing workflow
code.
"""

from __future__ import annotations

import copy
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Mapping

from .task import TaskPack


PRIVATE_VARIANT_RELATIVE = Path("requirements/golden/private_variant.json")
PRIVATE_VARIANT_SCHEMA_VERSION = 1
MAX_PRIVATE_VARIANT_BYTES = 64 * 1024
MAX_PRIVATE_VARIANT_OPERATIONS = 256
MAX_PRIVATE_VARIANT_PATH_DEPTH = 64

_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_TAG = re.compile(r"[0-9a-f]{8}")
_TEMPLATE = re.compile(r"\$\{([a-z][a-z0-9_]{0,31})\}")


class PrivateVariantError(ValueError):
    """A task-local private replay adapter is missing or invalid."""


def _read_regular_beneath(root: Path, relative: Path) -> bytes:
    """Read one bounded regular file without following any path symlink."""

    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    descriptors: list[int] = []
    try:
        current = os.open(root, directory_flags | nofollow)
        descriptors.append(current)
        for component in relative.parts[:-1]:
            current = os.open(
                component,
                directory_flags | nofollow,
                dir_fd=current,
            )
            descriptors.append(current)
        descriptor = os.open(
            relative.parts[-1],
            os.O_RDONLY | nofollow,
            dir_fd=current,
        )
        descriptors.append(descriptor)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise PrivateVariantError(
                f"private replay adapter is not a regular file: {root / relative}"
            )
        if info.st_nlink != 1:
            raise PrivateVariantError(
                f"private replay adapter must not be hard-linked: {root / relative}"
            )
        if info.st_size > MAX_PRIVATE_VARIANT_BYTES:
            raise PrivateVariantError(
                "private replay adapter exceeds "
                f"{MAX_PRIVATE_VARIANT_BYTES} bytes: {root / relative}"
            )
        with os.fdopen(os.dup(descriptor), "rb") as handle:
            data = handle.read(MAX_PRIVATE_VARIANT_BYTES + 1)
        if len(data) > MAX_PRIVATE_VARIANT_BYTES:
            raise PrivateVariantError(
                "private replay adapter exceeds "
                f"{MAX_PRIVATE_VARIANT_BYTES} bytes: {root / relative}"
            )
        return data
    except FileNotFoundError as exc:
        raise PrivateVariantError(
            f"task is missing {PRIVATE_VARIANT_RELATIVE.as_posix()}: {root}"
        ) from exc
    except OSError as exc:
        raise PrivateVariantError(
            f"cannot open private replay adapter safely: {root / relative}"
        ) from exc
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise PrivateVariantError(
                f"private replay adapter contains duplicate key {key!r}"
            )
        value[key] = item
    return value


def _load_adapter(pack: TaskPack) -> dict[str, Any]:
    raw = _read_regular_beneath(pack.task_dir, PRIVATE_VARIANT_RELATIVE)
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PrivateVariantError(
            f"invalid private replay adapter JSON for {pack.task_id}: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise PrivateVariantError("private replay adapter must be a JSON object")
    allowed = {"schema_version", "variables", "operations"}
    unknown = set(value) - allowed
    if unknown:
        raise PrivateVariantError(
            f"private replay adapter has unknown top-level keys: {sorted(unknown)}"
        )
    if value.get("schema_version") != PRIVATE_VARIANT_SCHEMA_VERSION:
        raise PrivateVariantError(
            "private replay adapter has unsupported schema_version"
        )
    operations = value.get("operations")
    if not isinstance(operations, list) or not operations:
        raise PrivateVariantError(
            "private replay adapter operations must be a non-empty list"
        )
    if len(operations) > MAX_PRIVATE_VARIANT_OPERATIONS:
        raise PrivateVariantError(
            "private replay adapter has too many operations: "
            f"{len(operations)} > {MAX_PRIVATE_VARIANT_OPERATIONS}"
        )
    variables = value.get("variables", {})
    if not isinstance(variables, dict):
        raise PrivateVariantError("private replay adapter variables must be an object")
    return value


def _require_integer(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PrivateVariantError(f"{label} must be an integer")
    return value


def _variables(raw: Mapping[str, Any], tag: str) -> dict[str, str]:
    values = {"tag": tag}
    for name, descriptor in raw.items():
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name == "tag":
            raise PrivateVariantError(f"invalid private replay variable name: {name!r}")
        if not isinstance(descriptor, dict):
            raise PrivateVariantError(f"variable {name!r} must be an object")
        kind = descriptor.get("kind")
        if kind == "tag_hex_int":
            allowed = {"kind", "start", "length", "modulo", "offset"}
            if set(descriptor) != allowed:
                raise PrivateVariantError(
                    f"variable {name!r} tag_hex_int fields must be {sorted(allowed)}"
                )
            start = _require_integer(descriptor["start"], f"variable {name!r} start")
            length = _require_integer(descriptor["length"], f"variable {name!r} length")
            modulo = _require_integer(descriptor["modulo"], f"variable {name!r} modulo")
            offset = _require_integer(descriptor["offset"], f"variable {name!r} offset")
            if start < 0 or length <= 0 or start + length > len(tag):
                raise PrivateVariantError(f"variable {name!r} selects an invalid tag slice")
            if modulo <= 0 or modulo > 1_000_000 or abs(offset) > 1_000_000:
                raise PrivateVariantError(f"variable {name!r} has unsafe numeric bounds")
            values[name] = str(int(tag[start : start + length], 16) % modulo + offset)
        else:
            raise PrivateVariantError(
                f"variable {name!r} has unsupported kind {kind!r}"
            )
    return values


def _render_text(value: str, variables: Mapping[str, str], label: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in variables:
            raise PrivateVariantError(
                f"{label} references unknown private replay variable {name!r}"
            )
        return variables[name]

    rendered = _TEMPLATE.sub(replace, value)
    if "${" in rendered:
        raise PrivateVariantError(f"{label} contains a malformed variable template")
    return rendered


def _render(value: Any, variables: Mapping[str, str], label: str) -> Any:
    if isinstance(value, str):
        return _render_text(value, variables, label)
    if isinstance(value, list):
        return [
            _render(item, variables, f"{label}[{index}]")
            for index, item in enumerate(value)
        ]
    if isinstance(value, dict):
        rendered: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise PrivateVariantError(f"{label} contains a non-string object key")
            rendered_key = _render_text(key, variables, f"{label} key")
            if rendered_key in rendered:
                raise PrivateVariantError(
                    f"{label} renders duplicate object key {rendered_key!r}"
                )
            rendered[rendered_key] = _render(
                item, variables, f"{label}.{rendered_key}"
            )
        return rendered
    return copy.deepcopy(value)


def _path(raw: Any, label: str) -> list[Any]:
    if not isinstance(raw, list) or not raw:
        raise PrivateVariantError(f"{label} must be a non-empty list")
    if len(raw) > MAX_PRIVATE_VARIANT_PATH_DEPTH:
        raise PrivateVariantError(
            f"{label} exceeds maximum depth {MAX_PRIVATE_VARIANT_PATH_DEPTH}"
        )
    return raw


def _child_key(container: Any, segment: Any, label: str) -> str | int:
    if isinstance(container, dict) and isinstance(segment, str):
        if segment not in container:
            raise PrivateVariantError(f"{label} object key does not exist: {segment!r}")
        return segment
    if isinstance(container, list) and isinstance(segment, int) and not isinstance(segment, bool):
        if segment < 0 or segment >= len(container):
            raise PrivateVariantError(f"{label} list index is out of range: {segment}")
        return segment
    if isinstance(container, list) and isinstance(segment, dict):
        if set(segment) != {"match"} or not isinstance(segment["match"], dict):
            raise PrivateVariantError(f"{label} has an invalid list selector")
        matcher = segment["match"]
        if set(matcher) != {"field", "value"}:
            raise PrivateVariantError(
                f"{label} selector must contain exactly field and value"
            )
        field = matcher["field"]
        expected = matcher["value"]
        if not isinstance(field, str) or not field:
            raise PrivateVariantError(f"{label} selector field must be text")
        matches = [
            index
            for index, item in enumerate(container)
            if isinstance(item, dict) and item.get(field) == expected
        ]
        if len(matches) != 1:
            raise PrivateVariantError(
                f"{label} selector {field}={expected!r} matched {len(matches)} items"
            )
        return matches[0]
    raise PrivateVariantError(
        f"{label} cannot apply segment {segment!r} to {type(container).__name__}"
    )


def _location(root: dict[str, Any], raw_path: Any, label: str) -> tuple[Any, str | int]:
    segments = _path(raw_path, label)
    current: Any = root
    for position, segment in enumerate(segments[:-1]):
        key = _child_key(current, segment, f"{label}[{position}]")
        current = current[key]
    return current, _child_key(current, segments[-1], f"{label}[-1]")


def _value_at(root: dict[str, Any], raw_path: Any, label: str) -> Any:
    container, key = _location(root, raw_path, label)
    return container[key]


def _allowed_fields(operation: Mapping[str, Any], allowed: set[str], label: str) -> None:
    if set(operation) != allowed:
        raise PrivateVariantError(
            f"{label} fields must be exactly {sorted(allowed)}, got {sorted(operation)}"
        )


def apply_private_variant(
    public_spec: Mapping[str, Any],
    adapter: Mapping[str, Any],
    tag: str,
) -> dict[str, Any]:
    """Apply one validated task-local adapter to a copy of the public spec."""

    if not _TAG.fullmatch(tag):
        raise PrivateVariantError("private replay tag must be eight lowercase hex digits")
    if not isinstance(public_spec, dict):
        raise PrivateVariantError("public task spec must be a JSON object")
    variables = _variables(adapter.get("variables", {}), tag)
    result = copy.deepcopy(dict(public_spec))
    for index, raw_operation in enumerate(adapter["operations"]):
        label = f"operations[{index}]"
        if not isinstance(raw_operation, dict):
            raise PrivateVariantError(f"{label} must be an object")
        operation = raw_operation
        kind = operation.get("op")
        if kind == "set":
            _allowed_fields(operation, {"op", "path", "value"}, label)
            container, key = _location(result, operation["path"], f"{label}.path")
            container[key] = _render(operation["value"], variables, f"{label}.value")
        elif kind == "append_text":
            _allowed_fields(operation, {"op", "path", "value"}, label)
            container, key = _location(result, operation["path"], f"{label}.path")
            current = container[key]
            if not isinstance(current, str) or not isinstance(operation["value"], str):
                raise PrivateVariantError(f"{label} requires string target and value")
            container[key] = current + _render_text(
                operation["value"], variables, f"{label}.value"
            )
        elif kind == "add_entry":
            _allowed_fields(operation, {"op", "path", "key", "value"}, label)
            target = _value_at(result, operation["path"], f"{label}.path")
            if not isinstance(target, dict) or not isinstance(operation["key"], str):
                raise PrivateVariantError(f"{label} requires an object target and text key")
            key = _render_text(operation["key"], variables, f"{label}.key")
            if key in target:
                raise PrivateVariantError(f"{label} refuses to overwrite existing key {key!r}")
            target[key] = _render(operation["value"], variables, f"{label}.value")
        elif kind == "replace_text":
            _allowed_fields(
                operation,
                {"op", "path", "old", "new", "expected_matches"},
                label,
            )
            container, key = _location(result, operation["path"], f"{label}.path")
            current = container[key]
            if not isinstance(current, str):
                raise PrivateVariantError(f"{label} target must be text")
            old = operation["old"]
            new = operation["new"]
            if not isinstance(old, str) or not old:
                raise PrivateVariantError(f"{label}.old must be non-empty text")
            if not isinstance(new, str):
                raise PrivateVariantError(f"{label}.new must be text")
            old = _render_text(old, variables, f"{label}.old")
            new = _render_text(new, variables, f"{label}.new")
            expected = _require_integer(
                operation["expected_matches"], f"{label}.expected_matches"
            )
            if expected <= 0 or current.count(old) != expected:
                raise PrivateVariantError(
                    f"{label} expected {expected} exact matches for {old!r}, "
                    f"found {current.count(old)}"
                )
            container[key] = current.replace(old, new)
        else:
            raise PrivateVariantError(f"{label} has unsupported op {kind!r}")
    return result


def build_task_private_spec(pack: TaskPack, tag: str) -> dict[str, Any]:
    """Load and apply the fixed task-local private replay adapter."""

    adapter = _load_adapter(pack)
    return apply_private_variant(pack.spec, adapter, tag)


__all__ = [
    "MAX_PRIVATE_VARIANT_BYTES",
    "MAX_PRIVATE_VARIANT_OPERATIONS",
    "MAX_PRIVATE_VARIANT_PATH_DEPTH",
    "PRIVATE_VARIANT_RELATIVE",
    "PRIVATE_VARIANT_SCHEMA_VERSION",
    "PrivateVariantError",
    "apply_private_variant",
    "build_task_private_spec",
]
