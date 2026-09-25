"""Declarative deep result-schema validation for testability task packs.

The task contract owns the schema data.  This module deliberately contains no
task IDs and no observer-specific branches: a task can describe nested JSON
objects, keyed maps, arrays, scalar types, and a small set of useful scalar
constraints in ``result_contract``.  The same validator is used for trusted
golden observations and candidate Stage2 output so the two sides cannot drift
silently.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


_SCALAR_TYPES = frozenset(
    {"any", "object", "mapping", "array", "string", "integer", "number", "boolean", "null"}
)


def _type_matches(value: Any, expected: str) -> bool:
    if expected == "any":
        return True
    if expected == "null":
        return value is None
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "mapping":
        return isinstance(value, Mapping)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    return False


def _schema_types(node: Mapping[str, Any], label: str) -> list[str]:
    raw = node.get("type")
    values = [raw] if isinstance(raw, str) else raw
    if not isinstance(values, list) or not values or any(not isinstance(item, str) for item in values):
        raise ValueError(f"{label} schema requires a non-empty string type or type list")
    result = [str(item) for item in values]
    unknown = sorted(set(result) - _SCALAR_TYPES)
    if unknown:
        raise ValueError(f"{label} schema has unsupported types: {', '.join(unknown)}")
    return result


def _schema_fields(node: Mapping[str, Any], label: str) -> Mapping[str, Any]:
    raw = node.get("fields", {})
    if not isinstance(raw, Mapping):
        raise ValueError(f"{label} schema fields must be an object")
    for key, child in raw.items():
        if not isinstance(key, str) or not key:
            raise ValueError(f"{label} schema has an invalid field name")
        if not isinstance(child, Mapping):
            raise ValueError(f"{label}.{key} schema must be an object")
    return raw


def _schema_ids(node: Mapping[str, Any], label: str) -> list[str] | None:
    """Return fixed mapping IDs, or ``None`` for an intentionally open map."""

    if "ids" not in node:
        return None
    raw = node.get("ids")
    if not isinstance(raw, list) or any(not isinstance(item, str) or not item for item in raw):
        raise ValueError(f"{label} mapping ids must be a list of non-empty strings")
    ids = [str(item) for item in raw]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{label} mapping ids must be unique")
    return ids


def _validate_definition_node(node: Any, label: str) -> None:
    if not isinstance(node, Mapping):
        raise ValueError(f"{label} schema must be an object")
    types = _schema_types(node, label)
    fields = _schema_fields(node, label)
    exact = node.get("exact_fields")
    required = node.get("required_fields", [])
    for name, raw in (("exact_fields", exact), ("required_fields", required)):
        if raw is not None and (
            not isinstance(raw, list)
            or any(not isinstance(item, str) or not item for item in raw)
            or len(raw) != len(set(raw))
        ):
            raise ValueError(f"{label} {name} must be a list of unique non-empty strings")
    if exact is not None and required is not None and not set(required) <= set(exact):
        raise ValueError(f"{label} required_fields must be contained in exact_fields")
    if "enum" in node:
        enum = node["enum"]
        if not isinstance(enum, list) or not enum:
            raise ValueError(f"{label} enum must be a non-empty list")
    for bound in ("minimum", "maximum"):
        if bound in node and (
            not isinstance(node[bound], (int, float)) or isinstance(node[bound], bool)
        ):
            raise ValueError(f"{label} {bound} must be numeric")
    if any(bound in node for bound in ("minimum", "maximum")) and not (
        {"integer", "number"} & set(types)
    ):
        raise ValueError(f"{label} numeric bounds require type 'integer' or 'number'")
    if (
        "minimum" in node
        and "maximum" in node
        and node["minimum"] > node["maximum"]
    ):
        raise ValueError(f"{label} minimum must not exceed maximum")
    for child_name, child in fields.items():
        _validate_definition_node(child, f"{label}.{child_name}")

    if "items" in node:
        _validate_definition_node(node["items"], f"{label}[]")
    if "value" in node:
        _validate_definition_node(node["value"], f"{label}{{value}}")
    if "value_by_id" in node:
        by_id = node["value_by_id"]
        if not isinstance(by_id, Mapping) or not by_id:
            raise ValueError(f"{label} value_by_id must be a non-empty object")
        for key, child in by_id.items():
            if not isinstance(key, str) or not key:
                raise ValueError(f"{label} value_by_id has an invalid key")
            _validate_definition_node(child, f"{label}[{key!r}]")
        ids = _schema_ids(node, label)
        if ids is not None and set(by_id) != set(ids):
            raise ValueError(
                f"{label} value_by_id keys must equal the declared mapping ids"
            )
    if "value" in node and "value_by_id" in node:
        raise ValueError(f"{label} cannot declare both value and value_by_id")

    if "equals_ids_of" in node:
        if not isinstance(node["equals_ids_of"], str) or not node["equals_ids_of"]:
            raise ValueError(f"{label} equals_ids_of must be a non-empty string")
        if "array" not in types:
            raise ValueError(f"{label} equals_ids_of requires type 'array'")
    if "ids" in node:
        _schema_ids(node, label)

    # Object-only options should not be silently attached to scalar schemas.
    if "exact_fields" in node or "required_fields" in node or fields:
        if "object" not in types:
            raise ValueError(f"{label} object fields require type 'object'")
    if "items" in node and "array" not in types:
        raise ValueError(f"{label} items requires type 'array'")
    if "value" in node and "mapping" not in types:
        raise ValueError(f"{label} value requires type 'mapping'")
    if "value_by_id" in node and "mapping" not in types:
        raise ValueError(f"{label} value_by_id requires type 'mapping'")
    if "ids" in node and "mapping" not in types:
        raise ValueError(f"{label} ids requires type 'mapping'")


def validate_result_contract_definition(
    contract: Mapping[str, Any], required_fields: Sequence[str] | None = None
) -> None:
    """Validate the schema declaration itself, without observing a result."""

    raw = contract.get("result_contract")
    if raw is None:
        return
    if not isinstance(raw, Mapping):
        raise ValueError("result_contract must be an object")
    if raw.get("version") != 1:
        raise ValueError("result_contract.version must be 1")
    fields = raw.get("fields")
    if not isinstance(fields, Mapping) or not fields:
        raise ValueError("result_contract.fields must be a non-empty object")
    for name, node in fields.items():
        if not isinstance(name, str) or not name:
            raise ValueError("result_contract field names must be non-empty strings")
        _validate_definition_node(node, f"result.{name}")
    if required_fields is not None:
        expected = {str(item) for item in required_fields}
        declared = {str(item) for item in fields}
        missing = sorted(expected - declared)
        extra = sorted(declared - expected)
        if missing or extra:
            detail = []
            if missing:
                detail.append("missing " + ", ".join(missing))
            if extra:
                detail.append("unknown " + ", ".join(extra))
            raise ValueError("result_contract top-level fields differ: " + "; ".join(detail))


def _check_scalar_constraints(value: Any, node: Mapping[str, Any], label: str) -> None:
    if "enum" in node and value not in node["enum"]:
        raise RuntimeError(f"{label} is not one of the declared values")
    if "minimum" in node and isinstance(value, (int, float)) and value < node["minimum"]:
        raise RuntimeError(f"{label} is below the declared minimum")
    if "maximum" in node and isinstance(value, (int, float)) and value > node["maximum"]:
        raise RuntimeError(f"{label} is above the declared maximum")


def _validate_node(
    value: Any,
    node: Mapping[str, Any],
    label: str,
) -> None:
    types = _schema_types(node, label)
    if not any(_type_matches(value, kind) for kind in types):
        rendered = ", ".join(types)
        raise RuntimeError(f"{label} has wrong type: expected {rendered}")
    _check_scalar_constraints(value, node, label)

    if isinstance(value, Mapping) and ("object" in types or "mapping" in types):
        if "object" in types:
            fields = _schema_fields(node, label)
            exact = node.get("exact_fields")
            required = node.get("required_fields", [])
            actual = {str(key) for key in value}
            if exact is not None and actual != set(exact):
                raise RuntimeError(
                    f"{label} fields differ: expected {sorted(exact)}, got {sorted(actual)}"
                )
            missing = set(required) - actual
            if missing:
                raise RuntimeError(f"{label} is missing fields: {', '.join(sorted(missing))}")
            for name, child in fields.items():
                if name in value:
                    _validate_node(value[name], child, f"{label}.{name}")
        if "mapping" in types:
            ids = _schema_ids(node, label)
            actual_keys = {str(key) for key in value}
            if ids is not None and actual_keys != set(ids):
                raise RuntimeError(
                    f"{label} ids differ: expected {sorted(ids)}, got {sorted(actual_keys)}"
                )
            child = node.get("value")
            if child is not None:
                if not isinstance(child, Mapping):
                    raise RuntimeError(f"{label} value schema is not an object")
                for key, item in value.items():
                    _validate_node(item, child, f"{label}[{key!r}]")
            by_id = node.get("value_by_id")
            if by_id is not None:
                if not isinstance(by_id, Mapping):
                    raise RuntimeError(f"{label} value_by_id schema is not an object")
                for key, item in value.items():
                    child = by_id.get(str(key))
                    if not isinstance(child, Mapping):
                        raise RuntimeError(f"{label}[{key!r}] has no declared value schema")
                    _validate_node(item, child, f"{label}[{key!r}]")

    if isinstance(value, list) and "array" in types and "items" in node:
        child = node["items"]
        if not isinstance(child, Mapping):
            raise RuntimeError(f"{label} item schema is not an object")
        for index, item in enumerate(value):
            _validate_node(item, child, f"{label}[{index}]")


def validate_result_schema(value: Mapping[str, Any], contract: Mapping[str, Any]) -> None:
    """Validate one result against a task contract's deep schema.

    ``RuntimeError`` is used for result violations because callers append the
    message to a candidate's output-contract diagnostics.  Malformed schema
    declarations raise ``ValueError`` instead.
    """

    if "result_contract" not in contract:
        return
    if not isinstance(value, Mapping):
        raise RuntimeError("result must be an object")
    required = contract.get("required_top_level_fields", contract.get("top_level_fields", []))
    if not isinstance(required, (list, tuple, set, frozenset)):
        raise ValueError("task contract top-level fields must be a sequence")
    required_names = {str(item) for item in required}
    if set(value) != required_names:
        raise RuntimeError(
            f"result top-level fields differ: expected {sorted(required_names)}, got {sorted(value)}"
        )
    validate_result_contract_definition(contract, required_names)
    raw = contract["result_contract"]
    assert isinstance(raw, Mapping)
    fields = raw["fields"]
    assert isinstance(fields, Mapping)
    for name, node in fields.items():
        assert isinstance(node, Mapping)
        _validate_node(value[name], node, f"result.{name}")

    # ``scenario_order``-style arrays are required to agree with the declared
    # mapping IDs.  This is expressed as data rather than a task-specific
    # branch in the validator.
    for name, node in fields.items():
        if not isinstance(node, Mapping) or "equals_ids_of" not in node:
            continue
        target = str(node["equals_ids_of"])
        target_node = fields.get(target)
        if not isinstance(target_node, Mapping):
            raise ValueError(f"result.{name} references unknown mapping {target!r}")
        ids = _schema_ids(target_node, f"result.{target}")
        if ids is None or value[name] != ids:
            raise RuntimeError(
                f"result.{name} must equal the declared order of result.{target}"
            )


__all__ = [
    "validate_result_contract_definition",
    "validate_result_schema",
]
