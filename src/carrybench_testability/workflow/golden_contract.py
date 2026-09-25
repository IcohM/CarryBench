"""Structural admission checks for trusted golden observations.

The evaluator derives score denominators from the golden observation.  A
trusted observer must therefore prove that it emitted every public requirement
before its output can be used for scoring.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .result_schema import validate_result_schema
from .task import TaskPack


_DECLARATIVE_RESULT_FIELDS = frozenset(
    {"status", "scenario_order", "scenarios", "relations"}
)
_SCENARIO_RESULT_FIELDS = frozenset({"command_order", "commands"})
_COMMAND_RESULT_FIELDS = frozenset(
    {"outcome", "exit_code", "failure", "observations"}
)
_OBSERVATION_RESULT_FIELDS = frozenset(
    {"status", "source", "format", "value", "error"}
)
_RELATION_RESULT_FIELDS = frozenset({"status", "op", "value", "error"})


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise RuntimeError(f"golden {label} must be an object")
    return value


def _exact_fields(value: Mapping[str, Any], expected: frozenset[str], label: str) -> None:
    actual = frozenset(str(key) for key in value)
    if actual != expected:
        raise RuntimeError(
            f"golden {label} fields differ from the public contract: "
            f"expected {sorted(expected)}, got {sorted(actual)}"
        )


def _declared_items(spec: Mapping[str, Any], field: str) -> list[Mapping[str, Any]]:
    raw = spec.get(field, [])
    if not isinstance(raw, list) or any(not isinstance(item, Mapping) for item in raw):
        raise RuntimeError(f"trusted task spec {field} must be an array of objects")
    items = list(raw)
    identifiers = [item.get("id") for item in items]
    if any(not isinstance(identifier, str) or not identifier for identifier in identifiers):
        raise RuntimeError(f"trusted task spec {field} contains an invalid id")
    if len(identifiers) != len(set(identifiers)):
        raise RuntimeError(f"trusted task spec {field} contains duplicate ids")
    return items


def _exact_keys(value: Mapping[str, Any], expected: list[str], label: str) -> None:
    actual = {str(key) for key in value}
    if actual != set(expected):
        raise RuntimeError(
            f"golden {label} ids differ from the public contract: "
            f"expected {sorted(expected)}, got {sorted(actual)}"
        )


def _integer_or_none(value: Any) -> bool:
    return value is None or (isinstance(value, int) and not isinstance(value, bool))


def _validate_command_envelope(value: Mapping[str, Any], label: str) -> None:
    outcome = value.get("outcome")
    exit_code = value.get("exit_code")
    failure = value.get("failure")
    if outcome == "exited":
        if not isinstance(exit_code, int) or isinstance(exit_code, bool):
            raise RuntimeError(f"golden {label} exited outcome requires an integer exit_code")
        if failure is not None:
            raise RuntimeError(f"golden {label} exited outcome requires null failure")
        return
    if outcome == "candidate_failure":
        # OutputLimitExceeded can retain the forced process return code, while
        # spawn/timeout failures do not have one. Both are trusted-observer
        # outcomes and must remain representable.
        if not _integer_or_none(exit_code):
            raise RuntimeError(
                f"golden {label} candidate_failure requires integer or null exit_code"
            )
        if not isinstance(failure, str) or not failure:
            raise RuntimeError(
                f"golden {label} candidate_failure requires a nonempty failure"
            )
        return
    raise RuntimeError(f"golden {label} has unsupported outcome {outcome!r}")


def _validate_value_envelope(value: Mapping[str, Any], label: str) -> None:
    status = value.get("status")
    observed = value.get("value")
    error = value.get("error")
    if status == "ok":
        if error is not None:
            raise RuntimeError(f"golden {label} ok status requires null error")
        return
    if status == "error":
        if observed is not None:
            raise RuntimeError(f"golden {label} error status requires null value")
        if not isinstance(error, str) or not error:
            raise RuntimeError(f"golden {label} error status requires a nonempty error")
        return
    raise RuntimeError(f"golden {label} has unsupported status {status!r}")


def _legacy_mapping_ids(pack: TaskPack, field: str) -> list[str] | None:
    """Derive old task mapping keys only when the trusted spec is explicit."""

    spec = pack.spec
    if field == "exports":
        fixtures = spec.get("fixtures")
        if isinstance(fixtures, Mapping):
            return [str(key) for key in fixtures]
        return None
    source_field = {
        "scenarios": "scenarios",
        "runs": "scenarios",
        "vectors": "vectors",
        "relations": "relations",
    }.get(field)
    if source_field is None:
        return None
    raw = spec.get(source_field)
    if not isinstance(raw, list) or any(not isinstance(item, Mapping) for item in raw):
        return None
    identifiers = [item.get("id") for item in raw]
    if any(not isinstance(identifier, str) or not identifier for identifier in identifiers):
        raise RuntimeError(f"trusted task spec {source_field} contains an invalid id")
    return [str(identifier) for identifier in identifiers]


def validate_trusted_golden_result(pack: TaskPack, value: Mapping[str, Any]) -> None:
    """Reject a golden result that can change the public scoring denominator."""

    _exact_fields(value, pack.required_fields, "top-level")
    if value.get("status") != "completed":
        raise RuntimeError("golden observer did not report status='completed'")

    for field in pack.contract.get("mapping_fields", []):
        field = str(field)
        mapping = _mapping(value.get(field), field)
        expected = _legacy_mapping_ids(pack, field)
        if expected is not None:
            _exact_keys(mapping, expected, field)

    # Custom observers can declare a deeper, task-owned result schema.  Keep
    # this generic: the schema data supplies map IDs, nested field sets, and
    # scalar types, so no task ID or observer implementation is embedded here.
    validate_result_schema(value, pack.contract)

    spec = pack.spec
    if (
        spec.get("observer_schema_version") != 1
        or pack.required_fields != _DECLARATIVE_RESULT_FIELDS
    ):
        return

    scenarios = _declared_items(spec, "scenarios")
    relations = _declared_items(spec, "relations")
    scenario_ids = [str(item["id"]) for item in scenarios]
    relation_ids = [str(item["id"]) for item in relations]

    if value.get("scenario_order") != scenario_ids:
        raise RuntimeError(
            "golden scenario_order differs from the trusted task specification"
        )
    scenario_results = _mapping(value.get("scenarios"), "scenarios")
    relation_results = _mapping(value.get("relations"), "relations")
    _exact_keys(scenario_results, scenario_ids, "scenario")
    _exact_keys(relation_results, relation_ids, "relation")

    for scenario in scenarios:
        scenario_id = str(scenario["id"])
        result = _mapping(scenario_results[scenario_id], f"scenario {scenario_id!r}")
        _exact_fields(result, _SCENARIO_RESULT_FIELDS, f"scenario {scenario_id!r}")
        commands = _declared_items(scenario, "commands")
        command_ids = [str(item["id"]) for item in commands]
        if result.get("command_order") != command_ids:
            raise RuntimeError(
                f"golden scenario {scenario_id!r} command_order differs from the contract"
            )
        command_results = _mapping(
            result.get("commands"), f"scenario {scenario_id!r} commands"
        )
        _exact_keys(command_results, command_ids, f"scenario {scenario_id!r} command")

        for command in commands:
            command_id = str(command["id"])
            command_result = _mapping(
                command_results[command_id],
                f"scenario {scenario_id!r} command {command_id!r}",
            )
            command_label = f"scenario {scenario_id!r} command {command_id!r}"
            _exact_fields(command_result, _COMMAND_RESULT_FIELDS, command_label)
            _validate_command_envelope(command_result, command_label)
            observations = _declared_items(command, "observations")
            observation_ids = [str(item["id"]) for item in observations]
            observation_results = _mapping(
                command_result.get("observations"), f"{command_label} observations"
            )
            _exact_keys(
                observation_results, observation_ids, f"{command_label} observation"
            )
            for observation in observations:
                observation_id = str(observation["id"])
                observation_result = _mapping(
                    observation_results[observation_id],
                    f"{command_label} observation {observation_id!r}",
                )
                observation_label = (
                    f"{command_label} observation {observation_id!r}"
                )
                _exact_fields(
                    observation_result, _OBSERVATION_RESULT_FIELDS, observation_label
                )
                _validate_value_envelope(observation_result, observation_label)
                for field in ("source", "format"):
                    if observation_result.get(field) != observation.get(field):
                        raise RuntimeError(
                            f"golden {observation_label} {field} differs from the contract"
                        )

    for relation in relations:
        relation_id = str(relation["id"])
        result = _mapping(relation_results[relation_id], f"relation {relation_id!r}")
        relation_label = f"relation {relation_id!r}"
        _exact_fields(result, _RELATION_RESULT_FIELDS, relation_label)
        _validate_value_envelope(result, relation_label)
        if result.get("op") != relation.get("op"):
            raise RuntimeError(
                f"golden relation {relation_id!r} op differs from the contract"
            )


__all__ = ["validate_trusted_golden_result"]
