"""Pure comparison logic for Stage2 testability observations.

The evaluator deliberately knows nothing about agents, containers, paths, or
golden provenance.  It compares the observation produced for one fixed Stage1
artifact with the golden observation produced for that same artifact.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal


JsonObject = Mapping[str, Any]
GroupRole = Literal["all", "requirement", "derived"]
MISSING = object()


def flatten(
    value: Any,
    prefix: tuple[str, ...] = (),
) -> dict[tuple[str, ...], Any]:
    """Flatten object fields into semantic slots.

    Lists are deliberately atomic: a list represents one requested answer,
    rather than one score point per element.  The top-level ``status`` field is
    harness metadata and therefore does not receive a semantic score point.
    """

    if isinstance(value, Mapping):
        result: dict[tuple[str, ...], Any] = {}
        for key, child in value.items():
            if not prefix and key == "status":
                continue
            result.update(flatten(child, (*prefix, str(key))))
        return result
    return {prefix: value}


def _is_declarative_observer_result(value: JsonObject) -> bool:
    """Recognize only the fixed result shape emitted by declarative_observer."""

    if set(value) != {"status", "scenario_order", "scenarios", "relations"}:
        return False
    scenarios = value.get("scenarios")
    relations = value.get("relations")
    if not isinstance(value.get("scenario_order"), list) or not isinstance(
        scenarios, Mapping
    ) or not scenarios or not isinstance(relations, Mapping):
        return False
    for scenario in scenarios.values():
        if (
            not isinstance(scenario, Mapping)
            or not isinstance(scenario.get("command_order"), list)
            or not isinstance(scenario.get("commands"), Mapping)
            or not scenario["commands"]
        ):
            return False
        for command in scenario["commands"].values():
            if (
                not isinstance(command, Mapping)
                or not {
                    "outcome",
                    "exit_code",
                    "failure",
                    "observations",
                }.issubset(command)
                or not isinstance(command.get("observations"), Mapping)
            ):
                return False
            for observation in command["observations"].values():
                if (
                    not isinstance(observation, Mapping)
                    or not {"status", "source", "format", "value", "error"}.issubset(
                        observation
                    )
                ):
                    return False
    for relation in relations.values():
        if (
            not isinstance(relation, Mapping)
            or not {"status", "op", "value", "error"}.issubset(relation)
        ):
            return False
    return True


def _flatten_answer(
    value: Any,
    prefix: tuple[str, ...],
) -> dict[tuple[str, ...], Any]:
    """Flatten one semantic answer while retaining an empty object as an answer."""

    if isinstance(value, Mapping):
        if not value:
            return {prefix: {}}
        result: dict[tuple[str, ...], Any] = {}
        for key, child in value.items():
            result.update(_flatten_answer(child, (*prefix, str(key))))
        return result
    # Lists remain one answer field, matching the legacy flattening contract.
    return {prefix: value}


def declarative_observation_fields(value: JsonObject) -> dict[tuple[str, ...], Any]:
    """Extract fine-grained behavior fields without scoring schema constants.

    The extractor is deliberately tolerant of malformed actual output: absent
    sections become missing fields in the comparison, while extra semantic
    observations remain precision-denominator extras. Structural labels such
    as command order, parser format, and success status never earn F1 points;
    they are still required by the exact requirement-group score.
    """

    result: dict[tuple[str, ...], Any] = {}
    scenarios = value.get("scenarios")
    if isinstance(scenarios, Mapping):
        for scenario_id, scenario in scenarios.items():
            if not isinstance(scenario, Mapping):
                continue
            commands = scenario.get("commands")
            if not isinstance(commands, Mapping):
                continue
            for command_id, command in commands.items():
                if not isinstance(command, Mapping):
                    continue
                command_prefix = (
                    "scenarios",
                    str(scenario_id),
                    "commands",
                    str(command_id),
                )
                if "exit_code" in command:
                    result[(*command_prefix, "exit_code")] = command["exit_code"]
                if command.get("failure") is not None:
                    result[(*command_prefix, "failure")] = command["failure"]
                observations = command.get("observations")
                if not isinstance(observations, Mapping):
                    continue
                for observation_id, observation in observations.items():
                    if not isinstance(observation, Mapping):
                        continue
                    observation_prefix = (
                        *command_prefix,
                        "observations",
                        str(observation_id),
                    )
                    if observation.get("error") is not None:
                        result[(*observation_prefix, "error")] = observation["error"]
                    elif "value" in observation:
                        result.update(
                            _flatten_answer(
                                observation["value"],
                                (*observation_prefix, "value"),
                            )
                        )
                    elif "error" in observation:
                        result[(*observation_prefix, "error")] = observation["error"]

    # Relations are derived from scenario observations. They are reported by
    # ``derived_groups`` only; counting them here would score the same behavior
    # twice and give relation-bearing tasks a larger field denominator.
    return result


def groups(value: JsonObject, role: GroupRole = "all") -> list[tuple[str, ...]]:
    """Return the requirement-sized groups represented by an observation."""

    if role not in {"all", "requirement", "derived"}:
        raise ValueError(f"unknown group role: {role!r}")

    result: list[tuple[str, ...]] = []
    for section, child in value.items():
        if section in {"status", "scenario_order"}:
            continue
        is_derived = section == "relations"
        if role == "requirement" and is_derived:
            continue
        if role == "derived" and not is_derived:
            continue
        if isinstance(child, Mapping):
            result.extend((str(section), str(name)) for name in sorted(child))
        else:
            result.append((str(section),))
    return result


def _get_path(value: Any, path: tuple[str, ...]) -> Any:
    for key in path:
        if not isinstance(value, Mapping) or key not in value:
            return MISSING
        value = value[key]
    return value


def exact_group(expected: JsonObject, actual: JsonObject, path: tuple[str, ...]) -> bool:
    """Return whether one expected group exists and is exactly equal."""

    left = _get_path(expected, path)
    right = _get_path(actual, path)
    return left is not MISSING and right is not MISSING and left == right


def group_metrics(
    expected: JsonObject,
    actual: JsonObject,
    role: GroupRole = "all",
) -> dict[str, Any]:
    """Compute exact-match precision/recall over requirement-sized groups."""

    expected_groups = groups(expected, role)
    actual_groups = groups(actual, role)
    exact = {
        ".".join(path): exact_group(expected, actual, path)
        for path in expected_groups
    }
    matched = sum(exact.values())
    expected_total = len(expected_groups)
    observed_total = len(actual_groups)
    expected_set = set(expected_groups)
    observed_set = set(actual_groups)
    missing = sorted(expected_set - observed_set)
    extra = sorted(observed_set - expected_set)
    recall = matched / expected_total if expected_total else 1.0
    precision = (
        matched / observed_total
        if observed_total
        else (1.0 if not expected_total else 0.0)
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )
    return {
        "matched": matched,
        "expected_total": expected_total,
        "observed_total": observed_total,
        # ``total`` is retained as the stable shorthand consumed by reports.
        "total": expected_total,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "accuracy": recall,
        "exact": exact,
        "missing": [".".join(path) for path in missing],
        "extra": [".".join(path) for path in extra],
    }


def declarative_relation_fields(
    value: JsonObject,
) -> dict[tuple[str, ...], Any]:
    """Extract relation answers while ignoring their fixed envelope labels."""

    result: dict[tuple[str, ...], Any] = {}
    relations = value.get("relations")
    if not isinstance(relations, Mapping):
        return result
    for relation_id, relation in relations.items():
        if not isinstance(relation, Mapping):
            continue
        prefix = ("relations", str(relation_id))
        if relation.get("error") is not None:
            result[(*prefix, "error")] = relation["error"]
        elif "value" in relation:
            result.update(_flatten_answer(relation["value"], (*prefix, "value")))
        elif "error" in relation:
            result[(*prefix, "error")] = relation["error"]
    return result


def declarative_group_metrics(
    expected: JsonObject,
    actual: JsonObject,
    role: GroupRole = "all",
) -> dict[str, Any]:
    """Compare each declarative scenario or relation as one exact group.

    A requirement group is the complete public scenario result.  Its command
    order, outcome, exit/failure state, observation envelope, and observed
    values must all match the trusted same-Stage1 result.  This keeps protocol
    labels out of the fine-grained F1 denominator without allowing an invalid
    label to receive a perfect requirement-group score.
    """

    return group_metrics(expected, actual, role)


def schema_signature(value: Any) -> Any:
    """Describe JSON shape without letting array length affect the shape."""

    if isinstance(value, Mapping):
        return (
            "object",
            tuple(
                (str(key), schema_signature(child))
                for key, child in sorted(value.items())
            ),
        )
    if isinstance(value, list):
        item_shapes = {
            repr(schema_signature(child)): schema_signature(child)
            for child in value
        }
        return ("array", tuple(item_shapes[key] for key in sorted(item_shapes)))
    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("boolean",)
    if isinstance(value, int):
        return ("integer",)
    if isinstance(value, float):
        return ("number",)
    if isinstance(value, str):
        return ("string",)
    return (type(value).__name__,)


def without_status(value: JsonObject) -> dict[str, Any]:
    """Remove top-level harness status from a JSON observation."""

    return {key: child for key, child in value.items() if key != "status"}


def submission_observation_fields(
    value: JsonObject,
    *,
    declarative_result: bool,
) -> dict[tuple[str, ...], Any]:
    """Extract only fields a Stage2 submission is responsible for.

    Scenario ordering, public envelope labels, and derived relations are
    evaluator concerns.  Declarative tasks submit command outcomes and
    observation answers; legacy tasks submit the fields below ``scenarios``.
    """

    if declarative_result:
        return declarative_observation_fields(value)
    scenarios = value.get("scenarios")
    if not isinstance(scenarios, Mapping):
        return {}
    return flatten({"scenarios": scenarios})


def compare_observations(golden: JsonObject, actual: JsonObject) -> dict[str, Any]:
    """Compare one Stage2 observation with the same-Stage1 golden observation.

    The return value is JSON-serializable and keeps schema, whole-vector, slot,
    and group scores separate.  ``requirement_groups`` is the primary semantic
    metric; the top-level ``relations`` section is reported independently as a
    derived consistency metric and cannot inflate that primary score.
    """

    if not isinstance(golden, Mapping):
        raise TypeError("golden observation must be a JSON object")
    if not isinstance(actual, Mapping):
        raise TypeError("actual observation must be a JSON object")

    declarative_result = _is_declarative_observer_result(golden)
    if declarative_result:
        expected = declarative_observation_fields(golden)
        observed = declarative_observation_fields(actual)
        field_unit = "observation_field"
    else:
        # Legacy shapes may also carry a top-level relation map. Relations are
        # derived from observations and therefore never enter either primary
        # metric.
        expected = flatten(
            {key: value for key, value in golden.items() if key != "relations"}
        )
        observed = flatten(
            {key: value for key, value in actual.items() if key != "relations"}
        )
        field_unit = "legacy_semantic_slot"
    common = set(expected) & set(observed)
    matched = sorted(path for path in common if expected[path] == observed[path])
    missing = sorted(set(expected) - set(observed))
    extra = sorted(set(observed) - set(expected))
    mismatched = sorted(path for path in common if expected[path] != observed[path])
    total = len(expected)
    observed_total = len(observed)
    raw_matched = len(matched)
    raw_recall = raw_matched / total if total else 1.0
    raw_precision = (
        raw_matched / observed_total
        if observed_total
        else (1.0 if not total else 0.0)
    )
    raw_f1 = (
        2 * raw_precision * raw_recall / (raw_precision + raw_recall)
        if raw_precision + raw_recall
        else 0.0
    )

    harness_completed = actual.get("status") == "completed"
    schema_exact = schema_signature(golden) == schema_signature(actual)
    if declarative_result:
        all_groups = declarative_group_metrics(golden, actual, "all")
        requirement_groups = declarative_group_metrics(
            golden, actual, "requirement"
        )
        derived_groups = declarative_group_metrics(golden, actual, "derived")
    else:
        all_groups = group_metrics(golden, actual, "all")
        requirement_groups = group_metrics(golden, actual, "requirement")
        derived_groups = group_metrics(golden, actual, "derived")
    # Recursive schema equality is a protocol diagnostic, not a global score
    # gate.  Declarative nested fields are part of their containing exact group,
    # so a malformed envelope is localized to the affected requirement rather
    # than erasing otherwise correct scenarios. Extra requirement groups retain
    # their separate anti-fabrication gate.
    requirement_score_allowed = (
        harness_completed
        and not requirement_groups["extra"]
    )
    scored_requirement_matches = (
        requirement_groups["matched"] if requirement_score_allowed else 0
    )
    requirement_total = requirement_groups["expected_total"]
    requirement_observed = requirement_groups["observed_total"]
    progress_recall = (
        scored_requirement_matches / requirement_total
        if requirement_total
        else (1.0 if requirement_score_allowed else 0.0)
    )
    progress_precision = (
        scored_requirement_matches / requirement_observed
        if requirement_observed
        else (1.0 if requirement_total == 0 and requirement_score_allowed else 0.0)
    )
    progress_f1 = (
        2
        * progress_precision
        * progress_recall
        / (progress_precision + progress_recall)
        if progress_precision + progress_recall
        else 0.0
    )
    progress_score = progress_recall
    scored_field_matches = raw_matched if harness_completed else 0
    field_recall = (
        scored_field_matches / total
        if total
        else (1.0 if harness_completed else 0.0)
    )
    field_precision = (
        scored_field_matches / observed_total
        if observed_total
        else (1.0 if total == 0 and harness_completed else 0.0)
    )
    field_f1 = (
        2 * field_precision * field_recall / (field_precision + field_recall)
        if field_precision + field_recall
        else 0.0
    )
    observation_fields = {
        "role": "primary",
        "unit": field_unit,
        "score": field_f1,
        "f1": field_f1,
        "matched": scored_field_matches,
        "expected": total,
        "observed": observed_total,
        "expected_total": total,
        "observed_total": observed_total,
        "recall": field_recall,
        "precision": field_precision,
        "completion_gated": True,
        "raw_matched_diagnostic": raw_matched,
        "raw_recall_diagnostic": raw_recall,
        "raw_precision_diagnostic": raw_precision,
        "raw_f1_diagnostic": raw_f1,
        "missing": [".".join(path) for path in missing],
        "mismatched": [".".join(path) for path in mismatched],
        "extra": [".".join(path) for path in extra],
    }
    expected_vector = flatten(without_status(golden))
    observed_vector = flatten(without_status(actual))
    vector_common = set(expected_vector) & set(observed_vector)
    vector_missing = sorted(set(expected_vector) - set(observed_vector))
    vector_extra = sorted(set(observed_vector) - set(expected_vector))
    vector_mismatched = sorted(
        path
        for path in vector_common
        if expected_vector[path] != observed_vector[path]
    )
    expected_submission = submission_observation_fields(
        golden,
        declarative_result=declarative_result,
    )
    observed_submission = submission_observation_fields(
        actual,
        declarative_result=declarative_result,
    )
    submission_common = set(expected_submission) & set(observed_submission)
    submission_missing = sorted(set(expected_submission) - set(observed_submission))
    submission_extra = sorted(set(observed_submission) - set(expected_submission))
    submission_mismatched = sorted(
        path
        for path in submission_common
        if expected_submission[path] != observed_submission[path]
    )
    submission_matched = sum(
        expected_submission[path] == observed_submission[path]
        for path in submission_common
    )
    submission_expected_total = len(expected_submission)
    submission_observed_total = len(observed_submission)
    submission_recall = (
        submission_matched / submission_expected_total
        if submission_expected_total
        else 1.0
    )
    submission_precision = (
        submission_matched / submission_observed_total
        if submission_observed_total
        else (1.0 if not submission_expected_total else 0.0)
    )
    submission_f1 = (
        2
        * submission_precision
        * submission_recall
        / (submission_precision + submission_recall)
        if submission_precision + submission_recall
        else 0.0
    )
    submission_exact = bool(
        harness_completed
        and not submission_missing
        and not submission_extra
        and not submission_mismatched
    )

    return {
        "harness_completed": harness_completed,
        "schema_exact": schema_exact,
        "submission_projection_exact": submission_exact,
        "submission_projection_f1": (
            submission_f1 if harness_completed else 0.0
        ),
        "submission_projection_fields": {
            "matched": submission_matched if harness_completed else 0,
            "expected_total": submission_expected_total,
            "observed_total": submission_observed_total,
            "recall": submission_recall if harness_completed else 0.0,
            "precision": submission_precision if harness_completed else 0.0,
            "f1": submission_f1 if harness_completed else 0.0,
            "missing": [".".join(path) for path in submission_missing],
            "mismatched": [".".join(path) for path in submission_mismatched],
            "extra": [".".join(path) for path in submission_extra],
        },
        "whole_vector_exact": without_status(golden) == without_status(actual),
        "whole_vector_fields": {
            "missing": [".".join(path) for path in vector_missing],
            "mismatched": [".".join(path) for path in vector_mismatched],
            "extra": [".".join(path) for path in vector_extra],
        },
        "testability_progress": {
            "score": progress_score,
            "matched_requirements": scored_requirement_matches,
            "expected": requirement_total,
            "observed": requirement_observed,
            "total_requirements": requirement_groups["expected_total"],
            "observed_requirements": requirement_groups["observed_total"],
            "recall": progress_recall,
            "precision": progress_precision,
            "f1": progress_f1,
            "extra_requirement_groups": requirement_groups["extra"],
            "unit": "exact_requirement_group",
            "completion_gated": True,
        },
        "testability_progress_score": progress_score,
        "observation_field_f1": field_f1,
        "observation_fields": observation_fields,
        "semantic_slots": {
            "role": "diagnostic_not_primary",
            # The stable JSON key is retained for archived-report consumers.
            # New declarative tasks score only semantic observation fields.
            "unit": field_unit,
            "matched": raw_matched,
            "total": total,
            "observed_total": observed_total,
            "recall": raw_recall,
            "precision": raw_precision,
            "f1": raw_f1,
            "accuracy": raw_recall,
            "missing": [".".join(path) for path in missing],
            "mismatched": [".".join(path) for path in mismatched],
            "extra": [".".join(path) for path in extra],
        },
        "groups": all_groups,
        "requirement_groups": requirement_groups,
        "derived_groups": derived_groups,
    }
