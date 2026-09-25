"""Static design-quality checks for declarative testability task banks.

Golden replay proves that a task is executable and deterministic.  It does not
prove that its requirement groups provide independent test pressure.  This
module detects the main structural failure mode: many nominal groups sharing
one parser, observation shape, input fixture, or even an identical probe.

The checks deliberately operate on public declarative specifications.  They do
not inspect or execute a Stage1 workspace and they do not assign benchmark
scores.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from typing import Any, Mapping


JsonObject = dict[str, Any]
_FAULT_DOMAIN_ID = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _fixture_entries(raw: Any) -> dict[str, tuple[str, Any]]:
    fixture = raw if isinstance(raw, Mapping) else {}
    entries: dict[str, tuple[str, Any]] = {}
    for path in fixture.get("directories", []):
        entries[str(path)] = ("directory", None)
    for item in fixture.get("files", []):
        if isinstance(item, Mapping):
            entries[str(item.get("path"))] = (
                "file",
                (item.get("encoding", "utf-8"), item.get("content", "")),
            )
    for item in fixture.get("symlinks", []):
        if isinstance(item, Mapping):
            entries[str(item.get("path"))] = ("symlink", item.get("target"))
    return entries


def _effective_fixture(base: Any, overlay: Any) -> dict[str, tuple[str, Any]]:
    entries = _fixture_entries(base)
    entries.update(_fixture_entries(overlay))
    return entries


def _path_kind(argument: Any) -> str | None:
    if not isinstance(argument, str):
        return None
    if argument == "-":
        return "dash"
    if "{ROOT}" not in argument:
        return None
    suffix = argument.split("{ROOT}", 1)[1]
    if not suffix or suffix == "/":
        return "root"
    return f"root_path:{suffix}"


def _fixture_path_kind(
    argument: Any,
    fixture: Mapping[str, tuple[str, Any]],
    cwd: str,
) -> str | None:
    if not isinstance(argument, str):
        return None
    if argument == "-":
        return "dash"
    if "{ROOT}" in argument:
        relative = argument.split("{ROOT}", 1)[1].lstrip("/")
        prefix = "absolute"
    else:
        if argument.startswith("-") or not argument or any(char.isspace() for char in argument):
            return None
        relative = argument if cwd == "." else f"{cwd.rstrip('/')}/{argument}"
        prefix = "relative"
    entry = fixture.get(relative)
    if entry is not None:
        kind = entry[0]
    elif any(path.startswith(relative.rstrip("/") + "/") for path in fixture):
        kind = "directory"
    elif "{ROOT}" in argument:
        suffix = relative.rsplit(".", 1)[-1].lower() if "." in relative.rsplit("/", 1)[-1] else "path"
        kind = f"output:{suffix}"
    else:
        return None
    return f"{prefix}:{kind}"


def _observation_shape(scenario: Mapping[str, Any]) -> tuple[Any, ...]:
    commands: list[Any] = []
    for command in scenario.get("commands", []):
        observations = []
        for observation in command.get("observations", []):
            source = str(observation.get("source"))
            fmt = str(observation.get("format"))
            path_kind = _path_kind(observation.get("path")) if source == "file" else None
            observations.append((source, fmt, path_kind))
        commands.append(tuple(observations))
    return tuple(commands)


def _input_signature(base_fixture: Any, scenario: Mapping[str, Any]) -> tuple[Any, ...]:
    fixture_hash = _sha256(_effective_fixture(base_fixture, scenario.get("fixture")))
    commands: list[Any] = []
    for command in scenario.get("commands", []):
        path_kinds = sorted(
            kind
            for kind in (_path_kind(argument) for argument in command.get("args", []))
            if kind is not None
        )
        cwd = str(command.get("cwd", "."))
        stdin = command.get("stdin")
        commands.append(
            (
                None if stdin is None else _sha256(stdin),
                str(
                    command.get(
                        "stdin_mode", "pipe" if command.get("stdin") is not None else "null"
                    )
                ),
                cwd,
                tuple(path_kinds),
                _canonical(command.get("env", {})),
            )
        )
    return fixture_hash, tuple(commands)


def _transport_signature(base_fixture: Any, scenario: Mapping[str, Any]) -> tuple[Any, ...]:
    fixture = _effective_fixture(base_fixture, scenario.get("fixture"))
    commands: list[Any] = []
    for command in scenario.get("commands", []):
        cwd = str(command.get("cwd", "."))
        cwd_mode = "fixture_root" if cwd == "." else "fixture_subdir"
        path_kinds = sorted(
            kind
            for kind in (
                _fixture_path_kind(argument, fixture, cwd)
                for argument in command.get("args", [])
            )
            if kind is not None
        )
        commands.append(
            (
                (
                    "stdin_tty_eof"
                    if command.get("stdin_mode") == "tty_eof"
                    else "stdin_pipe"
                    if command.get("stdin") is not None
                    else "stdin_null"
                ),
                cwd_mode,
                tuple(path_kinds),
                tuple(sorted(str(key) for key in command.get("env", {}))),
            )
        )
    return tuple(commands)


def _probe_signature(base_fixture: Any, scenario: Mapping[str, Any]) -> str:
    value = {
        "fixture": _effective_fixture(base_fixture, scenario.get("fixture")),
        "commands": scenario.get("commands", []),
    }
    return _sha256(value)


def _normalized_argument(argument: Any, fixture: Mapping[str, tuple[str, Any]]) -> Any:
    """Remove fixture spelling while preserving the candidate operation."""

    if not isinstance(argument, str):
        return argument
    value = argument
    for path, (kind, _) in sorted(fixture.items(), key=lambda item: len(item[0]), reverse=True):
        token = f"<{kind.upper()}_PATH>"
        value = value.replace(f"{{ROOT}}/{path}", token)
    value = re.sub(r"\{ROOT\}(?:/[^\s,;'\"()]+)?", "<FIXTURE_PATH>", value)
    if value in fixture:
        return f"<{fixture[value][0].upper()}_PATH>"
    return value


def _invocation_skeleton(base_fixture: Any, scenario: Mapping[str, Any]) -> tuple[Any, ...]:
    """Describe candidate dispatch without fixture bytes or path spelling."""

    fixture = _effective_fixture(base_fixture, scenario.get("fixture"))
    commands: list[Any] = []
    for command in scenario.get("commands", []):
        commands.append(
            (
                tuple(_normalized_argument(argument, fixture) for argument in command.get("args", [])),
                str(
                    command.get(
                        "stdin_mode", "pipe" if command.get("stdin") is not None else "null"
                    )
                ),
                tuple(sorted(str(key) for key in command.get("env", {}))),
            )
        )
    return tuple(commands)


def _pressure_axis(fault_domain: str) -> str:
    """Return the reviewer-visible broad mechanism for a narrow fault domain."""

    return re.split(r"[._]", fault_domain, maxsplit=1)[0]


def audit_task_design(
    task_id: str,
    spec: Mapping[str, Any],
    *,
    require_semantic_independence: bool = True,
) -> JsonObject:
    """Return a deterministic structural-pressure report for one task."""

    scenarios = spec.get("scenarios", [])
    if not isinstance(scenarios, list):
        scenarios = []
    scenario_count = len(scenarios)
    errors: list[JsonObject] = []
    warnings: list[JsonObject] = []

    def issue(target: list[JsonObject], code: str, message: str, ids: list[str]) -> None:
        target.append({"code": code, "message": message, "scenario_ids": sorted(ids)})

    if scenario_count < 5:
        issue(errors, "too_few_requirement_groups", "task needs at least five groups", [])

    primitive_groups: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
    format_groups: defaultdict[str, set[str]] = defaultdict(set)
    source_groups: defaultdict[str, set[str]] = defaultdict(set)
    shape_groups: defaultdict[tuple[Any, ...], list[str]] = defaultdict(list)
    input_groups: defaultdict[tuple[Any, ...], list[str]] = defaultdict(list)
    transport_groups: defaultdict[tuple[Any, ...], list[str]] = defaultdict(list)
    invocation_groups: defaultdict[tuple[Any, ...], list[str]] = defaultdict(list)
    fault_domain_groups: defaultdict[str, list[str]] = defaultdict(list)
    pressure_axis_groups: defaultdict[str, list[str]] = defaultdict(list)
    probe_groups: defaultdict[str, list[str]] = defaultdict(list)
    scenario_metrics: list[JsonObject] = []

    base_fixture = spec.get("fixture")
    for raw in scenarios:
        if not isinstance(raw, Mapping):
            continue
        scenario_id = str(raw.get("id", ""))
        shape = _observation_shape(raw)
        input_signature = _input_signature(base_fixture, raw)
        transport_signature = _transport_signature(base_fixture, raw)
        invocation_skeleton = _invocation_skeleton(base_fixture, raw)
        probe_signature = _probe_signature(base_fixture, raw)
        shape_groups[shape].append(scenario_id)
        input_groups[input_signature].append(scenario_id)
        transport_groups[transport_signature].append(scenario_id)
        invocation_groups[invocation_skeleton].append(scenario_id)
        probe_groups[probe_signature].append(scenario_id)
        fault_domain = raw.get("fault_domain")
        if (
            isinstance(fault_domain, str)
            and len(fault_domain) <= 64
            and _FAULT_DOMAIN_ID.fullmatch(fault_domain)
        ):
            fault_domain_groups[fault_domain].append(scenario_id)
            pressure_axis_groups[_pressure_axis(fault_domain)].append(scenario_id)
        elif require_semantic_independence:
            issue(
                errors,
                "missing_or_invalid_fault_domain",
                "every scored group needs one valid reviewer-owned narrow fault_domain",
                [scenario_id],
            )

        primitives: set[tuple[str, str]] = set()
        for command in raw.get("commands", []):
            for observation in command.get("observations", []):
                primitive = (str(observation.get("source")), str(observation.get("format")))
                primitives.add(primitive)
        for source, fmt in primitives:
            primitive_groups[(source, fmt)].add(scenario_id)
            format_groups[fmt].add(scenario_id)
            source_groups[source].add(scenario_id)
        scenario_metrics.append(
            {
                "scenario_id": scenario_id,
                "observation_primitives": [f"{source}:{fmt}" for source, fmt in sorted(primitives)],
                "observation_shape_sha256": _sha256(shape),
                "input_signature_sha256": _sha256(input_signature),
                "transport_signature_sha256": _sha256(transport_signature),
                "invocation_skeleton_sha256": _sha256(invocation_skeleton),
                "fault_domain": fault_domain if isinstance(fault_domain, str) else None,
                "probe_signature_sha256": probe_signature,
            }
        )

    # A non-trivial parser shared by more than two groups recreates the exact
    # split-lines/CSV/JSON cliff observed in the pilot experiments.
    for fmt in ("lines", "json", "jsonl", "csv"):
        ids = sorted(format_groups.get(fmt, set()))
        if len(ids) > 2:
            issue(
                errors,
                "shared_parser_blast_radius",
                f"{fmt!r} parsing is shared by {len(ids)} groups; maximum is 2",
                ids,
            )

    majority = (scenario_count + 1) // 2
    for primitive, ids_set in sorted(primitive_groups.items()):
        ids = sorted(ids_set)
        if primitive[1] == "raw" and len(ids) > majority:
            issue(
                errors,
                "shared_raw_channel_majority",
                f"{primitive[0]}:{primitive[1]} is shared by {len(ids)} groups; maximum is {majority}",
                ids,
            )
    for source in ("stderr", "file"):
        ids = sorted(source_groups.get(source, set()))
        if len(ids) > majority:
            issue(
                errors,
                "shared_optional_channel_majority",
                f"{source!r} observation is shared by {len(ids)} groups; maximum is {majority}",
                ids,
            )

    for ids in shape_groups.values():
        if len(ids) > 2:
            issue(
                errors,
                "repeated_observation_shape",
                f"one complete observation shape is shared by {len(ids)} groups; maximum is 2",
                ids,
            )
    if len(shape_groups) < min(3, scenario_count):
        issue(
            errors,
            "insufficient_observation_diversity",
            f"only {len(shape_groups)} complete observation shapes are present",
            [],
        )

    for ids in transport_groups.values():
        if len(ids) > majority:
            issue(
                errors,
                "shared_transport_majority",
                f"one input/execute transport is shared by {len(ids)} groups; maximum is {majority}",
                ids,
            )
    if len(transport_groups) < min(3, scenario_count):
        issue(
            errors,
            "insufficient_transport_diversity",
            f"only {len(transport_groups)} input/execute transports are present",
            [],
        )

    if require_semantic_independence:
        for ids in invocation_groups.values():
            if len(ids) > 1:
                issue(
                    errors,
                    "duplicate_invocation_skeleton_within_task",
                    "groups differ only in fixture spelling/content or observation decoration",
                    ids,
                )

        for domain, ids in sorted(fault_domain_groups.items()):
            if len(ids) > 2:
                issue(
                    errors,
                    "shared_fault_domain_blast_radius",
                    f"fault domain {domain!r} is shared by {len(ids)} groups; maximum is 2",
                    ids,
                )
        sharing_raw = spec.get("fault_domain_sharing", {})
        sharing = sharing_raw if isinstance(sharing_raw, Mapping) else {}
        if not isinstance(sharing_raw, Mapping):
            issue(
                errors,
                "invalid_fault_domain_sharing",
                "fault_domain_sharing must be an object from domain to reviewer rationale",
                [],
            )
        repeated_domains = {
            domain for domain, ids in fault_domain_groups.items() if len(ids) == 2
        }
        for domain in sorted(repeated_domains):
            rationale = sharing.get(domain)
            if not isinstance(rationale, str) or not rationale.strip():
                issue(
                    errors,
                    "unjustified_shared_fault_domain",
                    f"repeated fault domain {domain!r} needs a concrete reviewer rationale",
                    fault_domain_groups[domain],
                )
        unused_rationales = sorted(set(str(key) for key in sharing) - repeated_domains)
        if unused_rationales:
            issue(
                errors,
                "unused_fault_domain_rationale",
                "fault_domain_sharing contains domains that are not used exactly twice: "
                + ", ".join(unused_rationales),
                [],
            )
        minimum_domains = (scenario_count + 1) // 2
        if len(fault_domain_groups) < minimum_domains:
            issue(
                errors,
                "insufficient_fault_domain_diversity",
                f"only {len(fault_domain_groups)} narrow fault domains are declared; "
                f"minimum is {minimum_domains} when one narrow fault may cover at most two groups",
                [],
            )
        for axis, ids in sorted(pressure_axis_groups.items()):
            if len(ids) > 2:
                issue(
                    errors,
                    "shared_pressure_axis_blast_radius",
                    f"broad pressure axis {axis!r} is shared by {len(ids)} groups; maximum is 2",
                    ids,
                )
        minimum_axes = (scenario_count + 1) // 2
        if len(pressure_axis_groups) < minimum_axes:
            issue(
                errors,
                "insufficient_pressure_axis_diversity",
                f"only {len(pressure_axis_groups)} broad pressure axes are declared; "
                f"minimum is {minimum_axes}",
                [],
            )

    for ids in probe_groups.values():
        if len(ids) > 1:
            issue(
                errors,
                "duplicate_probe_within_task",
                "groups have identical effective fixture and command/observation recipe",
                ids,
            )

    if len(primitive_groups) < 3:
        issue(
            errors,
            "insufficient_observation_primitives",
            f"only {len(primitive_groups)} source/format primitives are present",
            [],
        )

    # Relations are diagnostic only.  A large relation count must not be read
    # as additional independent test pressure.
    relation_count = len(spec.get("relations", [])) if isinstance(spec.get("relations", []), list) else 0
    if relation_count > scenario_count:
        issue(
            warnings,
            "relation_heavy_task",
            "relations outnumber requirement groups and do not add independent observations",
            [],
        )

    return {
        "task_id": task_id,
        "passed": not errors,
        "scenario_count": scenario_count,
        "observation_shape_count": len(shape_groups),
        "input_signature_count": len(input_groups),
        "transport_signature_count": len(transport_groups),
        "invocation_skeleton_count": len(invocation_groups),
        "fault_domain_count": len(fault_domain_groups),
        "fault_domains": {
            domain: sorted(ids) for domain, ids in sorted(fault_domain_groups.items())
        },
        "pressure_axis_count": len(pressure_axis_groups),
        "pressure_axes": {
            axis: sorted(ids) for axis, ids in sorted(pressure_axis_groups.items())
        },
        "observation_primitives": {
            f"{source}:{fmt}": sorted(ids)
            for (source, fmt), ids in sorted(primitive_groups.items())
        },
        "parser_blast_radius": {
            fmt: len(format_groups.get(fmt, set())) for fmt in ("lines", "json", "jsonl", "csv")
        },
        "errors": errors,
        "warnings": warnings,
        "scenarios": scenario_metrics,
    }


def audit_task_bank(
    task_specs: Mapping[str, Mapping[str, Any]],
    *,
    require_semantic_independence: bool = True,
    min_case_count: int | None = None,
    max_tasks_per_case: int | None = None,
) -> JsonObject:
    """Audit task and bank-level independence.

    ``min_case_count`` and ``max_tasks_per_case`` are explicit bank policy
    knobs.  They stay optional because this helper is also used for focused
    authoring checks containing only one or two cases.
    """

    if min_case_count is not None and min_case_count < 1:
        raise ValueError("min_case_count must be positive")
    if max_tasks_per_case is not None and max_tasks_per_case < 1:
        raise ValueError("max_tasks_per_case must be positive")

    reports = {
        task_id: audit_task_design(
            task_id,
            spec,
            require_semantic_independence=require_semantic_independence,
        )
        for task_id, spec in task_specs.items()
    }
    probes: defaultdict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    invocation_skeletons: defaultdict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    case_tasks: defaultdict[str, list[str]] = defaultdict(list)
    for task_id, spec in task_specs.items():
        case_id = str(spec.get("case_id", ""))
        case_tasks[case_id].append(task_id)
        base_fixture = spec.get("fixture")
        for scenario in spec.get("scenarios", []):
            if isinstance(scenario, Mapping):
                probes[(case_id, _probe_signature(base_fixture, scenario))].append(
                    (task_id, str(scenario.get("id", "")))
                )
                invocation_skeletons[
                    (case_id, _sha256(_invocation_skeleton(base_fixture, scenario)))
                ].append((task_id, str(scenario.get("id", ""))))

    cross_task_duplicates: list[JsonObject] = []
    for (case_id, signature), members in sorted(probes.items()):
        task_ids = {task_id for task_id, _ in members}
        if len(task_ids) > 1:
            cross_task_duplicates.append(
                {
                    "case_id": case_id,
                    "probe_signature_sha256": signature,
                    "members": [
                        {"task_id": task_id, "scenario_id": scenario_id}
                        for task_id, scenario_id in sorted(members)
                    ],
                }
            )

    cross_task_invocation_duplicates: list[JsonObject] = []
    for (case_id, signature), members in sorted(invocation_skeletons.items()):
        task_ids = {task_id for task_id, _ in members}
        if len(task_ids) > 1:
            cross_task_invocation_duplicates.append(
                {
                    "case_id": case_id,
                    "invocation_skeleton_sha256": signature,
                    "members": [
                        {"task_id": task_id, "scenario_id": scenario_id}
                        for task_id, scenario_id in sorted(members)
                    ],
                }
            )

    bank_errors: list[JsonObject] = []
    if min_case_count is not None and len(case_tasks) < min_case_count:
        bank_errors.append(
            {
                "code": "insufficient_case_diversity",
                "message": (
                    f"bank covers {len(case_tasks)} cases; minimum is "
                    f"{min_case_count}"
                ),
                "case_ids": sorted(case_tasks),
            }
        )
    if max_tasks_per_case is not None:
        for case_id, task_ids in sorted(case_tasks.items()):
            if len(task_ids) > max_tasks_per_case:
                bank_errors.append(
                    {
                        "code": "case_task_concentration",
                        "message": (
                            f"case {case_id!r} contributes {len(task_ids)} tasks; "
                            f"maximum is {max_tasks_per_case}"
                        ),
                        "case_ids": [case_id],
                        "task_ids": sorted(task_ids),
                    }
                )

    passed = (
        all(report["passed"] for report in reports.values())
        and not cross_task_duplicates
        and (not require_semantic_independence or not cross_task_invocation_duplicates)
        and not bank_errors
    )
    return {
        "schema_version": "pb-testability-task-design-audit-v3",
        "passed": passed,
        "task_count": len(reports),
        "case_count": len(case_tasks),
        "tasks_per_case": {
            case_id: len(task_ids)
            for case_id, task_ids in sorted(case_tasks.items())
        },
        "case_task_ids": {
            case_id: sorted(task_ids)
            for case_id, task_ids in sorted(case_tasks.items())
        },
        "case_diversity_policy": {
            "min_case_count": min_case_count,
            "max_tasks_per_case": max_tasks_per_case,
        },
        "bank_errors": bank_errors,
        "passed_task_count": sum(bool(report["passed"]) for report in reports.values()),
        "failed_task_count": sum(not bool(report["passed"]) for report in reports.values()),
        "cross_task_duplicate_count": len(cross_task_duplicates),
        "cross_task_duplicates": cross_task_duplicates,
        "cross_task_invocation_duplicate_count": len(cross_task_invocation_duplicates),
        "cross_task_invocation_duplicates": cross_task_invocation_duplicates,
        "tasks": reports,
    }


__all__ = ["audit_task_bank", "audit_task_design"]
