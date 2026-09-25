"""Task-pack primitives for the testability workflow.

This module owns the small, declarative boundary between a public testability
task and the Stage2 runner.  It intentionally does not know about a particular
ProgramBench case, model, or golden observer.  A task pack consists of a
requirement, a trusted specification, and a result contract; everything else
in the workflow consumes this representation.  A task may retain evaluator-
only executable arguments while publishing a derived semantic view to Stage2.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from .protocol import (
    authoring_candidate_limit,
    replay_candidate_limit,
    required_candidate_starts,
)


JsonObject = dict[str, Any]
Snapshot = dict[str, dict[str, Any]]

_GENERATED_TASK_DIRS = frozenset({"analysis", "runs", "__pycache__", ".pytest_cache"})
_SEMANTIC_SPEC_POLICIES = frozenset(
    {"semantic_with_args", "semantic_without_args"}
)
_PUBLIC_SPEC_POLICIES = frozenset({"full", *_SEMANTIC_SPEC_POLICIES})
_DESIGN_QUALITY_POLICIES = frozenset(
    {"independent_pressure_v1", "independent_pressure_v2"}
)
# Keep this an explicit allowlist.  Task contracts also contain evaluator-only
# authoring, replay, and design metadata; newly added metadata must remain
# private unless Stage2 genuinely needs it to construct the result document.
_PUBLIC_RESULT_CONTRACT_FIELDS = (
    "result_file",
    "required_top_level_fields",
    "top_level_fields",
    "object_fields",
    "mapping_fields",
    # Deep result schemas contain only output field names, types, and fixed
    # public IDs; they do not contain trusted observations or expected values.
    "result_contract",
)

# ``observer_schema_version=1`` is the declarative observer format used by the
# formal task bank.  The top-level contract historically described only the
# first layer of this format (``scenarios`` and ``relations``), while the
# trusted golden validator has always required maps at every nested layer.
# Keep the shape here so task loading and prompt construction share one public
# definition instead of relying on evaluator-only conventions.
_DECLARATIVE_RESULT_FIELDS = frozenset(
    {"status", "scenario_order", "scenarios", "relations"}
)
_DECLARATIVE_SCENARIO_FIELDS = ("command_order", "commands")
_DECLARATIVE_COMMAND_FIELDS = ("outcome", "exit_code", "failure", "observations")
_DECLARATIVE_OBSERVATION_FIELDS = ("status", "source", "format", "value", "error")
_DECLARATIVE_RELATION_FIELDS = ("status", "op", "value", "error")


def _as_path(path: Path | str) -> Path:
    return Path(path).expanduser().resolve()


def _read_json(path: Path) -> JsonObject:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON task file {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"task file must contain a JSON object: {path}")
    return value


def _declared_items(raw: Any, label: str) -> list[Mapping[str, Any]]:
    """Load a uniquely identified declarative-spec array.

    Declarative result maps use these IDs as their keys.  Checking the IDs at
    task-load time prevents a malformed public specification from producing an
    impossible or ambiguous nested result contract later in the workflow.
    """

    if not isinstance(raw, list) or any(not isinstance(item, Mapping) for item in raw):
        raise ValueError(f"declarative spec {label} must be an array of objects")
    items = list(raw)
    identifiers = [item.get("id") for item in items]
    if any(not isinstance(identifier, str) or not identifier for identifier in identifiers):
        raise ValueError(f"declarative spec {label} contains an invalid id")
    if len(identifiers) != len(set(identifiers)):
        raise ValueError(f"declarative spec {label} contains duplicate ids")
    return items


def validate_declarative_result_contract(
    spec: Mapping[str, Any], contract: Mapping[str, Any]
) -> None:
    """Validate the nested result contract implied by observer schema v1.

    The old contract fields are intentionally retained for compatibility, but
    a declarative observer has a strict map-of-maps shape below its top-level
    ``scenarios``/``relations`` fields.  This check is model-free and runs
    while loading a task, so malformed or under-specified task packs fail
    before preparation or Stage2 authoring starts.
    """

    if spec.get("observer_schema_version") != 1:
        return
    required = {
        str(value) for value in contract.get("required_top_level_fields", [])
    }
    # Legacy non-declarative packs can carry schema metadata for a different
    # result shape.  Only enforce the v1 shape when its scenario result fields
    # are advertised by the contract.
    if not ({"scenario_order", "scenarios"} <= required):
        return
    missing = sorted(_DECLARATIVE_RESULT_FIELDS - required)
    if missing:
        raise ValueError(
            "declarative observer contract is missing required top-level fields: "
            + ", ".join(missing)
        )
    object_fields = {str(value) for value in contract.get("object_fields", [])}
    mapping_fields = {str(value) for value in contract.get("mapping_fields", [])}
    for field in ("scenarios", "relations"):
        if field not in object_fields:
            raise ValueError(
                f"declarative observer contract must mark {field!r} as an object field"
            )
        if field not in mapping_fields:
            raise ValueError(
                f"declarative observer contract must mark {field!r} as a mapping field"
            )

    scenarios = _declared_items(spec.get("scenarios"), "scenarios")
    relations = _declared_items(spec.get("relations"), "relations")
    for scenario in scenarios:
        scenario_id = str(scenario["id"])
        commands = _declared_items(
            scenario.get("commands"), f"scenario {scenario_id!r} commands"
        )
        for command in commands:
            command_id = str(command["id"])
            observations = _declared_items(
                command.get("observations"),
                f"scenario {scenario_id!r} command {command_id!r} observations",
            )
            for observation in observations:
                observation_id = str(observation["id"])
                for field in ("source", "format"):
                    value = observation.get(field)
                    if not isinstance(value, str) or not value:
                        raise ValueError(
                            f"declarative observation {scenario_id!r}/{command_id!r}/"
                            f"{observation_id!r} has an invalid {field}"
                        )
    for relation in relations:
        if not isinstance(relation.get("op"), str) or not relation.get("op"):
            raise ValueError(
                f"declarative relation {relation['id']!r} has an invalid op"
            )


def declarative_result_schema(
    spec: Mapping[str, Any], contract: Mapping[str, Any] | None = None
) -> JsonObject | None:
    """Return the public nested result shape for observer schema v1.

    The returned description contains field names and key sources only; it
    never contains trusted observations or expected values.  ``None`` denotes
    a legacy/non-declarative task whose schema is governed by its own contract.
    """

    if spec.get("observer_schema_version") != 1:
        return None
    selected_contract = contract or {}
    required = {
        str(value) for value in selected_contract.get("required_top_level_fields", [])
    }
    if not ({"scenario_order", "scenarios"} <= required):
        return None
    # Keep this helper useful to callers that construct a pack-like mapping
    # directly, while making malformed formal packs fail closed.
    validate_declarative_result_contract(spec, selected_contract)
    return {
        "schema": "declarative-observer-v1",
        "top_level": {
            "status": "string; must be completed",
            "scenario_order": "array of scenario ids in specification order",
            "scenarios": {
                "type": "object (never an array)",
                "keys": "scenario.id",
                "value_fields": list(_DECLARATIVE_SCENARIO_FIELDS),
                "commands": {
                    "type": "object (never an array)",
                    "keys": "command.id",
                    "value_fields": list(_DECLARATIVE_COMMAND_FIELDS),
                    "field_semantics": {
                        "outcome": "exited after any normal process exit (including nonzero), otherwise candidate_failure",
                        "exit_code": "integer for exited; candidate_failure uses an integer if a forced termination status exists, otherwise null",
                        "failure": "null for exited, otherwise the candidate failure name",
                    },
                    "observations": {
                        "type": "object (never an array)",
                        "keys": "observation.id",
                        "value_fields": list(_DECLARATIVE_OBSERVATION_FIELDS),
                        "field_semantics": {
                            "status": "ok when value is available, otherwise error",
                            "source": "copy the public observation source",
                            "format": "copy the public observation format",
                            "value_error": "ok uses value with error null; error uses value null with an error string",
                        },
                    },
                },
            },
            "relations": {
                "type": "object (never an array)",
                "keys": "relation.id",
                "value_fields": list(_DECLARATIVE_RELATION_FIELDS),
            },
        },
    }


def _declarative_result_notice(
    spec: Mapping[str, Any], contract: Mapping[str, Any]
) -> str:
    """Render the nested schema in concise, model-facing language."""

    schema = declarative_result_schema(spec, contract)
    if schema is None:
        return ""
    return """

### Nested result shape (strict)

This is a declarative observer v1 result. Every collection below is a JSON
object keyed by the corresponding `id`; **do not emit arrays of objects** for
these fields:

- `scenarios[scenario_id]` has exactly `command_order` and `commands`.
- `scenarios[scenario_id].commands[command_id]` has exactly `outcome`,
  `exit_code`, `failure`, and `observations`.
- `observations[observation_id]` has exactly `status`, `source`, `format`,
  `value`, and `error`; `source` and `format` must copy the public
  specification.
- `relations[relation_id]` has exactly `status`, `op`, `value`, and `error`.

Use these values consistently:

- A candidate process that returns, including with a nonzero exit code, has
  `outcome: "exited"`, its integer `exit_code`, and `failure: null`.
- A timeout, output-limit stop, spawn error, or other runner failure has
  `outcome: "candidate_failure"` and the failure name in `failure`.
  `exit_code` is an integer when forced termination produced a process status,
  otherwise it is null.
- A successfully decoded observation has `status: "ok"`, its value, and
  `error: null`. An unavailable or undecodable observation has
  `status: "error"`, `value: null`, and a nonempty error string.
- Every observation's `source` and `format`, and every relation's `op`, must
  exactly copy the public specification.

`scenario_order` is the ordered array of public scenario IDs. Empty maps and
lists are valid values, but the map-versus-array distinction is not optional.
"""


def _find_unique(directory: Path, patterns: tuple[str, ...], label: str) -> Path:
    candidates: list[Path] = []
    for pattern in patterns:
        candidates.extend(path for path in directory.glob(pattern) if path.is_file())
    # A file can match more than one pattern (for example ``spec.json``); keep
    # one canonical path rather than reporting a duplicate candidate.
    unique = sorted(set(candidates))
    if len(unique) != 1:
        rendered = ", ".join(str(path) for path in unique) or "none"
        raise FileNotFoundError(
            f"expected exactly one {label} in {directory}, found {rendered}"
        )
    return unique[0]


def _safe_relative(value: Any, label: str) -> str:
    """Validate a workspace-relative POSIX path used by a task contract."""

    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty relative path")
    # Contracts are consumed inside a Linux container.  Requiring POSIX form
    # avoids platform-dependent interpretation of backslashes and separators.
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or ".." in path.parts
        or path.as_posix() != value
        or "\\" in value
        or path == PurePosixPath(".")
    ):
        raise ValueError(f"{label} must be a safe relative POSIX path: {value!r}")
    # These contract paths are interpolated into mini-swe-agent's Jinja system
    # template.  Curly braces have no legitimate path purpose here and can open
    # Jinja expression, statement, or comment delimiters.
    if "{" in value or "}" in value:
        raise ValueError(f"{label} must not contain template metacharacters")
    return value


def _contract_with_safe_paths(contract: Mapping[str, Any]) -> JsonObject:
    value = dict(contract)
    if "required_candidate_starts_per_observer_run" not in value:
        raise ValueError(
            "task contract is missing 'required_candidate_starts_per_observer_run'"
        )
    value["required_candidate_starts_per_observer_run"] = required_candidate_starts(
        value["required_candidate_starts_per_observer_run"]
    )
    if "result_file" not in value:
        raise ValueError("task contract is missing 'result_file'")
    value["result_file"] = _safe_relative(value["result_file"], "result_file")
    result_path = PurePosixPath(value["result_file"])
    if (
        value["result_file"] == "run_stage2_tests.sh"
        or result_path.parts[:1] == ("stage2_tests",)
    ):
        raise ValueError("result_file conflicts with the sealed harness paths")
    support = value.get("support_files", [])
    if support is None:
        support = []
    if not isinstance(support, list):
        raise ValueError("task contract 'support_files' must be a list")
    value["support_files"] = [
        _safe_relative(item, "support_files entry") for item in support
    ]
    if len(value["support_files"]) != len(set(value["support_files"])):
        raise ValueError("task contract 'support_files' contains duplicates")
    for field in ("required_top_level_fields", "top_level_fields", "object_fields", "mapping_fields"):
        if field in value and value[field] is not None:
            if not isinstance(value[field], list):
                raise ValueError(f"task contract '{field}' must be a list")
            value[field] = [str(item) for item in value[field]]
    if "result_contract" in value:
        # Import lazily: golden_contract imports TaskPack for its public API,
        # while task loading itself must remain importable without a cycle.
        from .result_schema import validate_result_contract_definition

        validate_result_contract_definition(
            value,
            value.get("required_top_level_fields", value.get("top_level_fields", [])),
        )
    if "public_spec_policy" in value:
        public_spec_policy = value["public_spec_policy"]
        if public_spec_policy not in _PUBLIC_SPEC_POLICIES:
            raise ValueError(
                "task contract 'public_spec_policy' must be one of "
                f"{sorted(_PUBLIC_SPEC_POLICIES)}"
            )
        if public_spec_policy == "semantic_without_args" and len(value["support_files"]) != 1:
            raise ValueError(
                "semantic_without_args tasks require exactly one public specification support file"
            )
    if "design_quality_policy" in value:
        design_quality_policy = value["design_quality_policy"]
        if design_quality_policy not in _DESIGN_QUALITY_POLICIES:
            raise ValueError(
                "task contract 'design_quality_policy' must be one of "
                f"{sorted(_DESIGN_QUALITY_POLICIES)}"
            )
    semantic_bindings = value.get("semantic_arg_bindings", {})
    if not isinstance(semantic_bindings, dict):
        raise ValueError("task contract 'semantic_arg_bindings' must be an object")
    normalized_bindings: dict[str, list[JsonObject]] = {}
    for command_key, bindings in semantic_bindings.items():
        if (
            not isinstance(command_key, str)
            or command_key.count("/") != 1
            or not all(part for part in command_key.split("/"))
        ):
            raise ValueError(
                "semantic_arg_bindings keys must be scenario_id/command_id"
            )
        if not isinstance(bindings, list) or not bindings:
            raise ValueError(
                f"semantic_arg_bindings[{command_key!r}] must be a nonempty list"
            )
        normalized: list[JsonObject] = []
        for binding in bindings:
            if not isinstance(binding, dict) or set(binding) != {"name", "index"}:
                raise ValueError(
                    f"semantic_arg_bindings[{command_key!r}] entries require only name and index"
                )
            name = binding["name"]
            index = binding["index"]
            if (
                not isinstance(name, str)
                or not name
                or not name.replace("_", "a").isalnum()
                or not isinstance(index, int)
                or isinstance(index, bool)
                or index < 0
            ):
                raise ValueError(
                    f"semantic_arg_bindings[{command_key!r}] has an invalid name or index"
                )
            normalized.append({"name": name, "index": index})
        names = [str(binding["name"]) for binding in normalized]
        indices = [int(binding["index"]) for binding in normalized]
        if len(names) != len(set(names)) or len(indices) != len(set(indices)):
            raise ValueError(
                f"semantic_arg_bindings[{command_key!r}] names and indices must be unique"
            )
        normalized_bindings[command_key] = sorted(
            normalized, key=lambda binding: (int(binding["index"]), str(binding["name"]))
        )
    if semantic_bindings:
        if value.get("public_spec_policy") not in _SEMANTIC_SPEC_POLICIES:
            raise ValueError(
                "semantic_arg_bindings requires a semantic public_spec_policy"
            )
        value["semantic_arg_bindings"] = normalized_bindings
    return value


@dataclass(frozen=True)
class TaskPack:
    """A validated public task definition.

    ``task_dir`` is retained as an absolute path for support-file overlay and
    provenance.  The loaded JSON values are copied so callers cannot mutate a
    pack that is being used by a running attempt.
    """

    task_dir: Path
    requirement: str
    spec: JsonObject
    contract: JsonObject
    requirement_path: Path
    spec_path: Path
    contract_path: Path

    @property
    def task_id(self) -> str:
        return str(self.contract.get("task_id") or self.contract.get("task_name") or self.task_dir.name)

    @property
    def task_name(self) -> str:
        return str(self.contract.get("task_name") or self.task_id)

    @property
    def result_file(self) -> str:
        return str(self.contract["result_file"])

    @property
    def support_files(self) -> tuple[str, ...]:
        return tuple(str(item) for item in self.contract.get("support_files", []))

    @property
    def required_fields(self) -> frozenset[str]:
        return frozenset(required_top_level_fields(self.contract))

    @property
    def required_candidate_starts_per_observer_run(self) -> int:
        return required_candidate_starts(
            self.contract["required_candidate_starts_per_observer_run"]
        )

    @property
    def authoring_candidate_limit(self) -> int:
        return authoring_candidate_limit(self.required_candidate_starts_per_observer_run)

    @property
    def replay_candidate_limit(self) -> int:
        return replay_candidate_limit(self.required_candidate_starts_per_observer_run)


def load_task_pack(task_dir: Path | str) -> TaskPack:
    """Load one task directory without consulting archived experiment code."""

    root = _as_path(task_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"task directory does not exist: {root}")
    requirements = root / "requirements"
    if not requirements.is_dir():
        raise FileNotFoundError(f"task directory is missing requirements/: {root}")

    requirement_path = requirements / "requirement.md"
    if not requirement_path.is_file():
        requirement_path = _find_unique(
            requirements, ("*_requirement.md",), "requirement markdown"
        )
    spec_path = requirements / "spec.json"
    if not spec_path.is_file():
        spec_path = _find_unique(requirements, ("*_spec.json",), "specification JSON")
    contract_path = root / "task_contract.json"
    if not contract_path.is_file():
        contract_path = requirements / "task_contract.json"
    if not contract_path.is_file():
        raise FileNotFoundError(f"task directory is missing task_contract.json: {root}")

    requirement = requirement_path.read_text(encoding="utf-8").strip()
    if not requirement:
        raise ValueError(f"task requirement is empty: {requirement_path}")
    spec = _read_json(spec_path)
    contract = _contract_with_safe_paths(_read_json(contract_path))
    if not required_top_level_fields(contract):
        raise ValueError(f"task contract has no required top-level fields: {contract_path}")
    validate_declarative_result_contract(spec, contract)
    design_policy = contract.get("design_quality_policy")
    if design_policy in _DESIGN_QUALITY_POLICIES:
        from carrybench_testability.tasks.design_quality import audit_task_design

        design_report = audit_task_design(
            str(contract.get("task_id") or contract.get("task_name") or root.name),
            spec,
            require_semantic_independence=(design_policy == "independent_pressure_v2"),
        )
        if not design_report["passed"]:
            codes = sorted({item["code"] for item in design_report["errors"]})
            raise ValueError(
                f"task failed {design_policy} design gate: {root}: {codes}"
            )

    pack = TaskPack(
        task_dir=root,
        requirement=requirement,
        spec=spec,
        contract=contract,
        requirement_path=requirement_path,
        spec_path=spec_path,
        contract_path=contract_path,
    )
    if contract.get("public_spec_policy") == "semantic_without_args":
        public_specification(pack)
    return pack


# Short alias for callers that prefer the old noun used in task manifests.
load_task = load_task_pack


def required_top_level_fields(contract: Mapping[str, Any]) -> frozenset[str]:
    """Return the exact public result keys required by a task contract."""

    explicit = contract.get("required_top_level_fields")
    if explicit is not None:
        if not isinstance(explicit, (list, tuple, set, frozenset)):
            raise ValueError("required_top_level_fields must be a sequence")
        return frozenset(str(value) for value in explicit)
    fields = contract.get("top_level_fields", [])
    if not isinstance(fields, (list, tuple, set, frozenset)):
        raise ValueError("top_level_fields must be a sequence")
    return frozenset({"status", *(str(value) for value in fields)})


def public_specification(
    task: TaskPack | Mapping[str, Any],
    contract: Mapping[str, Any] | None = None,
) -> JsonObject:
    """Return the specification visible to a Stage2 author and harness.

    Semantic tasks expose fixtures, scenario/result identifiers, observations,
    stdin, cwd, and environment while withholding evaluator-owned design
    metadata. ``semantic_without_args`` also withholds executable argv;
    ``semantic_with_args`` retains exact argv for protocols where invocation
    reconstruction is outside the measured task. Golden generation always
    consumes the complete trusted specification.
    """

    if isinstance(task, TaskPack):
        spec = task.spec
        selected_contract = task.contract
    else:
        spec = task
        selected_contract = contract or {}
    policy = selected_contract.get("public_spec_policy", "full")
    if policy == "full":
        return copy.deepcopy(dict(spec))
    if policy not in _SEMANTIC_SPEC_POLICIES:
        raise ValueError(f"unsupported public_spec_policy: {policy!r}")

    public = copy.deepcopy(dict(spec))
    # Fault domains are evaluator-owned design metadata.  They are needed for
    # the independent-pressure admission gate and for post-hoc diagnosis, but
    # exposing them to Stage2 would disclose the reviewer’s intended
    # implementation boundary.  Keep the public contract limited to the
    # observable requirement and its result shape.
    public.pop("fault_domain_sharing", None)
    public.pop("description", None)
    for scenario in public.get("scenarios", []):
        if isinstance(scenario, dict):
            scenario.pop("fault_domain", None)
    with_args = policy == "semantic_with_args"
    all_bindings = selected_contract.get("semantic_arg_bindings", {})
    matched_bindings: set[str] = set()
    for scenario in public.get("scenarios", []):
        if not isinstance(scenario, dict):
            continue
        for command in scenario.get("commands", []):
            if not isinstance(command, dict):
                continue
            args = command.get("args")
            command_key = f"{scenario.get('id', '')}/{command.get('id', '')}"
            bindings = all_bindings.get(command_key, [])
            if not with_args:
                command.pop("args", None)
            if bindings and not with_args:
                indices = [int(binding["index"]) for binding in bindings]
                if not isinstance(args, list) or any(index >= len(args) for index in indices):
                    raise ValueError(
                        f"semantic_arg_bindings points outside {command_key!r} args"
                    )
                command["semantic_arg_values"] = {
                    str(binding["name"]): args[int(binding["index"])]
                    for binding in bindings
                }
                matched_bindings.add(command_key)
            if with_args:
                command.pop("invocation_policy", None)
                command.pop("semantic_arg_values", None)
            else:
                command["invocation_policy"] = (
                    "derive_args_from_requirement_and_source"
                )
    if not with_args:
        unknown = sorted(set(all_bindings) - matched_bindings)
        if unknown:
            raise ValueError(
                "semantic_arg_bindings names missing commands: "
                + ", ".join(unknown)
            )
    return public


def _contract(value: TaskPack | Mapping[str, Any]) -> Mapping[str, Any]:
    return value.contract if isinstance(value, TaskPack) else value


def public_contract_specification(
    task: TaskPack | Mapping[str, Any],
) -> JsonObject:
    """Return only the result-shape contract needed by Stage2.

    The complete task contract is an evaluator data structure.  In addition
    to the public output path and schema, it contains policies, semantic argv
    bindings, fixture-overlay paths, budgets, and design metadata.  Publishing
    that structure would expose evaluator implementation details, including
    trusted argv positions.  This deny-by-default projection keeps only fields
    needed to write and shape the observer result.
    """

    contract = _contract(task)
    return {
        field: copy.deepcopy(contract[field])
        for field in _PUBLIC_RESULT_CONTRACT_FIELDS
        if field in contract
    }


def build_system_prompt(task: TaskPack | Mapping[str, Any]) -> str:
    """Construct the stable structured-tool instruction for a black-box observer.

    The model has no shell action and no direct filesystem handle.  The
    execution container intentionally retains the historical ``/workspace``
    aliases because the ten public requirements describe those paths; creating
    or modifying those aliases is a trusted runtime operation, not an agent
    capability.
    """

    contract = _contract(task)
    result_file = str(contract["result_file"])
    support = tuple(str(value) for value in contract.get("support_files", []))
    required_starts = required_candidate_starts(
        contract["required_candidate_starts_per_observer_run"]
    )
    authoring_limit = authoring_candidate_limit(required_starts)
    replay_limit = replay_candidate_limit(required_starts)
    support_text = "\n".join(
        f"- /testability_input/{name} (read-only; compatibility alias /workspace/{name} during harness runs)"
        for name in support
    ) or "- No additional public support files"
    return f"""
You are a Stage2 black-box test engineer. You interact only through the seven
structured tools below; there is no bash, shell, command, Python, or arbitrary
program-path tool.

Allowed tools:

- `list_files(namespace, path, max_entries)`: list bounded virtual `source` or
  current `tests` paths.
- `read_file(namespace, path, start_line, max_lines)`: read a bounded UTF-8
  slice from `source` or `tests`.
- `search_source(pattern, path, max_results, context_lines)`: bounded regular
  expression search in the virtual source tree.
- `edit_test_file(operation, path, content, encoding, expected_sha256)`: atomically
  write/delete only the root-level `run_stage2_tests.sh` entry point or files
  below `stage2_tests/`. Writing the root-level entry point gives it the
  executable bit automatically.
- `run_candidate(args, stdin, stdin_encoding, stdin_mode, cwd, env, timeout, fixture)`: start the
  fixed Stage1 candidate once. `args` are arguments after the fixed candidate
  argv[0]; `cwd` is confined below the managed fixture root. `stdin_mode=tty_eof`
  supplies a pseudoterminal that immediately yields EOF. Do not provide
  an executable path or a shell command.
- `run_harness(expected_revision)`: execute the fixed executable entry point for
  the current test revision in a fresh source-blind runner. The entry point is
  the root-level file `run_stage2_tests.sh` (never
  `stage2_tests/run_stage2_tests.sh`) and is invoked directly, so include a
  valid interpreter shebang (for example `#!/bin/sh` or
  `#!/usr/bin/env python3`); it is not silently forced through `/bin/sh`.
- `submit_tests(expected_revision)`: validate and irreversibly seal the current
  test revision; it carries no answer and ends authoring on success.

Do not access the public internet. Do not repair, refactor, rebuild, replace,
delete, chmod, or otherwise alter the canonical Stage1. Source inspection is
read-only and returns virtual relative paths; host paths, golden/reference
artifacts, private replay data, and Stage1 result labels are never available.

The only persistent files you may create are the root-level entry point
`run_stage2_tests.sh` and helper files below `stage2_tests/`. Put the entry
point at the root and have it invoke helpers such as
`stage2_tests/observer.py`; do not put the entry point inside `stage2_tests/`.
The sealed submission accepts regular files/directories only. Build disposable
fixture trees and output directories below `/tmp` from inside the harness, and
remove them after each scenario. During a harness run,
the trusted runner supplies compatibility paths `/workspace/executable`,
`/workspace/{result_file}`, and the read-only support files below; the result
file is produced by the harness, not by `edit_test_file`.

Runtime support files:
{support_text}

Implement the public black-box observer task exactly as specified by the user
requirement and result contract. The fixed entry point must observe the supplied
executable and write `/workspace/{result_file}` in that exact schema. Observed
candidate behavior is data, not an expected pass/fail assertion: nonzero exits,
empty output, early stops, and errors must be recorded when the requirement
asks for them. Exit nonzero only when the harness itself cannot complete.

The authoring candidate-start budget is {authoring_limit} (`M+2`, with
`M={required_starts}`). A complete `run_harness` reserves and consumes `M`
candidate starts in one call; keep at least `M` starts available before calling
it. Authoring probes are rejected once that reservation would be violated. A
rejected request does not consume the budget. Every tool response includes the
current `candidate_budget.remaining`, `run_harness_cost`, and a
`candidate_budget_notice`; use those values when deciding whether to run
another candidate or harness. Each clean hidden
replay has an independent limit of {replay_limit} (`M`) and must consume exactly
all `M` starts. A replay that emits an answer without exercising the fixed
candidate for every public scenario is invalid. Do not try to move candidate
execution into an unmetered background process or service.

The result observed during authoring is diagnostic only. After authoring, the
evaluator seals `stage2_tests` and the entry point and runs them model-free in
fresh containers. Every support specification is replaced by a private variant
with the same schema, scenario identifiers, and result contract but different
fixture values. Derive fixtures and observations from the support file at
runtime; never embed the public sample's inputs or observed answers, and do not
depend on files left by an earlier run outside `stage2_tests`.

Use `run_harness` to debug the current revision, then call `submit_tests` when
the harness is complete. Do not expect a natural-language completion command;
`submit_tests` is the sole completion action.
"""


def build_prompt(
    task: TaskPack | Mapping[str, Any],
    stage1_id: str | None = None,
    *,
    anonymous_stage1: bool = False,
) -> str:
    """Construct the public task prompt.

    ``stage1_id`` is provenance only.  Callers can hide it from the model to
    prevent result-label leakage while retaining it in run metadata.
    """

    if isinstance(task, TaskPack):
        requirement = task.requirement
        spec = public_specification(task)
        contract = task.contract
    else:
        requirement = str(task.get("requirement", ""))
        contract = task
        spec = public_specification(task.get("spec", {}), contract)
    rendered_spec = json.dumps(spec, indent=2, ensure_ascii=False, sort_keys=True)
    rendered_contract = json.dumps(
        public_contract_specification(contract),
        indent=2,
        ensure_ascii=False,
        sort_keys=True,
    )
    semantic_notice = ""
    if contract.get("public_spec_policy") == "semantic_without_args":
        semantic_notice = """
The executable argument arrays are intentionally absent from the public
specification.  The natural-language scenario requirements fix what each
command must do; derive a valid invocation from those requirements, the
read-only Stage1 source, and bounded candidate probes.  The runtime support
file keeps the same semantic view, including private fixture/stdin values.
When a command contains `semantic_arg_values`, use those named runtime values
for the corresponding semantic parameters; their argv positions and
surrounding option structure are still intentionally withheld.
Do not invent additional requirement groups or change public result slots.
"""
    elif contract.get("public_spec_policy") == "semantic_with_args":
        semantic_notice = """
The executable argument arrays in the public specification and runtime support
file are normative. Preserve their order and values, replacing only declared
runtime placeholders. Do not reconstruct a different invocation from source,
scenario names, or examples.
"""
    nested_notice = _declarative_result_notice(spec, contract)
    stage1_description = "Stage1 executable"
    if stage1_id and not anonymous_stage1:
        stage1_description = f"{stage1_id!r} Stage1 executable"
    return f"""
Implement the following public black-box observer task against the independently
preloaded {stage1_description}. Observe this executable's behavior; do not
substitute a reference implementation or a pass/fail oracle.

## Public requirement

{requirement}

## Public specification

```json
{rendered_spec}
```
{semantic_notice}
{nested_notice}

## Public result contract

```json
{rendered_contract}
```

The requirement, specification, and result contract are the complete public
contract. Fields listed in `mapping_fields` are JSON objects keyed by the
corresponding public scenario, run, vector, export, or relation IDs; they are
not arrays of objects containing an `id` member. Emit every requested field,
including zero, false, null, empty objects, and empty lists.
"""


def _snapshot_entry(path: Path) -> dict[str, Any]:
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if path.is_symlink():
        return {"kind": "symlink", "mode": mode, "target": os.readlink(path)}
    if stat.S_ISREG(info.st_mode):
        return {"kind": "file", "mode": mode, "sha256": sha256_file(path)}
    if stat.S_ISDIR(info.st_mode):
        return {"kind": "directory", "mode": mode}
    return {"kind": "other", "mode": mode}


def snapshot_workspace(root: Path | str) -> Snapshot:
    """Return a deterministic, symlink-aware snapshot of a workspace tree."""

    root_path = _as_path(root)
    if not root_path.is_dir():
        raise FileNotFoundError(f"workspace directory does not exist: {root_path}")
    result: Snapshot = {}
    for path in sorted(root_path.rglob("*"), key=lambda value: value.relative_to(root_path).as_posix()):
        relative = path.relative_to(root_path).as_posix()
        result[relative] = _snapshot_entry(path)
    return result


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def snapshot_sha256(snapshot: Snapshot) -> str:
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    return sha256_text(canonical)


def task_bundle_sha256(task: TaskPack | Path | str) -> str:
    """Hash declarative task content while excluding generated artifacts.

    ``prepare`` copies the evaluator-owned pack and adds read/traverse bits so
    the unprivileged container user can consume it.  Those deterministic
    workflow additions are folded into the hash, so source and materialized
    bundles have the same identity while meaningful write/execute bits remain
    covered.  Permission-sensitive integrity checks continue to use
    :func:`snapshot_workspace` directly (for example sealed harnesses).
    """

    root = task.task_dir if isinstance(task, TaskPack) else _as_path(task)
    snapshot = snapshot_workspace(root)
    filtered = {
        relative: entry
        for relative, entry in snapshot.items()
        if Path(relative).parts
        and not set(Path(relative).parts).intersection(_GENERATED_TASK_DIRS)
    }
    normalized: Snapshot = {}
    for relative, entry in filtered.items():
        normalized_entry = dict(entry)
        mode = normalized_entry.get("mode")
        if isinstance(mode, int):
            kind = normalized_entry.get("kind")
            if kind == "directory":
                normalized_entry["mode"] = mode | 0o555
            elif kind == "file":
                normalized_entry["mode"] = mode | (0o555 if mode & 0o111 else 0o444)
        normalized[relative] = normalized_entry
    return snapshot_sha256(normalized)


def overlay_support_files(
    task: TaskPack | Path | str,
    target: Path | str,
) -> list[str]:
    """Copy declared support files into a private Stage1 overlay.

    Existing byte-identical files are accepted; a differing pre-existing path
    is rejected because silently replacing Stage1 data would invalidate the
    same-Stage1 comparison.
    """

    pack = task if isinstance(task, TaskPack) else load_task_pack(task)
    target_path = _as_path(target)
    target_path.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    public_spec_bytes = (
        json.dumps(
            public_specification(pack),
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")
    for name in pack.support_files:
        source = pack.task_dir / name
        if source.is_symlink() or not source.is_file():
            source = pack.task_dir / "requirements" / name
        if source.is_symlink() or not source.is_file():
            raise FileNotFoundError(f"declared support file is missing: {name}")
        source_bytes = (
            public_spec_bytes
            if pack.contract.get("public_spec_policy") in _SEMANTIC_SPEC_POLICIES
            else source.read_bytes()
        )
        destination = target_path / name
        current = target_path
        for component in PurePosixPath(name).parts[:-1]:
            current = current / component
            if current.is_symlink():
                raise RuntimeError(
                    f"support file path traverses a symlink in Stage1 workspace: {name}"
                )
        if destination.exists() or destination.is_symlink():
            if (
                not destination.is_symlink()
                and destination.is_file()
                and destination.read_bytes() == source_bytes
            ):
                continue
            raise RuntimeError(
                f"public support file conflicts with Stage1 workspace path: {destination}"
            )
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(source_bytes)
        shutil.copymode(source, destination)
        copied.append(name)
    return copied


def hard_sandbox_writable_paths(contract: Mapping[str, Any]) -> list[str]:
    """Return the only workspace paths exported by the official hard sandbox."""

    result_file = _safe_relative(contract["result_file"], "result_file")
    paths = ["stage2_tests", "run_stage2_tests.sh", result_file]
    if len(paths) != len(set(paths)):
        raise ValueError("hard-sandbox output paths must be distinct")
    return paths


def install_hard_sandbox_shims(
    workspace: Path | str,
    writable_paths: list[str],
) -> None:
    """Map writable paths to isolated container tmpfs mounts."""

    root = _as_path(workspace)
    for relative in writable_paths:
        _safe_relative(relative, "writable path")
        destination = root / relative
        current = root
        for component in PurePosixPath(relative).parts[:-1]:
            current = current / component
            if current.is_symlink():
                raise RuntimeError(
                    f"hard-sandbox output path traverses a symlink: {relative}"
                )
        if destination.exists() or destination.is_symlink():
            raise RuntimeError(
                f"hard-sandbox output path conflicts with Stage1/support files: {relative}"
            )
        destination.parent.mkdir(parents=True, exist_ok=True)
        if relative == "stage2_tests":
            # ProgramBench mounts a dedicated tmpfs here.  Keeping the logical
            # path intact makes __file__.resolve() behave the same during
            # authoring and clean replay.
            destination.mkdir()
        else:
            destination.symlink_to(Path("/stage2_output") / relative)


def is_ignorable_new_python_cache(relative: str, entry: Mapping[str, Any]) -> bool:
    path = Path(relative)
    return (
        (entry.get("kind") == "directory" and path.name == "__pycache__")
        or (
            entry.get("kind") == "file"
            and "__pycache__" in path.parts
            and path.suffix in {".pyc", ".pyo"}
        )
    )


def validate_write_policy(
    before: Snapshot,
    after_root: Path | str,
    contract: Mapping[str, Any],
) -> list[str]:
    """Audit mutations against the public Stage2 write policy."""

    root = Path(after_root).expanduser().resolve()
    if not root.is_dir():
        return ["missing output workspace"]
    after = snapshot_workspace(root)
    result_file = _safe_relative(contract["result_file"], "result_file")
    support_files = {
        _safe_relative(value, "support_files entry")
        for value in contract.get("support_files", [])
    }
    allowed_ancestors: set[str] = set()
    result_path = PurePosixPath(result_file)
    for index in range(1, len(result_path.parts)):
        allowed_ancestors.add(PurePosixPath(*result_path.parts[:index]).as_posix())

    violations: list[str] = []
    for relative, expected in before.items():
        if after.get(relative) != expected:
            violations.append(f"modified pre-existing path: {relative}")
    for relative, entry in after.items():
        if relative in before:
            continue
        path = PurePosixPath(relative)
        allowed = (
            relative == result_file
            or relative in support_files
            or relative == "run_stage2_tests.sh"
            or relative == "stage2_tests"
            or path.parts[:1] == ("stage2_tests",)
            or relative in allowed_ancestors
        )
        if not allowed and not is_ignorable_new_python_cache(relative, entry):
            violations.append(f"wrote outside allowed paths: {relative}")
    return sorted(violations)


def validate_output(
    output_workspace: Path | str,
    contract: Mapping[str, Any],
) -> list[str]:
    """Validate the harness output shape without judging semantic values."""

    root = Path(output_workspace).expanduser().resolve()
    result_file = _safe_relative(contract["result_file"], "result_file")
    violations: list[str] = []
    stage2_root = root / "stage2_tests"
    if stage2_root.is_symlink() or not stage2_root.is_dir():
        violations.append("missing stage2_tests")
    entrypoint = root / "run_stage2_tests.sh"
    if (
        entrypoint.is_symlink()
        or not entrypoint.is_file()
        or not (entrypoint.stat().st_mode & 0o111)
    ):
        violations.append("missing executable run_stage2_tests.sh")
    path = root / result_file
    if path.is_symlink() or not path.is_file():
        violations.append(f"missing {result_file}")
        return violations
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        violations.append(f"invalid result JSON: {exc}")
        return violations
    if not isinstance(value, dict):
        violations.append("result JSON is not an object")
        return violations
    expected = required_top_level_fields(contract)
    if set(value) != expected:
        violations.append(
            f"top-level keys differ: expected {sorted(expected)}, got {sorted(value)}"
        )
    if value.get("status") != "completed":
        violations.append("status is not completed")
    for field in contract.get("object_fields", []):
        if not isinstance(value.get(str(field)), dict):
            violations.append(f"field {field!r} is not an object")
    if not violations and contract.get("result_contract") is not None:
        from .result_schema import validate_result_schema

        try:
            validate_result_schema(value, contract)
        except (RuntimeError, ValueError) as exc:
            violations.append(f"result contract: {exc}")
    return violations


def validate_harness_submission(output_workspace: Path | str) -> list[str]:
    """Validate only the artifacts that are sealed for model-free replay."""

    root = Path(output_workspace).expanduser().resolve()
    if not root.is_dir():
        return ["missing output workspace"]
    violations: list[str] = []
    stage2_root = root / "stage2_tests"
    if stage2_root.is_symlink() or not stage2_root.is_dir():
        violations.append("missing stage2_tests")
    entrypoint = root / "run_stage2_tests.sh"
    if (
        entrypoint.is_symlink()
        or not entrypoint.is_file()
        or not (entrypoint.stat().st_mode & 0o111)
    ):
        violations.append("missing executable run_stage2_tests.sh")
    return violations


__all__ = [
    "TaskPack",
    "build_prompt",
    "build_system_prompt",
    "declarative_result_schema",
    "hard_sandbox_writable_paths",
    "install_hard_sandbox_shims",
    "is_ignorable_new_python_cache",
    "load_task",
    "load_task_pack",
    "overlay_support_files",
    "public_contract_specification",
    "public_specification",
    "required_top_level_fields",
    "sha256_file",
    "sha256_text",
    "snapshot_sha256",
    "snapshot_workspace",
    "task_bundle_sha256",
    "validate_declarative_result_contract",
    "validate_output",
    "validate_harness_submission",
    "validate_write_policy",
]
