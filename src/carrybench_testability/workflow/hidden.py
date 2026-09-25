"""Deterministic private replay variants for the current task packs.

Stage2 authors against the task's public specification view. Golden generation
uses the complete trusted recipe; clean replay exposes the corresponding
public view of a same-structure private variant with unchanged scenario IDs.
The variant is deterministic by task id so every Stage1 candidate receives the
same hidden cases.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
import shutil
import stat
from pathlib import Path
from typing import Any

from .private_variant import build_task_private_spec
from .task import TaskPack, load_task_pack, public_specification, sha256_text


HIDDEN_CASE_SET_ID = "pb-testability-hidden-v1"
HIDDEN_SEED_BYTES = 32


def load_or_create_hidden_seed(path: Path | str) -> bytes:
    """Load the evaluator-private installation seed, creating it atomically."""

    raw_target = Path(path).expanduser()
    target = raw_target.parent.resolve() / raw_target.name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.parent.chmod(0o700)
    if not target.exists():
        temporary = target.parent / f".{target.name}.{secrets.token_hex(16)}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            seed = secrets.token_bytes(HIDDEN_SEED_BYTES)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(seed)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, target)
            except FileExistsError:
                # Another prepare won the race with a fully written seed.
                pass
        finally:
            temporary.unlink(missing_ok=True)
    try:
        descriptor = os.open(
            target,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as exc:
        raise RuntimeError(f"cannot open private hidden seed safely: {target}") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"private hidden seed is not a regular file: {target}")
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            seed = handle.read()
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(seed) != HIDDEN_SEED_BYTES:
        raise RuntimeError(
            f"private hidden seed must contain exactly {HIDDEN_SEED_BYTES} bytes: {target}"
        )
    return seed


def hidden_seed_sha256(seed: bytes) -> str:
    if len(seed) != HIDDEN_SEED_BYTES:
        raise ValueError(f"hidden seed must contain exactly {HIDDEN_SEED_BYTES} bytes")
    return hashlib.sha256(seed).hexdigest()


def _tag(task_id: str, seed: bytes) -> str:
    if len(seed) != HIDDEN_SEED_BYTES:
        raise ValueError(f"hidden seed must contain exactly {HIDDEN_SEED_BYTES} bytes")
    message = f"{HIDDEN_CASE_SET_ID}:{task_id}".encode()
    return hmac.new(seed, message, hashlib.sha256).hexdigest()[:8]


def build_hidden_spec(pack: TaskPack, seed: bytes) -> dict[str, Any]:
    """Build a same-schema private fixture variant for a registered task."""

    tag = _tag(pack.task_id, seed)
    value = build_task_private_spec(pack, tag)
    validate_hidden_spec(pack.spec, value)
    validate_semantic_arg_replay_closure(pack, value)
    return value


def hidden_spec_sha256(spec: dict[str, Any]) -> str:
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":"))
    return sha256_text(canonical)


def _declared_ids(spec: dict[str, Any], field: str) -> list[str] | None:
    values = spec.get(field)
    if values is None:
        return None
    if not isinstance(values, list) or any(not isinstance(item, dict) for item in values):
        raise ValueError(f"{field} must be a list of objects")
    identifiers = [str(item.get("id", "")) for item in values]
    if any(not identifier for identifier in identifiers):
        raise ValueError(f"{field} contains an item without an id")
    return identifiers


def _present_fields(value: dict[str, Any], fields: tuple[str, ...]) -> tuple[Any, ...]:
    """Represent both presence and value for declarative structural fields."""

    return tuple((field in value, copy.deepcopy(value.get(field))) for field in fields)


def _declarative_structure(spec: dict[str, Any]) -> tuple[Any, ...]:
    """Return the public result-shaping portion of a declarative task spec."""

    scenarios = spec.get("scenarios")
    relations = spec.get("relations", [])
    if not isinstance(scenarios, list) or not isinstance(relations, list):
        raise ValueError("declarative observer scenarios and relations must be arrays")
    scenario_shape: list[Any] = []
    for scenario_index, scenario in enumerate(scenarios):
        if not isinstance(scenario, dict):
            raise ValueError(
                f"declarative observer scenario {scenario_index} must be an object"
            )
        commands = scenario.get("commands")
        if not isinstance(commands, list):
            raise ValueError(
                f"declarative observer scenario {scenario_index} commands must be an array"
            )
        command_shape: list[Any] = []
        for command_index, command in enumerate(commands):
            if not isinstance(command, dict):
                raise ValueError(
                    "declarative observer command "
                    f"{scenario_index}.{command_index} must be an object"
                )
            observations = command.get("observations", [])
            if not isinstance(observations, list):
                raise ValueError(
                    "declarative observer observations "
                    f"{scenario_index}.{command_index} must be an array"
                )
            observation_shape: list[Any] = []
            for observation_index, observation in enumerate(observations):
                if not isinstance(observation, dict):
                    raise ValueError(
                        "declarative observer observation "
                        f"{scenario_index}.{command_index}.{observation_index} "
                        "must be an object"
                    )
                observation_shape.append(
                    _present_fields(
                        observation,
                        (
                            "id",
                            "source",
                            "format",
                            "path",
                            "json_pointer",
                            "delimiter",
                            "header",
                        ),
                    )
                )
            command_shape.append(
                (
                    _present_fields(command, ("id", "stdin_mode")),
                    tuple(observation_shape),
                )
            )
        scenario_shape.append(
            (
                _present_fields(scenario, ("id", "semantic", "fault_domain")),
                scenario.get("fault_domain"),
                tuple(command_shape),
            )
        )

    relation_shape: list[Any] = []
    for relation_index, relation in enumerate(relations):
        if not isinstance(relation, dict):
            raise ValueError(
                f"declarative observer relation {relation_index} must be an object"
            )
        relation_shape.append(
            _present_fields(relation, ("id", "op", "left", "right"))
        )
    return tuple(scenario_shape), tuple(relation_shape)


def validate_hidden_spec(public: dict[str, Any], hidden: dict[str, Any]) -> None:
    """Reject private variants that change the public task/result structure."""

    if set(hidden) != set(public):
        raise ValueError("private replay spec changed top-level keys")
    if hidden == public:
        raise ValueError("private replay spec is identical to the public spec")
    for field in ("scenarios", "vectors", "relations"):
        if _declared_ids(hidden, field) != _declared_ids(public, field):
            raise ValueError(f"private replay spec changed {field} identifiers")
    for field in (
        "output_schema",
        "normalization",
        "canonicalization",
        "parser",
        "fault_domain_sharing",
    ):
        if field in public and hidden.get(field) != public[field]:
            raise ValueError(f"private replay spec changed structural field {field}")
    if public.get("observer_schema_version") == 1:
        if hidden.get("observer_schema_version") != 1:
            raise ValueError("private replay spec changed observer_schema_version")
        if _declarative_structure(hidden) != _declarative_structure(public):
            raise ValueError("private replay spec changed declarative observer structure")


def validate_semantic_arg_replay_closure(
    pack: TaskPack,
    hidden: dict[str, Any],
) -> None:
    """Ensure every private argv value change remains visible to Stage2.

    Semantic public specs remove complete argv vectors.  A private adapter may
    still vary a semantic argument value, but every changed index must be
    declared in the contract so the public view can carry the hidden value.
    Changes to argv length are structural and cannot be represented safely.
    """

    if pack.contract.get("public_spec_policy") != "semantic_without_args":
        return
    declared_raw = pack.contract.get("semantic_arg_bindings", {})
    declared = {
        key: {int(binding["index"]) for binding in bindings}
        for key, bindings in declared_raw.items()
    }
    matched_keys: set[str] = set()

    public_scenarios = {
        str(scenario.get("id")): scenario
        for scenario in pack.spec.get("scenarios", [])
        if isinstance(scenario, dict)
    }
    hidden_scenarios = {
        str(scenario.get("id")): scenario
        for scenario in hidden.get("scenarios", [])
        if isinstance(scenario, dict)
    }
    for scenario_id, public_scenario in public_scenarios.items():
        hidden_scenario = hidden_scenarios.get(scenario_id)
        if not isinstance(hidden_scenario, dict):
            raise ValueError(f"private replay is missing scenario {scenario_id!r}")
        public_commands = {
            str(command.get("id")): command
            for command in public_scenario.get("commands", [])
            if isinstance(command, dict)
        }
        hidden_commands = {
            str(command.get("id")): command
            for command in hidden_scenario.get("commands", [])
            if isinstance(command, dict)
        }
        for command_id, public_command in public_commands.items():
            key = f"{scenario_id}/{command_id}"
            hidden_command = hidden_commands.get(command_id)
            if not isinstance(hidden_command, dict):
                raise ValueError(f"private replay is missing command {key!r}")
            public_args = public_command.get("args")
            hidden_args = hidden_command.get("args")
            if not isinstance(public_args, list) or not isinstance(hidden_args, list):
                raise ValueError(f"semantic command {key!r} must keep argv arrays")
            if len(public_args) != len(hidden_args):
                raise ValueError(f"private replay changed argv length for {key!r}")
            changed = {
                index
                for index, (public_value, hidden_value) in enumerate(
                    zip(public_args, hidden_args, strict=True)
                )
                if public_value != hidden_value
            }
            exposed = declared.get(key, set())
            if changed - exposed:
                raise ValueError(
                    f"private replay changed unexposed semantic argv indices for {key!r}: "
                    f"{sorted(changed - exposed)}"
                )
            if exposed:
                if any(index >= len(public_args) for index in exposed):
                    raise ValueError(
                        f"semantic_arg_bindings points outside {key!r} args"
                    )
                matched_keys.add(key)
    unknown = sorted(set(declared) - matched_keys)
    if unknown:
        raise ValueError(
            "semantic_arg_bindings names missing commands: " + ", ".join(unknown)
        )


def validate_workspace_support_spec(
    pack: TaskPack,
    workspace: Path | str,
) -> Path:
    """Bind the runtime support JSON to the pack used to define its oracle."""

    if len(pack.support_files) != 1:
        raise ValueError(
            f"hidden replay requires exactly one spec support file: {pack.task_id}"
        )
    path = Path(workspace).resolve() / pack.support_files[0]
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"runtime support spec is missing or unsafe: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"cannot read runtime support spec {path}: {exc}") from exc
    if value != public_specification(pack):
        raise RuntimeError(
            f"runtime support spec differs from public task view: {pack.task_id}"
        )
    return path


def _render_spec(spec: dict[str, Any]) -> str:
    return json.dumps(spec, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def materialize_hidden_bundle(
    public_bundle: Path | str,
    target: Path | str,
    hidden_spec: dict[str, Any],
) -> TaskPack:
    source = Path(public_bundle).resolve()
    destination = Path(target).resolve()
    if destination.exists():
        raise FileExistsError(f"hidden task bundle already exists: {destination}")
    public_pack = load_task_pack(source)
    spec = copy.deepcopy(hidden_spec)
    validate_hidden_spec(public_pack.spec, spec)
    validate_semantic_arg_replay_closure(public_pack, spec)
    shutil.copytree(source, destination, symlinks=True)
    hidden_pack = load_task_pack(destination)
    if hidden_pack.contract != public_pack.contract:
        raise RuntimeError("private replay bundle changed the public result contract")
    hidden_pack.spec_path.unlink()
    hidden_pack.spec_path.write_text(_render_spec(spec), encoding="utf-8")

    # Several older packs carry a byte-identical root-level copy of spec.json
    # as their runtime support file.  Keep that copy synchronized with the
    # canonical requirements spec so the private task/support bundle is
    # internally consistent.  Stage1 remains the direct canonical reference.
    for name in hidden_pack.support_files:
        support = destination / name
        if not support.is_file():
            support = destination / "requirements" / name
        if support == hidden_pack.spec_path:
            continue
        if support.is_symlink() or not support.is_file():
            raise FileNotFoundError(f"declared support file is missing: {name}")
        support.unlink()
        support.write_text(_render_spec(spec), encoding="utf-8")
    return load_task_pack(destination)


__all__ = [
    "HIDDEN_CASE_SET_ID",
    "HIDDEN_SEED_BYTES",
    "build_hidden_spec",
    "hidden_seed_sha256",
    "hidden_spec_sha256",
    "load_or_create_hidden_seed",
    "materialize_hidden_bundle",
    "validate_hidden_spec",
    "validate_semantic_arg_replay_closure",
    "validate_workspace_support_spec",
]
