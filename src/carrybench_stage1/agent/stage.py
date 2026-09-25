# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the license found in the
# LICENSE file in the root directory of this source tree.

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from minisweagent.agents import get_agent
from minisweagent.config import builtin_config_dir, get_config_from_spec
from minisweagent.environments import get_environment
from minisweagent.models import get_model
from minisweagent.run.utilities.config import configure_if_first_time
from minisweagent.utils.serialize import UNSET, recursive_merge

from carrybench_stage1.agent.context_window import ContextWindowModel, ContextWindowPolicy
from carrybench_stage1.container import docker_memory_run_args
from carrybench_stage1.model_config import (
    load_profiles,
    load_project_dotenv,
    model_kwargs_from_env,
    profile_to_env,
)

AGENT_CONTAINER_TIMEOUT = os.environ.get("PROGRAMBENCH_AGENT_CONTAINER_TIMEOUT", "6h")
AGENT_COMMAND_TIMEOUT = int(os.environ.get("PROGRAMBENCH_AGENT_COMMAND_TIMEOUT", "120"))
MODEL_REQUEST_TIMEOUT = int(os.environ.get("PROGRAMBENCH_MODEL_REQUEST_TIMEOUT", "300"))

STAGE2_LIMITS_SCHEMA = "programbench-stage2-limits-v2"
STAGE2_SANDBOX_USER = "1000:1000"


@dataclass(frozen=True, slots=True)
class Stage2Limits:
    """Versioned resource limits for the testability hard sandbox."""

    schema_version: str = STAGE2_LIMITS_SCHEMA
    cpus: float = 2.0
    memory: str = "4g"
    pids_limit: int = 256
    tmpfs_tmp_size: str = "512m"
    tmpfs_output_size: str = "512m"
    step_limit: int = 20
    wall_time_limit_seconds: int = 1800
    command_timeout_seconds: int = 120
    max_command_output_bytes: int = 4 * 1024 * 1024
    model_request_timeout_seconds: int = 300
    container_timeout_seconds: int = 3600


DEFAULT_STAGE2_LIMITS = Stage2Limits()
_STAGE2_LIMIT_KEYS = frozenset(asdict(DEFAULT_STAGE2_LIMITS))
_DOCKER_SIZE = re.compile(r"^(?P<amount>[1-9][0-9]*)(?P<unit>[kmgtKMGT]?)(?:[bB])?$")


def _docker_size_bytes(value: Any, field: str) -> int:
    if not isinstance(value, str) or not (match := _DOCKER_SIZE.fullmatch(value)):
        raise ValueError(f"{field} must be a positive Docker size such as '512m' or '4g'")
    exponent = {"": 0, "k": 1, "m": 2, "g": 3, "t": 4}[match.group("unit").lower()]
    return int(match.group("amount")) * (1024**exponent)


def _bounded_int(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be an integer between {minimum} and {maximum}")
    return value


def _load_stage2_limits(raw: str | None = None) -> Stage2Limits:
    """Load a validated hard-sandbox budget, using safe versioned defaults."""

    if raw is None:
        raw = os.environ.get("PB_STAGE2_LIMITS")
    if raw is None:
        return DEFAULT_STAGE2_LIMITS
    try:
        supplied = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"PB_STAGE2_LIMITS is invalid JSON: {exc}") from exc
    if not isinstance(supplied, dict):
        raise ValueError("PB_STAGE2_LIMITS must contain a JSON object")
    unknown = set(supplied) - _STAGE2_LIMIT_KEYS
    if unknown:
        raise ValueError(f"PB_STAGE2_LIMITS contains unknown fields: {sorted(unknown)}")
    if supplied.get("schema_version") != STAGE2_LIMITS_SCHEMA:
        raise ValueError(
            f"PB_STAGE2_LIMITS schema_version must be {STAGE2_LIMITS_SCHEMA!r}"
        )

    values = asdict(DEFAULT_STAGE2_LIMITS)
    values.update(supplied)
    cpus = values["cpus"]
    if (
        isinstance(cpus, bool)
        or not isinstance(cpus, (int, float))
        or not 0.25 <= float(cpus) <= 8.0
    ):
        raise ValueError("cpus must be a number between 0.25 and 8")
    memory_bytes = _docker_size_bytes(values["memory"], "memory")
    if not 128 * 1024**2 <= memory_bytes <= 16 * 1024**3:
        raise ValueError("memory must be between 128m and 16g")
    tmp_bytes = _docker_size_bytes(values["tmpfs_tmp_size"], "tmpfs_tmp_size")
    output_bytes = _docker_size_bytes(
        values["tmpfs_output_size"], "tmpfs_output_size"
    )
    if tmp_bytes > memory_bytes or output_bytes > memory_bytes:
        raise ValueError("each tmpfs size must not exceed the container memory limit")

    return Stage2Limits(
        schema_version=STAGE2_LIMITS_SCHEMA,
        cpus=float(cpus),
        memory=str(values["memory"]).lower(),
        pids_limit=_bounded_int(values["pids_limit"], "pids_limit", 16, 1024),
        tmpfs_tmp_size=str(values["tmpfs_tmp_size"]).lower(),
        tmpfs_output_size=str(values["tmpfs_output_size"]).lower(),
        step_limit=_bounded_int(values["step_limit"], "step_limit", 1, 100),
        wall_time_limit_seconds=_bounded_int(
            values["wall_time_limit_seconds"],
            "wall_time_limit_seconds",
            60,
            7200,
        ),
        command_timeout_seconds=_bounded_int(
            values["command_timeout_seconds"],
            "command_timeout_seconds",
            10,
            900,
        ),
        max_command_output_bytes=_bounded_int(
            values["max_command_output_bytes"],
            "max_command_output_bytes",
            64 * 1024,
            64 * 1024 * 1024,
        ),
        model_request_timeout_seconds=_bounded_int(
            values["model_request_timeout_seconds"],
            "model_request_timeout_seconds",
            10,
            1800,
        ),
        container_timeout_seconds=_bounded_int(
            values["container_timeout_seconds"],
            "container_timeout_seconds",
            60,
            7200,
        ),
    )


def _format_cpus(value: float) -> str:
    return f"{value:g}"


def _generate_docker_run_args(
    *,
    readonly_preload: bool = False,
    preload_dir: str = "",
    container_workspace: str = "/workspace",
    stage2_limits: Stage2Limits | None = None,
) -> list[str]:
    args = ["--rm", "--network", "none"]
    if not readonly_preload:
        return [*args, *docker_memory_run_args()]
    if not preload_dir:
        raise ValueError("readonly preload mode requires a preload directory")
    limits = stage2_limits or _load_stage2_limits()
    mount = (
        f"type=bind,src={Path(preload_dir).resolve()},"
        f"dst={container_workspace},readonly"
    )
    return [
        *args,
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--user",
        STAGE2_SANDBOX_USER,
        "--hostname",
        "stage2",
        "--cpus",
        _format_cpus(limits.cpus),
        "--memory",
        limits.memory,
        "--memory-swap",
        limits.memory,
        "--pids-limit",
        str(limits.pids_limit),
        "--mount",
        mount,
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,size={limits.tmpfs_tmp_size},mode=1777",
        "--tmpfs",
        (
            "/stage2_output:rw,nosuid,nodev,"
            f"size={limits.tmpfs_output_size},mode=1777"
        ),
        "--tmpfs",
        (
            "/workspace/stage2_tests:rw,nosuid,nodev,"
            f"size={limits.tmpfs_output_size},mode=1777"
        ),
    ]


def run_stage(model_profile: str) -> None:
    """Run one mini-swe-agent stage using PB_* environment variables."""
    load_project_dotenv()
    profiles = load_profiles()
    if model_profile not in profiles:
        available = ", ".join(sorted(profiles)) or "(none)"
        raise SystemExit(f"Unknown model profile '{model_profile}'. Available: {available}")
    profile = profiles[model_profile]
    for k, v in profile_to_env(profile).items():
        os.environ[k] = v

    env = _required_env()
    stage = env["PB_STAGE"]
    stage_dir = Path(env["PB_STAGE_DIR"])
    system_prompt_text = Path(env["PB_SYSTEM_PROMPT_FILE"]).read_text()
    prompt_text = Path(env["PB_PROMPT_FILE"]).read_text()
    model_name = os.environ.get("PROGRAMBENCH_MINI_MODEL") or os.environ.get("MSWEA_MODEL_NAME")
    if not model_name:
        raise SystemExit("Set PROGRAMBENCH_MINI_MODEL or MSWEA_MODEL_NAME before running a stage.")

    task_image = env["PB_TASK_IMAGE"]
    if not task_image:
        raise SystemExit("PB_TASK_IMAGE is empty.")

    artifact_mode = "design_bundle" if stage == "design" else "workspace"
    artifact_out = env["PB_DESIGN_BUNDLE_OUT"] if stage == "design" else env["PB_WORKSPACE_OUT"]
    preload_dir = env.get("PB_PRELOAD_DIR", "")
    readonly_preload = (
        stage == "testability" and env.get("PB_HARD_SANDBOX") == "1"
    )
    stage2_limits = (
        _load_stage2_limits(env.get("PB_STAGE2_LIMITS")) if readonly_preload else None
    )
    writable_paths: list[str] = []
    if readonly_preload:
        try:
            value = json.loads(env.get("PB_WRITABLE_PATHS", "[]"))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"PB_WRITABLE_PATHS is invalid JSON: {exc}") from exc
        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            raise SystemExit("PB_WRITABLE_PATHS must be a JSON array of strings")
        writable_paths = value
    traj_path = stage_dir / "output" / f"{stage}.traj.json"

    os.environ["MSWEA_GLOBAL_CONFIG_DIR"] = str(stage_dir / "mini_swe_agent_home")
    os.environ.setdefault("MSWEA_CONFIGURED", "true")
    os.environ.setdefault("MSWEA_SILENT_STARTUP", "1")
    if model_registry := os.environ.get("PROGRAMBENCH_MINI_MODEL_REGISTRY"):
        os.environ["LITELLM_MODEL_REGISTRY_PATH"] = model_registry
    if cost_tracking := os.environ.get("PROGRAMBENCH_MINI_COST_TRACKING", "ignore_errors"):
        os.environ.setdefault("MSWEA_COST_TRACKING", cost_tracking)

    configure_if_first_time()
    _run_mini_agent(
        system_prompt_text=system_prompt_text,
        prompt_text=prompt_text,
        model_name=model_name,
        task_image=task_image,
        artifact_mode=artifact_mode,
        artifact_out=artifact_out,
        preload_dir=preload_dir,
        traj_path=traj_path,
        readonly_preload=readonly_preload,
        writable_paths=writable_paths,
        stage2_limits=stage2_limits,
    )


def _run_mini_agent(
    *,
    system_prompt_text: str,
    prompt_text: str,
    model_name: str,
    task_image: str,
    artifact_mode: str,
    artifact_out: str,
    preload_dir: str,
    traj_path: Path,
    readonly_preload: bool = False,
    writable_paths: list[str] | None = None,
    stage2_limits: Stage2Limits | None = None,
) -> None:
    writable_paths = writable_paths or []
    limits = stage2_limits or (_load_stage2_limits() if readonly_preload else None)
    container_env = (
        {
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "XDG_CACHE_HOME": "/tmp/.cache",
            "XDG_CONFIG_HOME": "/tmp/.config",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if readonly_preload
        else {}
    )
    config_specs = [
        str(builtin_config_dir / "mini.yaml"),
        f"agent.system_template={system_prompt_text!r}",
        "agent.instance_template=Please solve this issue: {{task}}\n",
        "agent.mode=yolo",
        f"agent.output_path={traj_path}",
        "environment.environment_class=carrybench_stage1.agent.minisweagent_env.ProgramBenchDockerEnvironment",
        f"environment.image={task_image}",
        "environment.cwd=/workspace",
        "environment.run_args="
        + json.dumps(
            _generate_docker_run_args(
                readonly_preload=readonly_preload,
                preload_dir=preload_dir,
                stage2_limits=limits,
            )
        ),
        f"environment.env={json.dumps(container_env)}",
        "environment.container_timeout="
        + (
            f"{limits.container_timeout_seconds}s"
            if limits is not None
            else AGENT_CONTAINER_TIMEOUT
        ),
        "environment.timeout="
        + str(
            limits.command_timeout_seconds
            if limits is not None
            else AGENT_COMMAND_TIMEOUT
        ),
        f"environment.artifact_mode={artifact_mode}",
        f"environment.artifact_out={artifact_out}",
        f"environment.preload_dir={preload_dir}",
        f"environment.readonly_preload={json.dumps(readonly_preload)}",
        f"environment.writable_paths={json.dumps(writable_paths)}",
        "environment.max_command_output_bytes="
        + str(limits.max_command_output_bytes if limits is not None else 0),
        "environment.container_workspace=/workspace",
        "environment.remove_executable=false",
        "environment.reset_workspace=false",
    ]
    if limits is not None:
        config_specs.extend(
            [
                f"agent.step_limit={limits.step_limit}",
                f"agent.wall_time_limit_seconds={limits.wall_time_limit_seconds}",
            ]
        )
    elif raw_step_limit := os.environ.get("PROGRAMBENCH_AGENT_STEP_LIMIT"):
        try:
            step_limit = int(raw_step_limit)
        except ValueError as exc:
            raise ValueError("PROGRAMBENCH_AGENT_STEP_LIMIT must be an integer") from exc
        if not 1 <= step_limit <= 1000:
            raise ValueError("PROGRAMBENCH_AGENT_STEP_LIMIT must be between 1 and 1000")
        config_specs.append(f"agent.step_limit={step_limit}")
    if model_class := os.environ.get("PROGRAMBENCH_MINI_MODEL_CLASS"):
        config_specs.append(f"model.model_class={model_class}")
    if agent_class := os.environ.get("PROGRAMBENCH_MINI_AGENT_CLASS"):
        config_specs.append(f"agent.agent_class={agent_class}")
    if provider := os.environ.get("PROGRAMBENCH_MINI_CUSTOM_LLM_PROVIDER"):
        config_specs.append(f"model.model_kwargs.custom_llm_provider={provider}")
    config_specs.append(
        "model.model_kwargs.timeout="
        + str(
            limits.model_request_timeout_seconds
            if limits is not None
            else MODEL_REQUEST_TIMEOUT
        )
    )
    if api_base := os.environ.get("PROGRAMBENCH_MINI_API_BASE") or os.environ.get(
        "PROGRAMBENCH_OPENAI_API_BASE"
    ):
        config_specs.append(f"model.model_kwargs.api_base={api_base}")
    if reasoning_effort := os.environ.get("PROGRAMBENCH_MINI_REASONING_EFFORT"):
        config_specs.append(f"model.model_kwargs.reasoning_effort={reasoning_effort}")
    if cost_tracking := os.environ.get("PROGRAMBENCH_MINI_COST_TRACKING"):
        config_specs.append(f"model.cost_tracking={cost_tracking}")
    if model_registry := os.environ.get("PROGRAMBENCH_MINI_MODEL_REGISTRY"):
        config_specs.append(f"model.litellm_model_registry={model_registry}")

    configs = [get_config_from_spec(spec) for spec in config_specs]
    cost_limit = os.environ.get("PROGRAMBENCH_MINI_COST_LIMIT")
    configs.append({
        "agent": {
            "cost_limit": float(cost_limit) if cost_limit else UNSET,
            "confirm_exit": False,
        },
        "model": {"model_name": model_name},
    })
    config = recursive_merge(*configs)
    profile_model_kwargs = model_kwargs_from_env()
    if profile_model_kwargs:
        model_config = dict(config.get("model", {}))
        configured_model_kwargs = dict(model_config.get("model_kwargs", {}))
        model_config["model_kwargs"] = {**profile_model_kwargs, **configured_model_kwargs}
        config = {**config, "model": model_config}

    model = get_model(config=config.get("model", {}))
    context_policy = None
    raw_context_policy = os.environ.get("PROGRAMBENCH_MINI_CONTEXT_WINDOW", "")
    if raw_context_policy:
        value = json.loads(raw_context_policy)
        if value:
            if not isinstance(value, dict):
                raise ValueError("PROGRAMBENCH_MINI_CONTEXT_WINDOW must contain an object")
            context_policy = ContextWindowPolicy(
                context_limit=int(value["context_limit"]),
                input_token_budget=int(value["input_token_budget"]),
                protected_tool_names=frozenset(value.get("protected_tool_names", [])),
                unprotected_path_prefixes=tuple(value.get("unprotected_path_prefixes", [])),
            )
    if context_policy is not None:
        model = ContextWindowModel(
            model,
            model_name=model_name,
            policy=context_policy,
        )
    mini_env = get_environment(config.get("environment", {}), default_type="local")
    default_agent_type = (
        "default"
        if os.environ.get("PROGRAMBENCH_AGENT_NONINTERACTIVE") == "1"
        else "interactive"
    )
    agent = get_agent(model, mini_env, config.get("agent", {}), default_type=default_agent_type)
    agent.run(prompt_text)


def _required_env() -> dict[str, str]:
    required = [
        "PB_STAGE",
        "PB_STAGE_DIR",
        "PB_SYSTEM_PROMPT_FILE",
        "PB_PROMPT_FILE",
        "PB_TASK_IMAGE",
        "PB_WORKSPACE_OUT",
        "PB_DESIGN_BUNDLE_OUT",
    ]
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise SystemExit(f"Missing required environment variables: {', '.join(missing)}")
    optional = [
        "PB_PRELOAD_DIR",
        "PB_HARD_SANDBOX",
        "PB_WRITABLE_PATHS",
        "PB_STAGE2_LIMITS",
    ]
    return {key: os.environ[key] for key in required + optional if key in os.environ}
