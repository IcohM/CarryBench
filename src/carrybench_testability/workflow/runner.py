"""Run one structured Stage2 testability attempt.

This module is the model-facing half of both the current coverage-only
workflow and the deprecated correctness-observer workflow. It deliberately
does not use ProgramBench's generic shell environment or its private stage
helpers.  A model receives only the seven tool schemas through
``TestabilityToolEnvironment``; the canonical Stage1 tree is opened read-only by
``Stage1Reference`` and execution is delegated to ``AttemptRuntime``.

The workflow layer owns scheduling and replay.  This function owns one attempt's
prompt/trajectory/metadata and exports the sealed test harness when the agent
calls ``submit_tests``.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterator, Mapping

# Resolve ProgramBench from this checkout rather than the caller's cwd.  The
# public model/profile helpers are retained; private shell-stage helpers are not.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = SOURCE_ROOT.parent
PROGRAMBENCH_ROOT = WORKSPACE_ROOT
PROGRAMBENCH_SRC = SOURCE_ROOT
if str(PROGRAMBENCH_SRC) not in sys.path:
    sys.path.insert(0, str(PROGRAMBENCH_SRC))

from minisweagent.agents import get_agent  # noqa: E402
from minisweagent.exceptions import Submitted  # noqa: E402
from minisweagent.models import get_model  # noqa: E402
from minisweagent.run.utilities.config import configure_if_first_time  # noqa: E402
from carrybench_stage1.model_config import (  # noqa: E402
    load_profiles,
    load_project_dotenv,
    model_kwargs_from_env,
    profile_to_env,
)

from .attempt_runtime import AttemptRuntime, AttemptRuntimeError  # noqa: E402
from .coverage_protocol import (  # noqa: E402
    PROTOCOL_MODE as COVERAGE_PROTOCOL_MODE,
    PROTOCOL_VERSION as COVERAGE_PROTOCOL_VERSION,
    canonical_json_sha256,
    validate_measurement_policy,
)
from .coverage_errors import CoverageArtifactContractError  # noqa: E402
from .coverage_runtime_policy import (  # noqa: E402
    HARNESS_EXECUTION_VERSION,
    SANDBOX_VERSION,
    execution_limits,
    executor_security,
    harness_execution_limits,
    sandbox_compatibility,
    source_limits,
    stage2_limits,
    submission_limits,
    tool_policy,
)
from .coverage_task import (  # noqa: E402
    CoverageTask,
    build_coverage_prompt,
    build_coverage_system_prompt,
)
from .execution_meter import verify_ledger_seal  # noqa: E402
from .golden_cost_constants import (  # noqa: E402
    FIXED_LAUNCHER as GOLDEN_COST_FIXED_LAUNCHER,
    PROTOCOL_MODE as GOLDEN_COST_PROTOCOL_MODE,
)
from .identity import (  # noqa: E402
    require_current_coverage_stage2_identity,
    require_current_stage2_identity,
)
from .resource_cleanup import (  # noqa: E402
    AUTHORING_TEMP_SCHEMA,
    OWNER_TOKEN_PATTERN,
    ResourceCleanupError,
    create_managed_temp_directory,
    reap_managed_temp_directories,
    remove_owned_directory,
)
from .resource_pool import GLOBAL_RESOURCE_POOL  # noqa: E402
from .stage1_reference import (  # noqa: E402
    Stage1Reference,
    docker_executable_sha256,
)
from .submission_store import SubmissionStore  # noqa: E402
from .tool_environment import TestabilityToolEnvironment  # noqa: E402

if TYPE_CHECKING:
    from .task import TaskPack


STAGE2_IDENTITY_REQUIRED_SCHEMA = "pb-testability-stage2-identity-v3"
STAGE2_ATTEMPT_SCHEMA = "pb-testability-stage2-attempt-v6"
COVERAGE_STAGE2_ATTEMPT_SCHEMA = "pb-testability-coverage-stage2-attempt-v2"
WRITE_POLICY_VERSION = "v5-structured-submission-store"
_IMAGE_ID = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
_MISSING = object()
_AUTHORING_TEMP_PATTERN = re.compile(
    rf"^pbts-authoring-(?P<owner>{OWNER_TOKEN_PATTERN})-[0-9a-f]{{32}}$"
)
COVERAGE_SUPPORT_ROOT = PROJECT_ROOT / "tasks" / "coverage_only"

# ``profile_to_env`` intentionally omits empty optional fields.  In a
# long-lived worker that omission would leave a previous profile's API base,
# request registry, or reasoning setting in ``os.environ`` and make the next
# attempt differ from its frozen identity.  Clear every model-config variable
# before applying the already-resolved profile; unrelated process variables
# (for example a site-wide HTTP proxy) remain untouched on purpose.
_PROFILE_ENV_KEYS = frozenset(
    {
        "PROGRAMBENCH_MINI_MODEL",
        "PROGRAMBENCH_MINI_CUSTOM_LLM_PROVIDER",
        "PROGRAMBENCH_MINI_COST_LIMIT",
        "PROGRAMBENCH_MINI_COST_TRACKING",
        "PROGRAMBENCH_MINI_MODEL_KWARGS",
        "PROGRAMBENCH_MINI_API_BASE",
        "PROGRAMBENCH_MINI_MODEL_CLASS",
        "PROGRAMBENCH_MINI_REASONING_EFFORT",
        "PROGRAMBENCH_MINI_MODEL_REGISTRY",
        "PROGRAMBENCH_OPENAI_API_KEY",
        "OPENAI_API_KEY",
        "PROGRAMBENCH_OPENAI_API_BASE",
        "OPENAI_API_BASE",
        "PROGRAMBENCH_ANTHROPIC_API_KEY",
        "ANTHROPIC_API_KEY",
        "PROGRAMBENCH_ANTHROPIC_API_BASE",
    }
)

# Compatibility name for the retired correctness workflow and existing callers.
Stage2ArtifactContractError = CoverageArtifactContractError


def _resolve_support_bundle(
    pack: "TaskPack",
    support_bundle: Path | str | None,
) -> Path:
    """Resolve the model-visible bundle and reject trusted-spec fallbacks."""

    from .hidden import validate_workspace_support_spec

    requires_public_bundle = pack.contract.get("public_spec_policy") in {
        "semantic_with_args",
        "semantic_without_args",
    }
    if support_bundle is None:
        if requires_public_bundle:
            if (
                pack.contract.get("public_spec_policy")
                == "semantic_without_args"
            ):
                raise ValueError(
                    "semantic_without_args tasks require an explicit "
                    "anonymized support bundle"
                )
            raise ValueError(
                "semantic_with_args tasks require an explicit public "
                "support bundle"
            )
        bundle = pack.task_dir
    else:
        bundle = Path(support_bundle).expanduser().resolve(strict=True)
    if not bundle.is_dir():
        raise ValueError(f"support bundle is not a directory: {bundle}")
    if requires_public_bundle:
        validate_workspace_support_spec(pack, bundle)
    return bundle


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def default_task_image(instance_id: str) -> str:
    """Return the historical local task-image tag used at preparation time."""

    return f"programbench/{instance_id.replace('__', '_1776_')}:task_cleanroom"


def _ensure_empty_attempt(attempt_dir: Path) -> None:
    if attempt_dir.exists() and any(attempt_dir.iterdir()):
        raise FileExistsError(f"refusing to reuse non-empty attempt directory: {attempt_dir}")
    attempt_dir.mkdir(parents=True, exist_ok=True)


def _json_sha256(value: Any) -> str:
    rendered = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest()


def _sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _bundle_sha256(bundle: Path) -> str:
    root = bundle.expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"bundle directory does not exist: {root}")
    snapshot: dict[str, dict[str, Any]] = {}
    for path in sorted(
        root.rglob("*"),
        key=lambda value: value.relative_to(root).as_posix(),
    ):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if stat.S_ISLNK(info.st_mode):
            entry: dict[str, Any] = {
                "kind": "symlink",
                "mode": mode,
                "target": os.readlink(path),
            }
        elif stat.S_ISREG(info.st_mode):
            entry = {
                "kind": "file",
                "mode": mode,
                "sha256": _sha256_file(path),
            }
        elif stat.S_ISDIR(info.st_mode):
            entry = {"kind": "directory", "mode": mode}
        else:
            entry = {"kind": "other", "mode": mode}
        snapshot[relative] = entry
    rendered = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    return _sha256_text(rendered)


def _remove_authoring_scratch(path: Path) -> None:
    """Remove disposable authoring state and verify that nothing remains."""

    remove_owned_directory(path)


def _reap_authoring_scratch() -> dict[str, Any]:
    """Recover dead authoring roots while the global attempt lock is held."""

    return reap_managed_temp_directories(
        Path(tempfile.gettempdir()),
        name_pattern=_AUTHORING_TEMP_PATTERN,
        schema=AUTHORING_TEMP_SCHEMA,
    )


def _execution_runtime_unavailable(
    environment: TestabilityToolEnvironment,
) -> bool:
    execution_tools = {"run_candidate", "run_harness"}
    diagnostics = environment.host_diagnostics().get("runtime_errors", [])
    execution_errors = [
        item
        for item in diagnostics
        if isinstance(item, dict) and item.get("tool") in execution_tools
    ]
    successes = environment.tool_usage().get("successes", {})
    successful_executions = sum(
        int(successes.get(tool, 0)) for tool in execution_tools
    )
    return bool(execution_errors) and successful_executions == 0


def _ledger_infrastructure_statuses(path: Path) -> tuple[str, ...]:
    ledger = verify_ledger_seal(path)
    statuses = {
        str(event.get("status"))
        for event in ledger.get("events", [])
        if isinstance(event, Mapping)
        and event.get("accepted") is True
        and event.get("status")
        in {"abandoned", "cleanup_failed", "launch_failed", "terminated_on_shutdown"}
    }
    if ledger.get("clean_shutdown") is not True:
        statuses.add("unclean_shutdown")
    return tuple(sorted(statuses))


def _resolve_image_id(image: str) -> str:
    """Resolve a prepared local tag without pulling or mutating an image."""

    if _IMAGE_ID.fullmatch(image):
        return image.lower()
    import subprocess

    completed = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if completed.returncode:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise ValueError(f"cannot resolve prepared task image {image!r}: {detail}")
    resolved = completed.stdout.strip()
    if not _IMAGE_ID.fullmatch(resolved):
        raise ValueError(f"docker returned an invalid image ID for {image!r}")
    return resolved.lower()


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(dict(value), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def _write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


@contextlib.contextmanager
def _profile_environment(profile: Any) -> Iterator[Any]:
    """Install one profile for model construction and restore the host exactly."""

    # Snapshotting the complete environment prevents API keys/proxy variables
    # from leaking to the next attempt in a long-lived worker.  The profile was
    # resolved before entering this context, so loading dotenv again here would
    # only reintroduce stale optional variables that the profile omits.
    before = dict(os.environ)
    try:
        for key in _PROFILE_ENV_KEYS:
            os.environ.pop(key, None)
        for key, value in profile_to_env(profile).items():
            os.environ[key] = str(value)
        yield profile
    finally:
        os.environ.clear()
        os.environ.update(before)


def _model_and_agent_config(
    *,
    profile: Any,
    stage2_identity: Mapping[str, Any],
    trajectory_path: Path,
    system_prompt: str,
    step_limit_override: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build only the model/agent config fields accepted by mini-swe-agent v2."""

    resolved_model = str(stage2_identity.get("resolved_model") or getattr(profile, "model", ""))
    if not resolved_model:
        raise ValueError("Stage2 profile has no resolved model name")
    wrapper = str(stage2_identity.get("model_wrapper", ""))
    if not wrapper:
        raise ValueError("Stage2 identity is missing model_wrapper")

    kwargs = dict(model_kwargs_from_env())
    kwargs["timeout"] = int(stage2_limits()["model_request_timeout_seconds"])
    api_base = os.environ.get("PROGRAMBENCH_MINI_API_BASE") or os.environ.get(
        "PROGRAMBENCH_OPENAI_API_BASE"
    )
    if api_base:
        kwargs["api_base"] = api_base
    provider = os.environ.get("PROGRAMBENCH_MINI_CUSTOM_LLM_PROVIDER")
    if provider:
        kwargs["custom_llm_provider"] = provider
    reasoning = os.environ.get("PROGRAMBENCH_MINI_REASONING_EFFORT")
    if reasoning:
        kwargs["reasoning_effort"] = reasoning

    registry = os.environ.get("PROGRAMBENCH_MINI_MODEL_REGISTRY")
    model_config: dict[str, Any] = {
        "model_name": resolved_model,
        "model_class": wrapper,
        "model_kwargs": kwargs,
        "cost_tracking": os.environ.get(
            "PROGRAMBENCH_MINI_COST_TRACKING",
            str(getattr(profile, "cost_tracking", "ignore_errors")),
        ),
    }
    if registry:
        model_config["litellm_model_registry"] = registry

    cost_limit = float(getattr(profile, "cost_limit", 0) or 0)
    # The benchmark's fixed step/wall limits are part of the protocol.  A
    # profile may still impose a lower monetary limit, but never a larger one.
    agent_config: dict[str, Any] = {
        "agent_class": "default",
        "system_template": system_prompt,
        "instance_template": "{{task}}",
        "output_path": trajectory_path,
        "step_limit": int(
            step_limit_override
            if step_limit_override is not None
            else stage2_limits()["step_limit"]
        ),
        "wall_time_limit_seconds": int(stage2_limits()["wall_time_limit_seconds"]),
        "cost_limit": cost_limit,
    }
    return model_config, agent_config


def _run_structured_agent(
    *,
    model_config: Mapping[str, Any],
    agent_config: Mapping[str, Any],
    environment: TestabilityToolEnvironment,
    prompt: str,
    continuation_step_limit: int | None = None,
) -> dict[str, Any]:
    """Construct and run mini-swe-agent; isolated as a seam for fake tests."""

    configure_if_first_time()
    model = get_model(config=dict(model_config))
    agent = get_agent(model, environment, dict(agent_config), default_type="default")
    if continuation_step_limit is not None:
        initial_step_limit = int(agent.config.step_limit)
        if continuation_step_limit < initial_step_limit:
            raise ValueError("continuation step limit cannot shrink the agent limit")

        def activate_continuation_steps() -> None:
            agent.config.step_limit = continuation_step_limit

        environment.set_continuation_activation_callback(
            activate_continuation_steps
        )
    result = agent.run(prompt)
    return result if isinstance(result, dict) else {"result": result}


def _submitted_extra(exc: Submitted) -> dict[str, Any]:
    """Extract mini-swe's structured submission payload without trusting text."""

    messages = getattr(exc, "messages", ())
    if isinstance(messages, (list, tuple)):
        for message in reversed(messages):
            if isinstance(message, Mapping):
                value = message.get("extra")
                if isinstance(value, Mapping):
                    return dict(value)
    # Retain compatibility with older mini-swe-agent exception layouts.
    args = getattr(exc, "args", ())
    if args and isinstance(args[0], Mapping):
        value = args[0].get("extra")
        if isinstance(value, Mapping):
            return dict(value)
    return {}


def _redact_trajectory_host_metadata(path: Path) -> dict[str, Any]:
    """Remove host paths and request kwargs from mini-swe's persisted config."""

    if not path.is_file():
        return {"status": "not_created", "output_path_redacted": False}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AttemptRuntimeError("Stage2 trajectory is not valid JSON") from exc
    if not isinstance(value, dict):
        raise AttemptRuntimeError("Stage2 trajectory is not a JSON object")
    info = value.get("info")
    config = info.get("config") if isinstance(info, Mapping) else None
    output_path_redacted = False
    model_config_redacted = False
    runtime_ledger_redacted = False
    if isinstance(config, dict):
        agent = config.get("agent")
        if isinstance(agent, dict) and "output_path" in agent:
            agent["output_path"] = "trajectory.json"
            output_path_redacted = True
        model = config.get("model")
        if isinstance(model, dict):
            removed = False
            for key in ("model_kwargs", "litellm_model_registry"):
                if key in model:
                    model.pop(key, None)
                    removed = True
            if removed:
                model["model_kwargs_redacted"] = True
                model_config_redacted = True
    testability = info.get("testability") if isinstance(info, Mapping) else None
    runtime = testability.get("runtime") if isinstance(testability, Mapping) else None
    if isinstance(runtime, dict) and "ledger" in runtime:
        # ``AttemptRuntime.serialize`` intentionally keeps the absolute path
        # for host-side metadata.  The same object is also embedded by
        # mini-swe-agent in trajectory.json, which is an agent-facing artifact
        # and must not disclose attempt/result-label directories.
        runtime["ledger"] = f"ledgers/{runtime.get('phase', 'authoring')}.json"
        runtime_ledger_redacted = True
    _write_json(path, value)
    return {
        "status": "completed",
        "output_path_redacted": output_path_redacted,
        "model_config_redacted": model_config_redacted,
        "runtime_ledger_redacted": runtime_ledger_redacted,
    }


def _run_stage2_attempt_locked(
    task: TaskPack | CoverageTask | Path | str,
    *,
    stage1_id: str,
    preload_dir: Path | str | None = None,
    canonical_stage1_path: Path | str | None = None,
    canonical_stage1_identity: Mapping[str, Any] | None = None,
    instance_id: str,
    attempt_dir: Path | str,
    model_profile: str,
    stage2_identity: Mapping[str, Any] | None = None,
    task_image: str | None = None,
    task_image_id: str | None = None,
    task_image_tag: str | None = None,
    runner_image_id: str | None = None,
    support_bundle: Path | str | None = None,
    anonymous_stage1: bool = True,
    hard_sandbox: bool = True,
    coverage_only: bool = False,
    measurement_policy: Mapping[str, Any] | None = None,
    prompt_override: str | None = None,
    system_prompt_override: str | None = None,
    candidate_start_limit_override: int | None = None,
    initial_candidate_start_limit_override: int | None = None,
    harness_run_limit_override: int | None = None,
    initial_harness_run_limit_override: int | None = None,
    agent_step_limit_override: int | None = None,
    initial_agent_step_limit_override: int | None = None,
    protocol_override: Mapping[str, Any] | None = None,
    submission_admission: (
        Callable[[Path, Mapping[str, Any]], Mapping[str, Any]] | None
    ) = None,
    submission_check_limit: int | None = None,
) -> dict[str, Any]:
    """Run one Stage2 author and persist its sealed harness/provenance.

    ``preload_dir`` remains a compatibility spelling for older callers.  It is
    treated as the canonical path directly; no copy or mutation is performed.
    New callers should pass ``canonical_stage1_path`` and the frozen identity.
    """

    if coverage_only:
        if not isinstance(task, CoverageTask):
            raise TypeError("coverage-only attempts require CoverageTask")
        if measurement_policy is None:
            raise ValueError("coverage-only attempts require measurement_policy")
        frozen_measurement_policy = validate_measurement_policy(measurement_policy)
        pack: Any = None
        coverage_task = task
        task_id = coverage_task.task_id
        task_name = coverage_task.task_id
        task_dir = COVERAGE_SUPPORT_ROOT
        task_sha256 = coverage_task.sha256
        contract_sha256_value = coverage_task.sha256
        support_files: tuple[str, ...] = ()
        result_file = ".pb_coverage_execution_receipt.json"
        candidate_limit = int(
            frozen_measurement_policy["candidate_start_policy"]["limit"]
        )
        required_harness_candidate_starts = 0
        prompt = build_coverage_prompt(task=coverage_task)
        system_prompt = build_coverage_system_prompt(frozen_measurement_policy)
        protocol_mode = COVERAGE_PROTOCOL_MODE
        protocol_version = COVERAGE_PROTOCOL_VERSION
        attempt_schema = COVERAGE_STAGE2_ATTEMPT_SCHEMA
        harness_mode = "coverage"
        candidate_budget_metadata: Mapping[str, Any] = {
            "authoring": candidate_limit,
            "measurement": candidate_limit,
            "mode": "upper_bound",
        }
        authoring_budget_metadata = frozen_measurement_policy[
            "candidate_start_policy"
        ]
        phase_execution_metadata: dict[str, Any] = {
            "harness_execution_version": HARNESS_EXECUTION_VERSION,
            "harness_execution_limits": harness_execution_limits(),
        }
        if support_bundle is None:
            bundle = COVERAGE_SUPPORT_ROOT.resolve(strict=True)
        else:
            bundle = Path(support_bundle).expanduser().resolve(strict=True)
            if bundle != COVERAGE_SUPPORT_ROOT.resolve(strict=True):
                raise ValueError(
                    "coverage-only support bundle must be the fixed empty bundle"
                )
    else:
        from .protocol import (
            PROTOCOL_MODE,
            PROTOCOL_VERSION,
            REPLAY_VERSION,
            authoring_budget_policy,
            candidate_budget_limits,
            replay_limits,
        )
        from .task import (
            TaskPack,
            build_prompt,
            build_system_prompt,
            load_task_pack,
            task_bundle_sha256,
        )

        if isinstance(task, CoverageTask):
            raise TypeError("CoverageTask requires coverage_only=True")
        pack = task if isinstance(task, TaskPack) else load_task_pack(task)
        frozen_measurement_policy = None
        task_id = pack.task_id
        task_name = pack.task_name
        task_dir = pack.task_dir
        task_sha256 = task_bundle_sha256(pack)
        contract_sha256_value = _sha256_file(pack.contract_path)
        support_files = pack.support_files
        result_file = pack.result_file
        golden_cost_mode = protocol_override is not None
        if golden_cost_mode:
            if (
                isinstance(candidate_start_limit_override, bool)
                or not isinstance(candidate_start_limit_override, int)
                or candidate_start_limit_override < 1
            ):
                raise ValueError(
                    "golden-cost authoring requires a positive candidate start limit"
                )
            if (
                isinstance(harness_run_limit_override, bool)
                or not isinstance(harness_run_limit_override, int)
                or harness_run_limit_override < 1
            ):
                raise ValueError(
                    "golden-cost authoring requires a positive harness run limit"
                )
            if (
                isinstance(initial_candidate_start_limit_override, bool)
                or not isinstance(initial_candidate_start_limit_override, int)
                or initial_candidate_start_limit_override < 1
                or initial_candidate_start_limit_override
                > candidate_start_limit_override
            ):
                raise ValueError(
                    "golden-cost authoring requires a valid initial candidate limit"
                )
            if (
                isinstance(initial_harness_run_limit_override, bool)
                or not isinstance(initial_harness_run_limit_override, int)
                or initial_harness_run_limit_override < 1
                or initial_harness_run_limit_override > harness_run_limit_override
            ):
                raise ValueError(
                    "golden-cost authoring requires a valid initial harness limit"
                )
            if (
                isinstance(agent_step_limit_override, bool)
                or not isinstance(agent_step_limit_override, int)
                or agent_step_limit_override < 1
            ):
                raise ValueError(
                    "golden-cost authoring requires a positive agent step limit"
                )
            if (
                isinstance(initial_agent_step_limit_override, bool)
                or not isinstance(initial_agent_step_limit_override, int)
                or initial_agent_step_limit_override < 1
                or initial_agent_step_limit_override > agent_step_limit_override
            ):
                raise ValueError(
                    "golden-cost authoring requires a valid initial agent step limit"
                )
            if not isinstance(prompt_override, str) or not prompt_override.strip():
                raise ValueError("golden-cost authoring requires a prompt override")
            if (
                not isinstance(system_prompt_override, str)
                or not system_prompt_override.strip()
            ):
                raise ValueError(
                    "golden-cost authoring requires a system prompt override"
                )
            protocol_mode_value = protocol_override.get("mode")
            protocol_version_value = protocol_override.get("version")
            if not isinstance(protocol_mode_value, str) or not protocol_mode_value:
                raise ValueError("protocol override mode must be non-empty")
            if not isinstance(protocol_version_value, str) or not protocol_version_value:
                raise ValueError("protocol override version must be non-empty")
            candidate_limit = candidate_start_limit_override
            required_harness_candidate_starts = (
                pack.required_candidate_starts_per_observer_run
            )
            prompt = prompt_override
            system_prompt = system_prompt_override
            protocol_mode = protocol_mode_value
            protocol_version = protocol_version_value
        else:
            candidate_limit = pack.authoring_candidate_limit
            required_harness_candidate_starts = (
                pack.required_candidate_starts_per_observer_run
            )
            prompt = build_prompt(pack, stage1_id, anonymous_stage1=True)
            system_prompt = build_system_prompt(pack)
            protocol_mode = PROTOCOL_MODE
            protocol_version = PROTOCOL_VERSION
        attempt_schema = STAGE2_ATTEMPT_SCHEMA
        harness_mode = "observer"
        candidate_budget_metadata = (
            {
                "schema_version": "pb-testability-golden-cost-budget-v1",
                "authoring_limit": candidate_limit,
                "initial_authoring_limit": initial_candidate_start_limit_override,
                "mode": "upper_bound",
                "scoring_role": "observed_cost_not_target",
            }
            if golden_cost_mode
            else candidate_budget_limits(required_harness_candidate_starts)
        )
        authoring_budget_metadata = (
            {
                "schema_version": "pb-testability-golden-cost-authoring-v1",
                "candidate_start_limit": candidate_limit,
                "initial_candidate_start_limit": (
                    initial_candidate_start_limit_override
                ),
                "harness_run_limit": harness_run_limit_override,
                "initial_harness_run_limit": initial_harness_run_limit_override,
                "submission_check_limit": submission_check_limit,
                "stop_condition": "first_golden_accepted_revision",
                "continuation_policy": "same_agent_same_session",
            }
            if golden_cost_mode
            else authoring_budget_policy()
        )
        phase_execution_metadata = {
            "replay_version": REPLAY_VERSION,
            "replay_limits": replay_limits(),
        }
    source_value = canonical_stage1_path or preload_dir
    if source_value is None:
        raise ValueError("canonical_stage1_path is required")
    source = Path(source_value).expanduser().resolve(strict=True)
    attempt = Path(attempt_dir).expanduser().resolve()
    if hard_sandbox is not True:
        raise ValueError("official Stage2 attempts require hard_sandbox=True")
    if anonymous_stage1 is not True:
        raise ValueError("official Stage2 attempts require anonymous_stage1=True")
    if not source.is_dir() or not (source / "executable").is_file():
        raise ValueError(f"invalid canonical Stage1 workspace: {source}")
    if attempt == source or attempt.is_relative_to(source):
        raise ValueError("attempt directory must not be inside the canonical Stage1 workspace")
    if stage2_identity is None:
        raise ValueError("official Stage2 attempts require a frozen stage2_identity")
    current_identity = (
        require_current_coverage_stage2_identity(stage2_identity)
        if coverage_only
        else require_current_stage2_identity(stage2_identity)
    )
    if current_identity.get("schema_version") != STAGE2_IDENTITY_REQUIRED_SCHEMA:
        raise ValueError("unsupported Stage2 identity schema")
    if current_identity.get("profile_name") != model_profile:
        raise ValueError("Stage2 identity profile differs from model_profile")

    profiles = load_profiles()
    if model_profile not in profiles:
        raise ValueError(f"unknown model profile {model_profile!r}")
    profile = profiles[model_profile]
    image_reference = task_image_id or task_image
    if not image_reference:
        raise ValueError("prepared task image ID is required")
    image_id = _resolve_image_id(str(image_reference))
    image_tag = task_image_tag or (str(task_image) if task_image and not _IMAGE_ID.fullmatch(task_image) else None)
    if not coverage_only:
        assert pack is not None
        bundle = _resolve_support_bundle(pack, support_bundle)
    if not bundle.is_dir():
        raise ValueError(f"support bundle is not a directory: {bundle}")
    _ensure_empty_attempt(attempt)
    _write_text(attempt / "input" / "prompt.txt", prompt)
    _write_text(attempt / "input" / "system_prompt.txt", system_prompt)
    trajectory_path = attempt / "trajectory.json"
    metadata_path = attempt / "run_metadata.json"

    reference = Stage1Reference(
        source,
        executable_sha256_provider=lambda: docker_executable_sha256(
            source, image_id, resource_pool=GLOBAL_RESOURCE_POOL
        ),
    )
    if canonical_stage1_identity is not None and reference.identity.to_dict() != dict(canonical_stage1_identity):
        reference.close()
        raise RuntimeError("canonical Stage1 identity differs from the prepared manifest")
    effective_stage2_limits = stage2_limits()
    if agent_step_limit_override is not None:
        effective_stage2_limits["step_limit"] = agent_step_limit_override
    metadata: dict[str, Any] = {
        "schema_version": attempt_schema,
        "status": "preparing",
        "created_at": utc_now(),
        "started_at": None,
        "finished_at": None,
        "task_id": task_id,
        "task_name": task_name,
        "task_dir": str(task_dir),
        "task_bundle_sha256": task_sha256,
        "instance_id": instance_id,
        "stage1_id": stage1_id,
        "canonical_stage1_path": str(source),
        "canonical_stage1_identity": reference.identity.to_dict(),
        "stage1_admission_receipt": reference.admission_receipt,
        "preload_dir": str(source),
        "instance_stage1_copy": False,
        "task_image": image_id,
        "task_image_id": image_id,
        "task_image_tag": image_tag,
        "runner_image_id": runner_image_id or image_id,
        "model_profile": model_profile,
        "resolved_model": current_identity.get("resolved_model"),
        "stage2_identity": current_identity,
        "support_bundle": str(bundle),
        "support_bundle_sha256": _bundle_sha256(bundle),
        "result_file": None if coverage_only else result_file,
        "required_candidate_starts_per_observer_run": (
            None if coverage_only else required_harness_candidate_starts
        ),
        "candidate_budget_limits": dict(candidate_budget_metadata),
        "authoring_budget_policy": dict(authoring_budget_metadata),
        "protocol_mode": protocol_mode,
        "protocol_version": protocol_version,
        "sandbox_version": SANDBOX_VERSION,
        "stage2_limits": effective_stage2_limits,
        **phase_execution_metadata,
        "execution_limits": execution_limits(),
        "executor_security": executor_security(),
        "tool_policy": tool_policy(),
        "source_limits": source_limits(),
        "submission_limits": submission_limits(),
        "sandbox_compatibility": sandbox_compatibility(),
        "hard_sandbox": True,
        "anonymous_stage1": True,
        "write_policy_version": WRITE_POLICY_VERSION,
        "write_policy_enforcement": "structured_submission_store",
        "contract_sha256": contract_sha256_value,
        "prompt_sha256": _sha256_text(prompt),
        "system_prompt_sha256": _sha256_text(system_prompt),
        "trajectory_path": str(trajectory_path),
        "failure_origin": None,
    }
    if coverage_only:
        metadata["measurement_policy"] = frozen_measurement_policy
        metadata["measurement_policy_sha256"] = canonical_json_sha256(
            frozen_measurement_policy
        )
        metadata["correctness_oracle_enabled"] = False
    _write_json(metadata_path, metadata)

    # Authoring state is disposable.  Only the exported read-only submission,
    # trajectory, ledger, cleanup receipt, and metadata survive this function.
    scratch_root, _scratch_owner = create_managed_temp_directory(
        Path(tempfile.gettempdir()),
        prefix="pbts-authoring-",
        suffix="",
        schema=AUTHORING_TEMP_SCHEMA,
    )
    store_root = scratch_root / "submission"
    exported_submission = attempt / "submission"
    source_view = None
    store: SubmissionStore | None = None
    runtime: AttemptRuntime | None = None
    environment: TestabilityToolEnvironment | None = None
    run_error: BaseException | None = None
    infrastructure_error: BaseException | None = None
    agent_extra: dict[str, Any] = {}
    submission_signal_received = False
    submission_signal_source: str | None = None
    started = time.monotonic()
    previous_env = dict(os.environ)
    try:
        # Construction belongs to the same lifecycle as every later tool and
        # runtime resource.  If the store cannot initialize, the common
        # ``finally`` path still closes Stage1 and removes authoring scratch.
        store = SubmissionStore(store_root)
        if (
            protocol_override is not None
            and protocol_override.get("mode") == GOLDEN_COST_PROTOCOL_MODE
        ):
            store.write_file(
                "run_stage2_tests.sh",
                GOLDEN_COST_FIXED_LAUNCHER,
            )
        source_view = reference.source_view(
            max_file_bytes=int(source_limits()["max_file_bytes"]),
            max_search_file_bytes=int(source_limits()["max_search_file_bytes"]),
            max_output_chars=int(source_limits()["max_tool_result_chars"]),
        )
        runtime = AttemptRuntime(
            stage1_reference=reference,
            stage1_id=stage1_id,
            task_image_id=image_id,
            runner_image_id=runner_image_id,
            support_bundle=bundle,
            support_files=support_files,
            result_file=result_file,
            candidate_limit=candidate_limit,
            attempt_dir=attempt,
            phase="authoring",
            harness_timeout_seconds=float(stage2_limits()["tool_timeout_seconds"]),
            harness_mode=harness_mode,
        )
        runtime.__enter__()
        environment = TestabilityToolEnvironment(
            source_view=source_view,
            submission_store=store,
            runtime=runtime,
            submission_export=exported_submission,
            phase="authoring",
            max_output_chars=int(source_limits()["max_tool_result_chars"]),
            required_harness_candidate_starts=required_harness_candidate_starts,
            budget_mode=(
                "upper_bound"
                if coverage_only or protocol_override is not None
                else "exact_harness_reservation"
            ),
            harness_run_limit=(
                int(frozen_measurement_policy["harness_run_policy"]["limit"])
                if coverage_only
                else harness_run_limit_override
            ),
            initial_candidate_start_limit=(
                initial_candidate_start_limit_override
                if protocol_override is not None
                else None
            ),
            initial_harness_run_limit=(
                initial_harness_run_limit_override
                if protocol_override is not None
                else None
            ),
            submission_admission=submission_admission,
            submission_check_limit=submission_check_limit,
        )
        metadata["status"] = "running"
        metadata["started_at"] = utc_now()
        _write_json(metadata_path, metadata)

        # Set only the mini-agent profile for the duration of this attempt.
        with _profile_environment(profile):
            # Keep mini-swe's first-run config/cache out of the user's home and
            # out of the persistent benchmark artifact set.  The whole
            # authoring root is removed in the ``finally`` block below.
            os.environ["MSWEA_GLOBAL_CONFIG_DIR"] = str(
                scratch_root / "mini_swe_agent_home"
            )
            os.environ["MSWEA_SILENT_STARTUP"] = "1"
            os.environ.setdefault("MSWEA_CONFIGURED", "true")
            model_config, agent_config = _model_and_agent_config(
                profile=profile,
                stage2_identity=current_identity,
                trajectory_path=trajectory_path,
                system_prompt=system_prompt,
                step_limit_override=(
                    initial_agent_step_limit_override
                    if protocol_override is not None
                    else agent_step_limit_override
                ),
            )
            agent_extra = _run_structured_agent(
                model_config=model_config,
                agent_config=agent_config,
                environment=environment,
                prompt=prompt,
                continuation_step_limit=(
                    agent_step_limit_override
                    if protocol_override is not None
                    else None
                ),
            )
        submission_signal_received = agent_extra.get("exit_status") == "Submitted"
        if submission_signal_received:
            submission_signal_source = "agent_exit_status"
        completed_rejected_checks = bool(
            submission_admission is not None
            and environment.tool_usage().get("submission_checks", 0)
        )
        if not completed_rejected_checks and not (
            submission_signal_received
            and environment._submitted
            and store is not None
            and store.sealed
            and exported_submission.is_dir()
        ):
            submit_runtime_errors = [
                item
                for item in environment.host_diagnostics().get("runtime_errors", [])
                if isinstance(item, dict) and item.get("tool") == "submit_tests"
            ]
            if submit_runtime_errors:
                infrastructure_error = AttemptRuntimeError(
                    "submit_tests infrastructure did not complete"
                )
                raise infrastructure_error
            raise Stage2ArtifactContractError(
                "Stage2 agent finished without a completed submit_tests control flow"
            )
    except Submitted as exc:
        submission_signal_received = True
        submission_signal_source = "runner_caught_exception"
        agent_extra = _submitted_extra(exc)
        if not (
            environment is not None
            and environment._submitted
            and store is not None
            and store.sealed
            and exported_submission.is_dir()
        ):
            run_error = Stage2ArtifactContractError(
                "submit_tests did not complete its sealed submission control flow"
            )
    except BaseException as exc:
        run_error = exc
    finally:
        os.environ.clear()
        os.environ.update(previous_env)
        if (
            environment is not None
            and _execution_runtime_unavailable(environment)
            and (run_error is None or isinstance(run_error, Stage2ArtifactContractError))
        ):
            infrastructure_error = AttemptRuntimeError(
                "Stage2 candidate and harness execution infrastructure was unavailable"
            )
            run_error = infrastructure_error
        if environment is not None:
            try:
                environment.close()
            except Exception as exc:
                if run_error is None:
                    run_error = exc
                infrastructure_error = exc
        elif source_view is not None:
            try:
                source_view.close()
            except Exception:
                pass
        if runtime is not None:
            try:
                receipt = runtime.close()
                metadata["cleanup"] = receipt
                if receipt.get("status") != "completed":
                    raise AttemptRuntimeError(
                        "attempt runtime cleanup was incomplete"
                    )
            except Exception as exc:
                cleanup_path = getattr(runtime, "cleanup_receipt_path", None)
                if (
                    "cleanup" not in metadata
                    and isinstance(cleanup_path, Path)
                    and cleanup_path.is_file()
                ):
                    try:
                        cleanup_value = json.loads(
                            cleanup_path.read_text(encoding="utf-8")
                        )
                    except (OSError, json.JSONDecodeError):
                        pass
                    else:
                        if isinstance(cleanup_value, dict):
                            metadata["cleanup"] = cleanup_value
                metadata["cleanup_error"] = f"{type(exc).__name__}: {exc}"
                if not isinstance(run_error, KeyboardInterrupt):
                    infrastructure_error = exc
                    run_error = exc
            else:
                try:
                    infrastructure_statuses = _ledger_infrastructure_statuses(
                        runtime.ledger_path
                    )
                    if infrastructure_statuses:
                        raise AttemptRuntimeError(
                            "candidate execution infrastructure failed: "
                            + ", ".join(infrastructure_statuses)
                        )
                except Exception as exc:
                    metadata["runtime_infrastructure_error"] = (
                        f"{type(exc).__name__}: {exc}"
                    )
                    if not isinstance(run_error, KeyboardInterrupt):
                        infrastructure_error = exc
                        run_error = exc
        if store is not None:
            try:
                store.close()
            except Exception as exc:
                metadata["submission_store_close_error"] = f"{type(exc).__name__}: {exc}"
                infrastructure_error = exc
                if run_error is None:
                    run_error = exc
        try:
            reference.close()
        except Exception as exc:
            metadata["stage1_reference_close_error"] = f"{type(exc).__name__}: {exc}"
            infrastructure_error = exc
            if run_error is None:
                run_error = exc
        try:
            _remove_authoring_scratch(scratch_root)
        except Exception as exc:
            cleanup_error = AttemptRuntimeError(
                "authoring scratch cleanup was incomplete"
            )
            metadata["authoring_scratch_cleanup"] = {
                "status": "incomplete",
                "root_removed": not scratch_root.exists(),
                "error": f"{type(exc).__name__}: {exc}",
            }
            infrastructure_error = cleanup_error
            if run_error is not None:
                metadata["error_before_scratch_cleanup"] = (
                    f"{type(run_error).__name__}: {run_error}"
                )
            run_error = cleanup_error
        else:
            metadata["authoring_scratch_cleanup"] = {
                "status": "completed",
                "root_removed": True,
            }

    try:
        metadata["trajectory_redaction"] = _redact_trajectory_host_metadata(
            trajectory_path
        )
    except Exception as exc:
        metadata["trajectory_redaction"] = {
            "status": "incomplete",
            "error": f"{type(exc).__name__}: {exc}",
        }
        infrastructure_error = exc
        if run_error is None:
            run_error = exc

    metadata["agent_result"] = {
        "exit_status": agent_extra.get("exit_status"),
        "submitted": bool(
            submission_signal_received
            and environment is not None
            and environment._submitted
        ),
        "submission_signal_received": submission_signal_received,
        "submission_signal_source": submission_signal_source,
        "tool_usage": (
            environment.tool_usage() if environment is not None else None
        ),
    }
    metadata["tool_environment_diagnostics"] = (
        environment.host_diagnostics() if environment is not None else None
    )
    metadata["runtime"] = (
        dict(runtime.serialize()) if runtime is not None else None
    )
    metadata["status"] = "failed" if run_error is not None else "completed"
    metadata["failure_origin"] = (
        "infrastructure"
        if infrastructure_error is not None
        else "stage2" if run_error is not None else None
    )
    if run_error is not None:
        metadata["error"] = f"{type(run_error).__name__}: {run_error}"
    metadata["finished_at"] = utc_now()
    metadata["elapsed_seconds"] = round(time.monotonic() - started, 3)
    admission_elapsed = (
        float(environment.tool_usage().get("admission_elapsed_seconds", 0) or 0)
        if environment is not None
        else 0.0
    )
    metadata["admission_elapsed_seconds"] = round(admission_elapsed, 6)
    metadata["authoring_elapsed_seconds"] = round(
        max(float(metadata["elapsed_seconds"]) - admission_elapsed, 0.0),
        3,
    )
    completed_submission_checks = (
        int(environment.tool_usage().get("submission_checks", 0))
        if environment is not None
        else 0
    )
    metadata["submission_contract_checked"] = bool(
        exported_submission.is_dir() or completed_submission_checks
    )
    metadata["submission_checks_completed"] = completed_submission_checks
    metadata["submission_contract_ok"] = bool(
        exported_submission.is_dir()
        and submission_signal_received
        and environment is not None
        and environment._submitted
        and run_error is None
    )
    _write_json(metadata_path, metadata)
    if run_error is not None:
        raise run_error
    return metadata


def run_stage2_attempt(
    task: TaskPack | Path | str,
    *,
    stage1_id: str,
    preload_dir: Path | str | None = None,
    canonical_stage1_path: Path | str | None = None,
    canonical_stage1_identity: Mapping[str, Any] | None = None,
    instance_id: str,
    attempt_dir: Path | str,
    model_profile: str,
    stage2_identity: Mapping[str, Any] | None = None,
    task_image: str | None = None,
    task_image_id: str | None = None,
    task_image_tag: str | None = None,
    support_bundle: Path | str | None = None,
    anonymous_stage1: bool = True,
    hard_sandbox: bool = True,
) -> dict[str, Any]:
    """Run one complete authoring attempt under one benchmark-wide permit."""

    with GLOBAL_RESOURCE_POOL.attempt_slot():
        orphan_receipt = _reap_authoring_scratch()
        if orphan_receipt["status"] != "completed":
            raise ResourceCleanupError(
                "authoring scratch orphan cleanup was incomplete"
            )
        return _run_stage2_attempt_locked(
            task,
            stage1_id=stage1_id,
            preload_dir=preload_dir,
            canonical_stage1_path=canonical_stage1_path,
            canonical_stage1_identity=canonical_stage1_identity,
            instance_id=instance_id,
            attempt_dir=attempt_dir,
            model_profile=model_profile,
            stage2_identity=stage2_identity,
            task_image=task_image,
            task_image_id=task_image_id,
            task_image_tag=task_image_tag,
            support_bundle=support_bundle,
            anonymous_stage1=anonymous_stage1,
            hard_sandbox=hard_sandbox,
        )


def run_golden_cost_stage2_attempt(
    task: TaskPack | Path | str,
    *,
    stage1_id: str,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    instance_id: str,
    attempt_dir: Path | str,
    model_profile: str,
    stage2_identity: Mapping[str, Any],
    task_image_id: str,
    task_image_tag: str | None,
    runner_image_id: str,
    support_bundle: Path | str,
    prompt: str,
    system_prompt: str,
    candidate_start_limit: int,
    continuation_candidate_start_limit: int,
    harness_run_limit: int,
    continuation_harness_run_limit: int,
    submission_check_limit: int,
    initial_agent_step_limit: int,
    agent_step_limit: int,
    submission_admission: Callable[
        [Path, Mapping[str, Any]], Mapping[str, Any]
    ],
    protocol: Mapping[str, Any],
) -> dict[str, Any]:
    """Run one cost-measured observer-authoring attempt.

    The upper bounds are safety ceilings, not targets.  The persisted runtime
    ledger and trajectory retain actual use for cost-to-first-valid scoring.
    """

    with GLOBAL_RESOURCE_POOL.attempt_slot():
        orphan_receipt = _reap_authoring_scratch()
        if orphan_receipt["status"] != "completed":
            raise ResourceCleanupError(
                "authoring scratch orphan cleanup was incomplete"
            )
        return _run_stage2_attempt_locked(
            task,
            stage1_id=stage1_id,
            canonical_stage1_path=canonical_stage1_path,
            canonical_stage1_identity=canonical_stage1_identity,
            instance_id=instance_id,
            attempt_dir=attempt_dir,
            model_profile=model_profile,
            stage2_identity=stage2_identity,
            task_image_id=task_image_id,
            task_image_tag=task_image_tag,
            runner_image_id=runner_image_id,
            support_bundle=support_bundle,
            anonymous_stage1=True,
            hard_sandbox=True,
            prompt_override=prompt,
            system_prompt_override=system_prompt,
            candidate_start_limit_override=(
                candidate_start_limit + continuation_candidate_start_limit
            ),
            initial_candidate_start_limit_override=candidate_start_limit,
            harness_run_limit_override=(
                harness_run_limit + continuation_harness_run_limit
            ),
            initial_harness_run_limit_override=harness_run_limit,
            agent_step_limit_override=agent_step_limit,
            initial_agent_step_limit_override=initial_agent_step_limit,
            protocol_override=protocol,
            submission_admission=submission_admission,
            submission_check_limit=submission_check_limit,
        )


def run_coverage_stage2_attempt(
    *,
    task: CoverageTask,
    measurement_policy: Mapping[str, Any],
    stage1_id: str,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    instance_id: str,
    attempt_dir: Path | str,
    model_profile: str,
    stage2_identity: Mapping[str, Any],
    task_image_id: str,
    task_image_tag: str | None = None,
) -> dict[str, Any]:
    """Run the current generic test-writing task under the existing sandbox."""

    with GLOBAL_RESOURCE_POOL.attempt_slot():
        orphan_receipt = _reap_authoring_scratch()
        if orphan_receipt["status"] != "completed":
            raise ResourceCleanupError(
                "authoring scratch orphan cleanup was incomplete"
            )
        return _run_stage2_attempt_locked(
            task,
            stage1_id=stage1_id,
            canonical_stage1_path=canonical_stage1_path,
            canonical_stage1_identity=canonical_stage1_identity,
            instance_id=instance_id,
            attempt_dir=attempt_dir,
            model_profile=model_profile,
            stage2_identity=stage2_identity,
            task_image_id=task_image_id,
            task_image_tag=task_image_tag,
            support_bundle=COVERAGE_SUPPORT_ROOT,
            anonymous_stage1=True,
            hard_sandbox=True,
            coverage_only=True,
            measurement_policy=measurement_policy,
        )


# A small compatibility alias used by some one-off callers.
run_task_agent = run_stage2_attempt


__all__ = [
    "PROGRAMBENCH_ROOT",
    "PROGRAMBENCH_SRC",
    "PROJECT_ROOT",
    "Stage2ArtifactContractError",
    "WORKSPACE_ROOT",
    "default_task_image",
    "run_coverage_stage2_attempt",
    "run_golden_cost_stage2_attempt",
    "run_stage2_attempt",
    "run_task_agent",
]
