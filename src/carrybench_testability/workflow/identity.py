"""Freeze the non-secret identity of the Stage2 tester and its runtime.

The identity is deliberately owned by ``carrybench_testability``.  In particular, it
does not hash ProgramBench's generic shell stage or its Docker environment:
those are not part of the structured-tool testability boundary.  A profile is
admitted only after its model class has been mapped to one of our two tool
aware wrappers.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
from pathlib import Path
from typing import Any, Mapping


SOURCE_ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = SOURCE_ROOT.parent
PROGRAMBENCH_ROOT = WORKSPACE_ROOT
PROGRAMBENCH_SRC = SOURCE_ROOT
STAGE2_IDENTITY_SCHEMA = "pb-testability-stage2-identity-v3"
COVERAGE_RUNTIME_SCOPE = "coverage_only_v2"

CHAT_MODEL_WRAPPER = (
    "carrybench_testability.workflow.tool_model.TestabilityLitellmModel"
)
RESPONSE_MODEL_WRAPPER = (
    "carrybench_testability.workflow.tool_model.TestabilityLitellmResponseModel"
)

# ``model_class`` is inherited from the shared model-profile file.  Empty
# profiles are the current Responses-API default used by the read-only
# structured-tool workflows.  Explicit generic mini-swe classes are accepted
# only when their transport is unambiguous; they are always replaced with the
# testability wrapper below.  A third-party/custom class is rejected rather
# than accidentally re-enabling the generic shell model.
_MODEL_CLASS_TO_WRAPPER: dict[str, tuple[str, str]] = {
    "": ("responses", RESPONSE_MODEL_WRAPPER),
    "responses": ("responses", RESPONSE_MODEL_WRAPPER),
    "response": ("responses", RESPONSE_MODEL_WRAPPER),
    "litellm_response": ("responses", RESPONSE_MODEL_WRAPPER),
    "minisweagent.models.litellm_response_model.LitellmResponseModel": (
        "responses",
        RESPONSE_MODEL_WRAPPER,
    ),
    RESPONSE_MODEL_WRAPPER: ("responses", RESPONSE_MODEL_WRAPPER),
    "carrybench_testability.workflow.tool_model.TestabilityResponseModel": (
        "responses",
        RESPONSE_MODEL_WRAPPER,
    ),
    "chat": ("chat", CHAT_MODEL_WRAPPER),
    "chat_completions": ("chat", CHAT_MODEL_WRAPPER),
    "litellm": ("chat", CHAT_MODEL_WRAPPER),
    "minisweagent.models.litellm_model.LitellmModel": (
        "chat",
        CHAT_MODEL_WRAPPER,
    ),
    CHAT_MODEL_WRAPPER: ("chat", CHAT_MODEL_WRAPPER),
    "carrybench_testability.workflow.tool_model.TestabilityModel": (
        "chat",
        CHAT_MODEL_WRAPPER,
    ),
}

# These are all stable, testability-owned inputs to the Stage2 and scoring
# boundary.  The paths are intentionally explicit instead of discovered
# through package imports so a missing runtime component fails closed at
# admission and a resumed run cannot silently change its golden/replay/metric
# implementation.
_RUNTIME_SOURCE_RELATIVE_PATHS: tuple[tuple[str, str], ...] = (
    ("carrybench_testability.workflow.identity", "carrybench_testability/workflow/identity.py"),
    ("carrybench_testability.workflow.protocol", "carrybench_testability/workflow/protocol.py"),
    ("carrybench_testability.workflow.tool_model", "carrybench_testability/workflow/tool_model.py"),
    (
        "carrybench_testability.workflow.tool_environment",
        "carrybench_testability/workflow/tool_environment.py",
    ),
    (
        "carrybench_testability.workflow.stage1_reference",
        "carrybench_testability/workflow/stage1_reference.py",
    ),
    ("carrybench_testability.workflow.hidden", "carrybench_testability/workflow/hidden.py"),
    (
        "carrybench_testability.workflow.private_variant",
        "carrybench_testability/workflow/private_variant.py",
    ),
    (
        "carrybench_testability.workflow.submission_store",
        "carrybench_testability/workflow/submission_store.py",
    ),
    (
        "carrybench_testability.workflow.attempt_runtime",
        "carrybench_testability/workflow/attempt_runtime.py",
    ),
    (
        "carrybench_testability.workflow.resource_pool",
        "carrybench_testability/workflow/resource_pool.py",
    ),
    (
        "carrybench_testability.workflow.scheduler",
        "carrybench_testability/workflow/scheduler.py",
    ),
    (
        "carrybench_testability.workflow.resource_cleanup",
        "carrybench_testability/workflow/resource_cleanup.py",
    ),
    (
        "carrybench_testability.workflow.execution_meter",
        "carrybench_testability/workflow/execution_meter.py",
    ),
    ("carrybench_testability.workflow.runner", "carrybench_testability/workflow/runner.py"),
    (
        "carrybench_testability.workflow.runtime_validation",
        "carrybench_testability/workflow/runtime_validation.py",
    ),
    (
        "carrybench_testability.workflow.golden_contract",
        "carrybench_testability/workflow/golden_contract.py",
    ),
    (
        "carrybench_testability.workflow.result_schema",
        "carrybench_testability/workflow/result_schema.py",
    ),
    ("carrybench_testability.workflow.prepare", "carrybench_testability/workflow/prepare.py"),
    ("carrybench_testability.workflow.replay", "carrybench_testability/workflow/replay.py"),
    ("carrybench_testability.workflow.evaluator", "carrybench_testability/workflow/evaluator.py"),
    ("carrybench_testability.workflow.pipeline", "carrybench_testability/workflow/pipeline.py"),
    ("carrybench_testability.workflow.reporting", "carrybench_testability/workflow/reporting.py"),
    ("carrybench_testability.workflow.task_bank", "carrybench_testability/workflow/task_bank.py"),
    ("carrybench_testability.workflow.task_view", "carrybench_testability/workflow/task_view.py"),
    ("carrybench_testability.workflow.registry", "carrybench_testability/workflow/registry.py"),
    ("carrybench_testability.workflow.models", "carrybench_testability/workflow/models.py"),
    # Current coverage-only protocol and its evaluator-owned measurement
    # boundary. Keeping these in the Stage2 identity prevents a resumed run
    # from silently mixing an old agent/runtime with a new scorer.
    (
        "carrybench_testability.workflow.coverage_protocol",
        "carrybench_testability/workflow/coverage_protocol.py",
    ),
    (
        "carrybench_testability.workflow.coverage_task",
        "carrybench_testability/workflow/coverage_task.py",
    ),
    (
        "carrybench_testability.workflow.coverage_adapters",
        "carrybench_testability/workflow/coverage_adapters.py",
    ),
    (
        "carrybench_testability.workflow.coverage_collectors",
        "carrybench_testability/workflow/coverage_collectors.py",
    ),
    (
        "carrybench_testability.workflow.coverage_runtime",
        "carrybench_testability/workflow/coverage_runtime.py",
    ),
    (
        "carrybench_testability.workflow.coverage_runtime_policy",
        "carrybench_testability/workflow/coverage_runtime_policy.py",
    ),
    (
        "carrybench_testability.workflow.coverage_errors",
        "carrybench_testability/workflow/coverage_errors.py",
    ),
    (
        "carrybench_testability.workflow.coverage_scoring",
        "carrybench_testability/workflow/coverage_scoring.py",
    ),
    (
        "carrybench_testability.workflow.coverage_reporting",
        "carrybench_testability/workflow/coverage_reporting.py",
    ),
    (
        "carrybench_testability.workflow.coverage_pipeline",
        "carrybench_testability/workflow/coverage_pipeline.py",
    ),
    (
        "carrybench_testability.workflow.coverage_storage",
        "carrybench_testability/workflow/coverage_storage.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_constants",
        "carrybench_testability/workflow/golden_cost_constants.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_protocol",
        "carrybench_testability/workflow/golden_cost_protocol.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_submission",
        "carrybench_testability/workflow/golden_cost_submission.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_admission",
        "carrybench_testability/workflow/golden_cost_admission.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_metrics",
        "carrybench_testability/workflow/golden_cost_metrics.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_budget",
        "carrybench_testability/workflow/golden_cost_budget.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_pipeline",
        "carrybench_testability/workflow/golden_cost_pipeline.py",
    ),
    (
        "carrybench_testability.workflow.golden_cost_cli",
        "carrybench_testability/workflow/golden_cost_cli.py",
    ),
    (
        "carrybench_testability.workflow.native_go_coverage",
        "carrybench_testability/workflow/native_go_coverage.py",
    ),
    (
        "carrybench_testability.workflow.native_c_coverage",
        "carrybench_testability/workflow/native_c_coverage.py",
    ),
    (
        "carrybench_testability.workflow.native_rust_coverage",
        "carrybench_testability/workflow/native_rust_coverage.py",
    ),
    (
        "carrybench_testability.workflow.harness_seal",
        "carrybench_testability/workflow/harness_seal.py",
    ),
    ("carrybench_testability.workflow.locking", "carrybench_testability/workflow/locking.py"),
    ("carrybench_testability.workflow.cli", "carrybench_testability/workflow/cli.py"),
    (
        "carrybench_stage1.model_config",
        "carrybench_stage1/model_config.py",
    ),
    ("carrybench_testability.workflow.task", "carrybench_testability/workflow/task.py"),
    (
        "carrybench_testability.workflow.runtime_assets.meter_client",
        "carrybench_testability/workflow/runtime_assets/meter_client.py",
    ),
    (
        "carrybench_testability.workflow.runtime_assets.candidate_executor",
        "carrybench_testability/workflow/runtime_assets/candidate_executor.py",
    ),
    (
        "carrybench_testability.workflow.runtime_assets.candidate_launcher",
        "carrybench_testability/workflow/runtime_assets/candidate_launcher.py",
    ),
    (
        "carrybench_testability.workflow.runtime_assets.fixture_materializer",
        "carrybench_testability/workflow/runtime_assets/fixture_materializer.py",
    ),
    (
        "carrybench_testability.workflow.runtime_assets.harness_runner",
        "carrybench_testability/workflow/runtime_assets/harness_runner.py",
    ),
    (
        "carrybench_testability.workflow.runtime_assets.python_trace_runner",
        "carrybench_testability/workflow/runtime_assets/python_trace_runner.py",
    ),
)

# The coverage-only identity excludes retired correctness observers, private
# variants, task banks, exact-result replay, and their reports. Shared sandbox
# and structured-tool modules remain because they directly affect Stage2.
_COVERAGE_RUNTIME_SOURCE_NAMES = frozenset(
    {
        "carrybench_testability.workflow.identity",
        "carrybench_testability.workflow.tool_model",
        "carrybench_testability.workflow.tool_environment",
        "carrybench_testability.workflow.stage1_reference",
        "carrybench_testability.workflow.submission_store",
        "carrybench_testability.workflow.attempt_runtime",
        "carrybench_testability.workflow.resource_pool",
        "carrybench_testability.workflow.scheduler",
        "carrybench_testability.workflow.resource_cleanup",
        "carrybench_testability.workflow.execution_meter",
        "carrybench_testability.workflow.runner",
        "carrybench_testability.workflow.registry",
        "carrybench_testability.workflow.models",
        "carrybench_testability.workflow.coverage_protocol",
        "carrybench_testability.workflow.coverage_task",
        "carrybench_testability.workflow.coverage_adapters",
        "carrybench_testability.workflow.coverage_collectors",
        "carrybench_testability.workflow.coverage_runtime",
        "carrybench_testability.workflow.coverage_runtime_policy",
        "carrybench_testability.workflow.coverage_errors",
        "carrybench_testability.workflow.coverage_scoring",
        "carrybench_testability.workflow.coverage_reporting",
        "carrybench_testability.workflow.coverage_pipeline",
        "carrybench_testability.workflow.coverage_storage",
        "carrybench_testability.workflow.native_go_coverage",
        "carrybench_testability.workflow.native_c_coverage",
        "carrybench_testability.workflow.native_rust_coverage",
        "carrybench_testability.workflow.harness_seal",
        "carrybench_testability.workflow.locking",
        "carrybench_testability.workflow.cli",
        "carrybench_stage1.model_config",
        "carrybench_testability.workflow.runtime_assets.meter_client",
        "carrybench_testability.workflow.runtime_assets.candidate_executor",
        "carrybench_testability.workflow.runtime_assets.candidate_launcher",
        "carrybench_testability.workflow.runtime_assets.fixture_materializer",
        "carrybench_testability.workflow.runtime_assets.harness_runner",
        "carrybench_testability.workflow.runtime_assets.python_trace_runner",
    }
)
_COVERAGE_RUNTIME_SOURCE_RELATIVE_PATHS = tuple(
    item
    for item in _RUNTIME_SOURCE_RELATIVE_PATHS
    if item[0] in _COVERAGE_RUNTIME_SOURCE_NAMES
)


def _json_sha256(value: Any) -> str:
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _optional_file_sha256(value: str) -> str | None:
    if not value:
        return None
    path = Path(value).expanduser()
    return _file_sha256(path.resolve()) if path.is_file() else _json_sha256(value)


def _source_hashes(
    entries: tuple[tuple[str, str], ...],
) -> dict[str, str]:
    sources = {
        name: SOURCE_ROOT / relative
        for name, relative in entries
    }
    missing = [str(path) for path in sources.values() if not path.is_file()]
    if missing:
        raise RuntimeError(
            "testability Stage2 runtime source is missing; refusing to create "
            f"an unverifiable identity: {missing}"
        )
    return {name: _file_sha256(path) for name, path in sorted(sources.items())}


def _runtime_sources() -> dict[str, str]:
    return _source_hashes(_RUNTIME_SOURCE_RELATIVE_PATHS)


def _coverage_runtime_sources() -> dict[str, str]:
    missing_names = _COVERAGE_RUNTIME_SOURCE_NAMES - {
        name for name, _relative in _COVERAGE_RUNTIME_SOURCE_RELATIVE_PATHS
    }
    if missing_names:
        raise RuntimeError(
            "coverage runtime identity list is incomplete: "
            + ", ".join(sorted(missing_names))
        )
    return _source_hashes(_COVERAGE_RUNTIME_SOURCE_RELATIVE_PATHS)


def resolve_model_wrapper(model_class: Any) -> tuple[str, str]:
    """Return ``(transport, testability wrapper)`` for a profile class.

    This is intentionally a small allowlist.  The caller may use the shared
    profile file's conventional shortcut (``litellm`` or
    ``litellm_response``), a full mini-swe class path, or an explicit
    testability class path.  Everything else is rejected before a model call.
    """

    if model_class is None:
        model_class = ""
    if not isinstance(model_class, str):
        raise ValueError("Stage2 profile.model_class must be a string")
    value = model_class.strip()
    try:
        return _MODEL_CLASS_TO_WRAPPER[value]
    except KeyError as exc:
        supported = ", ".join(sorted(key or "<empty>" for key in _MODEL_CLASS_TO_WRAPPER))
        raise ValueError(
            f"unsupported Stage2 profile.model_class {value!r}; supported values: {supported}"
        ) from exc


def _package_version() -> str:
    for distribution in ("mini-swe-agent", "minisweagent"):
        try:
            return importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            continue
    return "unknown"


def _package_versions() -> dict[str, str]:
    """Record provider/runtime package versions without importing credentials."""

    result: dict[str, str] = {}
    # These distributions are imported by the structured Stage2 wrapper or by
    # the shared profile loader.  Keep their versions in the frozen runtime
    # identity: a provider/parser/template upgrade can change tool calls even
    # when every ``carrybench_testability`` source file is byte-identical.
    for distribution in (
        "mini-swe-agent",
        "minisweagent",
        "litellm",
        "openai",
        "jinja2",
        "PyYAML",
        "python-dotenv",
        "regex",
    ):
        try:
            result[distribution] = importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            result[distribution] = "unavailable"
    return result


def _resolve_stage2_identity(
    profile_name: str,
    *,
    runtime_scope: str | None,
) -> dict[str, Any]:
    """Resolve a reproducible, secret-free identity for one model profile."""

    if not isinstance(profile_name, str) or not profile_name.strip():
        raise ValueError("Stage2 model profile must be a non-empty string")

    # Import only after the local ProgramBench checkout is known to Python.
    import sys

    if str(PROGRAMBENCH_SRC) not in sys.path:
        sys.path.insert(0, str(PROGRAMBENCH_SRC))
    from carrybench_stage1.model_config import load_profiles

    profiles = load_profiles()
    name = profile_name.strip()
    if name not in profiles:
        available = ", ".join(sorted(profiles)) or "(none)"
        raise ValueError(f"unknown Stage2 model profile {name!r}; available: {available}")
    profile = profiles[name]
    transport, model_wrapper = resolve_model_wrapper(profile.model_class)

    behavior = {
        "profile_name": name,
        "resolved_model": profile.model,
        "custom_llm_provider": profile.custom_llm_provider,
        "api_base_sha256": _json_sha256(profile.api_base),
        "api_key_configured": bool(profile.api_key),
        "cost_limit": profile.cost_limit,
        "cost_tracking": profile.cost_tracking,
        "model_class": profile.model_class,
        "model_transport": transport,
        "model_wrapper": model_wrapper,
        "reasoning_effort": profile.reasoning_effort,
        "model_kwargs_sha256": _json_sha256(profile.model_kwargs),
        "model_kwargs_keys": sorted(str(key) for key in profile.model_kwargs),
        "model_registry_sha256": _optional_file_sha256(profile.model_registry),
        "pricing": {
            "input": profile.input_price,
            "output": profile.output_price,
            "cache_hit": profile.cache_hit_price,
        },
    }
    runtime_sources = (
        _runtime_sources()
        if runtime_scope is None
        else _coverage_runtime_sources()
    )
    runtime_inputs = {
        "python": platform.python_version(),
        "minisweagent_version": _package_version(),
        "package_versions": _package_versions(),
        "source_sha256": runtime_sources,
    }
    if runtime_scope is not None:
        runtime_inputs["scope"] = runtime_scope
    # ``combined_sha256`` covers the complete runtime descriptor, rather than
    # only source files.  The separate field is useful for quick provenance
    # checks while ``identity_sha256`` still authenticates the full object.
    runtime = {
        **runtime_inputs,
        "combined_sha256": _json_sha256(runtime_inputs),
    }
    identity: dict[str, Any] = {
        "schema_version": STAGE2_IDENTITY_SCHEMA,
        "profile_name": name,
        "resolved_model": profile.model,
        "api_base_sha256": behavior["api_base_sha256"],
        "behavior_sha256": _json_sha256(behavior),
        "model_transport": transport,
        "model_wrapper": model_wrapper,
        "runtime": runtime,
    }
    if runtime_scope is not None:
        identity["runtime_scope"] = runtime_scope
    identity["identity_sha256"] = _json_sha256(identity)
    return identity


def resolve_stage2_identity(profile_name: str) -> dict[str, Any]:
    """Resolve the deprecated observer runtime identity."""

    return _resolve_stage2_identity(profile_name, runtime_scope=None)


def resolve_coverage_stage2_identity(profile_name: str) -> dict[str, Any]:
    """Resolve only the runtime that can affect a coverage-only experiment."""

    return _resolve_stage2_identity(
        profile_name,
        runtime_scope=COVERAGE_RUNTIME_SCOPE,
    )


def require_current_stage2_identity(
    expected: Mapping[str, Any],
) -> dict[str, Any]:
    """Reject a profile or runtime drift before another model call is made."""

    profile_name = expected.get("profile_name")
    if not isinstance(profile_name, str):
        raise ValueError("Stage2 identity is missing profile_name")
    current = resolve_stage2_identity(profile_name)
    if dict(expected) != current:
        raise RuntimeError(
            "Stage2 model/runtime identity changed after launch; create a new "
            "experiment or restore the frozen configuration"
        )
    return current


def require_current_coverage_stage2_identity(
    expected: Mapping[str, Any],
) -> dict[str, Any]:
    """Reject coverage model/runtime drift without binding legacy observers."""

    profile_name = expected.get("profile_name")
    if not isinstance(profile_name, str):
        raise ValueError("Stage2 identity is missing profile_name")
    if expected.get("runtime_scope") != COVERAGE_RUNTIME_SCOPE:
        raise ValueError("Stage2 identity is not coverage-only")
    current = resolve_coverage_stage2_identity(profile_name)
    if dict(expected) != current:
        raise RuntimeError(
            "Stage2 coverage model/runtime identity changed after launch; "
            "create a new experiment or restore the frozen configuration"
        )
    return current


__all__ = [
    "CHAT_MODEL_WRAPPER",
    "COVERAGE_RUNTIME_SCOPE",
    "RESPONSE_MODEL_WRAPPER",
    "STAGE2_IDENTITY_SCHEMA",
    "require_current_coverage_stage2_identity",
    "require_current_stage2_identity",
    "resolve_coverage_stage2_identity",
    "resolve_model_wrapper",
    "resolve_stage2_identity",
]
