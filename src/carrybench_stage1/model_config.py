from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_MODELS_YAML = PROJECT_ROOT / "models.yaml"
_REGISTRY_DIR = Path(tempfile.gettempdir()) / "programbench_model_registries"

_ENV_VAR_RE = re.compile(r"\$\{([^}]+)\}")


def load_project_dotenv() -> None:
    load_dotenv(PROJECT_ROOT / ".env")


def _resolve_env_refs(value: str) -> str:
    """Replace ``${VAR}`` references with the corresponding env var value."""
    def _replacer(m: re.Match) -> str:
        return os.environ.get(m.group(1), "")
    return _ENV_VAR_RE.sub(_replacer, value)


def _resolve_dict(d: dict) -> dict:
    return {k: _resolve(v) for k, v in d.items()}


def _resolve(v: object) -> object:
    if isinstance(v, str):
        return _resolve_env_refs(v)
    if isinstance(v, dict):
        return _resolve_dict(v)
    if isinstance(v, list):
        return [_resolve(i) for i in v]
    return v


@dataclass
class ModelProfile:
    model: str
    custom_llm_provider: str = ""
    api_key: str = ""
    api_base: str = ""
    cost_limit: float = 0
    model_class: str = ""
    model_registry: str = ""
    cost_tracking: str = "ignore_errors"
    # Pricing in $/M tokens (e.g. 0.14 means $0.14 per 1M input tokens).
    # Used to auto-generate a litellm model registry for cost tracking.
    input_price: float = 0
    output_price: float = 0
    cache_hit_price: float = 0  # $/M cached input tokens
    reasoning_effort: str = ""  # OpenAI reasoning models: low | medium | high
    model_kwargs: dict[str, object] = field(default_factory=dict)
    context_window: dict[str, object] = field(default_factory=dict)


def load_profiles(path: Path | None = None) -> dict[str, ModelProfile]:
    load_project_dotenv()
    path = path or Path(os.environ.get("PROGRAMBENCH_MODELS_YAML", str(DEFAULT_MODELS_YAML)))
    raw = yaml.safe_load(path.read_text())
    profiles = {}
    for name, cfg in raw.get("profiles", {}).items():
        cfg = _resolve(cfg)
        profiles[name] = ModelProfile(
            model=cfg["model"],
            custom_llm_provider=cfg.get("custom_llm_provider", ""),
            api_key=cfg.get("api_key", ""),
            api_base=cfg.get("api_base", ""),
            cost_limit=cfg.get("cost_limit", 0),
            model_class=cfg.get("model_class", ""),
            model_registry=cfg.get("model_registry", ""),
            cost_tracking=cfg.get("cost_tracking", "ignore_errors"),
            input_price=cfg.get("input_price", 0),
            output_price=cfg.get("output_price", 0),
            cache_hit_price=cfg.get("cache_hit_price", 0),
            reasoning_effort=cfg.get("reasoning_effort", ""),
            model_kwargs=cfg.get("model_kwargs", {}),
            context_window=cfg.get("context_window", {}),
        )
    return profiles


def _generate_model_registry(profile: ModelProfile) -> str | None:
    """Generate a litellm model registry YAML from pricing fields.

    Prices in the profile are in $/M tokens; litellm needs $/token.
    Returns the path to the generated YAML, or None if no pricing is set.
    """
    if not profile.input_price and not profile.output_price:
        return None

    _REGISTRY_DIR.mkdir(parents=True, exist_ok=True)
    # Use a stable filename so the same profile always maps to the same file.
    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", profile.model)
    registry_path = _REGISTRY_DIR / f"registry_{safe_name}.json"

    registry = {
        profile.model: {
            "max_tokens": 1_000_000,
            "input_cost_per_token": profile.input_price / 1_000_000,
            "output_cost_per_token": profile.output_price / 1_000_000,
        }
    }
    if profile.cache_hit_price:
        registry[profile.model]["cache_read_input_token_cost"] = profile.cache_hit_price / 1_000_000
    registry_path.write_text(json.dumps(registry, indent=2))
    return str(registry_path)


def profile_to_env(profile: ModelProfile) -> dict[str, str]:
    """Convert a ModelProfile into the env vars that carrybench_stage1.agent.stage reads."""
    provider = profile.custom_llm_provider
    api_base = profile.api_base
    env: dict[str, str] = {
        "PROGRAMBENCH_MINI_MODEL": profile.model,
        "PROGRAMBENCH_MINI_CUSTOM_LLM_PROVIDER": provider,
        "PROGRAMBENCH_MINI_COST_LIMIT": str(profile.cost_limit),
        "PROGRAMBENCH_MINI_COST_TRACKING": profile.cost_tracking,
        # Always set this key so changing profiles in one process cannot leak
        # request parameters from the previous profile.
        "PROGRAMBENCH_MINI_MODEL_KWARGS": json.dumps(profile.model_kwargs, sort_keys=True),
        "PROGRAMBENCH_MINI_CONTEXT_WINDOW": json.dumps(profile.context_window, sort_keys=True),
    }
    if provider == "openai" or provider == "":
        env["PROGRAMBENCH_OPENAI_API_KEY"] = profile.api_key
        if profile.api_key:
            env["OPENAI_API_KEY"] = profile.api_key
        if api_base:
            env["PROGRAMBENCH_OPENAI_API_BASE"] = api_base
            env["PROGRAMBENCH_MINI_API_BASE"] = api_base
            env["OPENAI_API_BASE"] = api_base
    elif provider == "anthropic":
        env["PROGRAMBENCH_ANTHROPIC_API_KEY"] = profile.api_key
        if profile.api_key:
            env["ANTHROPIC_API_KEY"] = profile.api_key
        if api_base:
            env["PROGRAMBENCH_ANTHROPIC_API_BASE"] = api_base
            env["PROGRAMBENCH_MINI_API_BASE"] = api_base
    if profile.model_class:
        env["PROGRAMBENCH_MINI_MODEL_CLASS"] = profile.model_class
    if profile.reasoning_effort:
        env["PROGRAMBENCH_MINI_REASONING_EFFORT"] = profile.reasoning_effort
    # Prefer explicit model_registry; otherwise auto-generate from pricing.
    if profile.model_registry:
        env["PROGRAMBENCH_MINI_MODEL_REGISTRY"] = profile.model_registry
    else:
        auto_registry = _generate_model_registry(profile)
        if auto_registry:
            env["PROGRAMBENCH_MINI_MODEL_REGISTRY"] = auto_registry
    return env


def model_kwargs_from_env() -> dict[str, object]:
    """Load profile-level mini-agent request parameters from the environment."""
    raw = os.environ.get("PROGRAMBENCH_MINI_MODEL_KWARGS", "")
    if not raw:
        return {}
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("PROGRAMBENCH_MINI_MODEL_KWARGS must contain a JSON object")
    return value
