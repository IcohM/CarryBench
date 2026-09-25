import json
from pathlib import Path

from carrybench_stage1.model_config import ModelProfile, load_profiles


def cost_from_traj(traj_path: Path, profile: ModelProfile) -> float:
    data = json.loads(traj_path.read_text())
    prompt = completion = cached = 0
    for msg in data.get("messages", []):
        extra = msg.get("extra") or {}
        resp = extra.get("response") or {}
        usage = resp.get("usage") if isinstance(resp, dict) else None
        if not usage:
            continue
        prompt += usage.get("prompt_tokens", 0) or 0
        completion += usage.get("completion_tokens", 0) or 0
        details = usage.get("prompt_tokens_details") or {}
        cached += details.get("cached_tokens", 0) or 0
    uncached = max(prompt - cached, 0)
    return (
        uncached * profile.input_price / 1_000_000
        + cached * profile.cache_hit_price / 1_000_000
        + completion * profile.output_price / 1_000_000
    )


def cost_from_run_stages(run_dir: Path, model_slug: str) -> float:
    profiles = load_profiles()
    profile = profiles.get(model_slug)
    if profile is None or not profile.input_price:
        return 0.0
    total = 0.0
    stages = (
        ("baseline_stage", "baseline"),
        ("maintainable_stage", "maintainable"),
        ("interleaved_stage", "interleaved"),
        ("design_stage", "design"),
        ("coding_stage", "coding"),
        ("implementation_stage", "qpm_implementation"),
        ("review_stage", "qpm_review"),
        ("audit_stage", "qpm_reconcile_audit"),
        ("repair_stage", "qpm_reconcile_repair"),
        ("review_plan_stage", "review_plan"),
        ("review_stage", "maintainable_review"),
    )
    for stage_dir_name, stage_name in stages:
        stage_dir = run_dir / stage_dir_name
        if not stage_dir.is_dir():
            continue
        for traj_path in (
            stage_dir / "output" / f"{stage_name}.traj.json",
            stage_dir / "mini_swe_agent_home" / "last_mini_run.traj.json",
        ):
            if traj_path.exists():
                total += cost_from_traj(traj_path, profile)
                break
    return total


def cost_from_run_manifest(start: Path) -> float:
    search_dir = start
    for _ in range(3):
        manifest_path = search_dir / "run_manifest.json"
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text())
            return cost_from_run_stages(search_dir, manifest.get("model_slug", ""))
        search_dir = search_dir.parent
    return 0.0
