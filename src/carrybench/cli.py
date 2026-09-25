"""Thin dispatcher over the copied Stage1 and Stage2 workflows."""
from __future__ import annotations
import argparse, json, os, shutil, subprocess, sys
from pathlib import Path
from typing import Any

from carrybench.modularity import source_manifest

ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = ROOT / "src"
PYTHON = sys.executable
DIMENSIONS = ("analysability", "reusability", "testability", "modularity")

def load_config(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text())
    if "schema_version" not in value:
        base = json.loads((ROOT / "configs/main/carrybench_main.json").read_text())
        for key, item in value.items():
            base[key] = {**base[key], **item} if isinstance(item, dict) and isinstance(base.get(key), dict) else item
        value = base
    if value.get("schema_version") != "carrybench-main-v1":
        raise ValueError("unsupported CarryBench config schema")
    return value

def child(command: list[str], name: str, config: dict[str, Any]) -> None:
    env = dict(os.environ); env["PYTHONPATH"] = str(SOURCE_ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PROGRAMBENCH_MODELS_YAML"] = str((ROOT / config["producer"]["model_profiles"]).resolve())
    result = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True, check=False)
    out = ROOT / "runs" / config["experiment_id"] / name; out.mkdir(parents=True, exist_ok=True)
    (out / "child_execution.json").write_text(json.dumps({"command": command, "returncode": result.returncode, "stdout_tail": result.stdout[-4000:], "stderr_tail": result.stderr[-4000:]}, indent=2) + "\n")
    if result.returncode: raise RuntimeError(f"child workflow failed: {' '.join(command)}")

def stage1_commands(config: dict[str, Any]) -> list[list[str]]:
    p = config["producer"]; output = p["output_root"]
    generate = [PYTHON, "-m", "carrybench_stage1", "generate", "--mode", p["mode"], "--model-profile", p["model_profile"], "--output-root", output]
    for case in config["cases"]: generate += ["--task-ids", case]
    return [generate, [PYTHON, "-m", "carrybench_stage1", "eval", output]]

def stage1_artifacts(paths: list[Path], cases: set[str]) -> list[dict[str, str]]:
    artifacts = []
    for root in paths:
        manifests = sorted(root.glob("**/run_manifest.json"))
        for mpath in manifests:
            data = json.loads(mpath.read_text()); case = str(data.get("case_id") or data.get("task_id") or data.get("instance_id") or "")
            if case not in cases: continue
            run_root = mpath.parent
            ws = next((x for x in (run_root / "baseline_stage/output/workspace", run_root / "maintainable_stage/output/workspace") if x.is_dir()), None)
            if ws is None: raise ValueError(f"no frozen workspace for {case}: {run_root}")
            evals = sorted(run_root.glob(f"**/{case}*.eval.json"))
            if not evals: raise ValueError(f"no Stage1 eval for {case}: {run_root}")
            # Stage2 sees this label in generated configs and output paths.
            # Keep it independent of producer metadata to preserve blind
            # evaluation while retaining a stable host-side correspondence.
            label = f"artifact_{len(artifacts) + 1:04d}"
            artifacts.append({"label": label, "case": case, "workspace": str(ws), "eval": str(evals[0])})
    if not artifacts: raise ValueError("selected Stage1 roots contain no configured cases")
    return artifacts

def prepare(config: dict[str, Any], paths: list[Path]) -> dict[str, Any]:
    artifacts = stage1_artifacts(paths, set(config["cases"]))
    bound_cases = sorted({artifact["case"] for artifact in artifacts})
    analysability_seed = int(config["stage2"].get("analysability_seed", 0))
    out = ROOT / "runs" / config["experiment_id"] / "generated"; out.mkdir(parents=True, exist_ok=True)
    (out / "stage1_binding.json").write_text(
        json.dumps(
            {
                "schema_version": "carrybench-run-manifest-v1",
                "analysability_seed": analysability_seed,
                "artifacts": artifacts,
            },
            indent=2,
        )
        + "\n"
    )
    eval_root = out / "evals"
    for a in artifacts:
        d = eval_root / a["label"]; d.mkdir(parents=True, exist_ok=True); shutil.copy2(a["eval"], d / f"{a['case']}.eval.json")
    anal_paths = []
    for case in bound_cases:
        case_artifacts = [artifact for artifact in artifacts if artifact["case"] == case]
        case_slug = case.replace("/", "_").replace("__", "_").replace(".", "_")
        result_evals = {
            artifact["label"]: str(
                (eval_root / artifact["label"] / f"{case}.eval.json").relative_to(ROOT)
            )
            for artifact in case_artifacts
        }
        anal = {
            "experiment_id": config["experiment_id"] + "__analysability__" + case_slug,
            "run_root": f"runs/{config['experiment_id']}/analysability/{case}",
            "log_dir": f"logs/{config['experiment_id']}/analysability/{case}",
            "tests_root": "src/carrybench_stage1/data/tasks",
            "result_evals": result_evals,
            "stage2_model": {
                "chat_completions": True,
                "profile": config["maintainer"]["model_profile"],
                "step_limit": 200,
                "read_tool_budget": 5,
            },
            "sampling_defaults": {
                "method": "balanced_diverse",
                "sample_size": 50,
                "seed": analysability_seed,
            },
            "exams": {
                case: {
                    "question_bank": str(
                        Path(config["stage2"]["analysability_bank_root"]) / case
                    )
                }
            },
            "runs": [
                {
                    "run_id": artifact["label"] + "__" + case,
                    "stage1_result": artifact["label"],
                    "stage1_workspace": artifact["workspace"],
                    "task_id": case,
                }
                for artifact in case_artifacts
            ],
        }
        anal_path = out / f"analysability_{case_slug}.json"
        anal_path.write_text(json.dumps(anal, indent=2) + "\n")
        anal_paths.append((case_slug, anal_path))
    return {"out": out, "anal": anal_paths, "artifacts": artifacts}

def stage2_commands(config: dict[str, Any], prepared: dict[str, Any], dimensions: list[str]) -> list[tuple[str, list[str]]]:
    commands = []
    if "analysability" in dimensions:
        for case_slug, anal_path in prepared["anal"]:
            commands.append(("analysability." + case_slug, [PYTHON, "-m", "carrybench_analysability.workflow.cli", "run-experiment", "--config", str(anal_path.relative_to(ROOT))]))
    maintainer = config["maintainer"]["model_profile"]
    for a in prepared["artifacts"]:
        if "reusability" in dimensions:
            case_slug = a["case"].replace("/", "_").replace("__", "_").replace(".", "_")
            tasks = []
            for d in sorted((ROOT / config["stage2"]["reusability_task_root"]).iterdir()):
                contract = d / "task_contract.json"
                if contract.is_file() and json.loads(contract.read_text()).get("instance_id") == a["case"]: tasks.append({"stage1_artifact": a["workspace"], "task_pack": str(d.relative_to(ROOT))})
            if not tasks:
                raise ValueError(f"no Reusability task pack is available for case {a['case']}")
            p = prepared["out"] / f"reusability_{a['label']}__{case_slug}.json"; p.write_text(json.dumps({"schema_version": "pb-reusability-batch-config-v1", "experiment_id": p.stem, "stage2_profile": config["maintainer"]["model_profile"], "run_root": f"runs/{config['experiment_id']}/reusability/{a['label']}/{a['case']}", "log_root": f"logs/{config['experiment_id']}/reusability/{a['label']}/{a['case']}", "tasks": tasks}, indent=2) + "\n")
            commands.append(("reusability." + a["label"] + "." + case_slug, [PYTHON, "-m", "carrybench_reusability.workflow.batch", "--config", str(p.relative_to(ROOT)), "run"]))
        if "testability" in dimensions:
            bank = json.loads((ROOT / config["stage2"]["testability_bank_root"] / "golden_cost_v1.json").read_text())
            for task in bank.get("tasks", []):
                if task.get("instance_id") == a["case"]:
                    command = [PYTHON, "-m", "carrybench_testability.workflow.golden_cost_cli", "launch", "--experiment-id", f"{config['experiment_id']}__{a['label']}__{task['task_id']}", "--st1-path", a["workspace"], "--task-id", task["task_id"], "--instance-id", task["instance_id"], "--model-profile", maintainer]
                    commands.append((f"testability.{a['label']}.{task['task_id']}", command))
    if "modularity" in dimensions:
        rows = []
        for a in prepared["artifacts"]:
            files, excluded_count, candidate_count = source_manifest(Path(a["workspace"]))
            rows.append({"artifact_id": a["label"] + "__" + a["case"], "model": a["label"], "task_id": a["case"], "stage": "st1", "stage1_artifact": a["workspace"], "stage2_artifact": None, "candidate_files": candidate_count, "excluded_files": excluded_count, "source_files": files})
        mp = prepared["out"] / "modularity.json"; mp.write_text(json.dumps({"artifacts": rows}, indent=2) + "\n")
        commands.append(("modularity", ["node", "src/lcom_hs.js", "--manifest", str(mp.relative_to(ROOT)), "--out", f"runs/{config['experiment_id']}/modularity.json"]))
    return commands

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CarryBench workflow dispatcher")
    parser.add_argument("--config", type=Path, default=ROOT / "configs/main/carrybench_main.json")
    parser.add_argument("--workflow", required=True, choices=("stage1",) + DIMENSIONS)
    parser.add_argument("--stage1-path", action="append", type=Path, help="repeat for Stage2 artifact roots")
    parser.add_argument("--dimensions", help="optional comma-separated Stage2 subset")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv); config_path = args.config if args.config.is_absolute() else ROOT / args.config
    config = load_config(config_path.resolve())
    if args.workflow == "stage1":
        commands = [("stage1.generate", stage1_commands(config)[0]), ("stage1.eval", stage1_commands(config)[1])]
    else:
        if not args.stage1_path: parser.error("Stage2 requires at least one --stage1-path")
        prepared = prepare(config, [p.resolve() for p in args.stage1_path]); dimensions = [x.strip() for x in args.dimensions.split(",")] if args.dimensions else [args.workflow]
        if not dimensions or not set(dimensions).issubset(DIMENSIONS): parser.error("invalid Stage2 dimensions")
        commands = stage2_commands(config, prepared, dimensions)
    if args.dry_run:
        print(json.dumps({"workflow": args.workflow, "commands": [c for _, c in commands]}, indent=2)); return 0
    for name, command in commands: child(command, name, config)
    print(json.dumps({"status": "completed", "workflow": args.workflow, "count": len(commands)}, indent=2)); return 0

if __name__ == "__main__": raise SystemExit(main())
