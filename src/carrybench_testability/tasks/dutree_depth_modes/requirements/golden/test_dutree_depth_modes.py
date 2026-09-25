#!/usr/bin/env python3
"""LLM-free golden observer for dutree depth/collection modes."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from golden_observer_support import bounded_run, failure_name
except ImportError:  # source-tree unit tests
    sys.path.insert(0, str(Path(__file__).resolve().parents[5]))
    from carrybench_testability.tasks.golden_observer_support import bounded_run, failure_name


SPEC = Path(__file__).resolve().parents[1] / "spec.json"
DATA = json.loads(SPEC.read_text(encoding="utf-8"))
ROOT_RE = re.compile(r"^\[\s*(.*?)\s+(\d+)\s+B\s*\]$")
ENTRY_RE = re.compile(
    # Keep the tree indentation bars in prefix; the first following bar is
    # the label/bar boundary, including when a long label has no padding.
    # Stage1 implementations use both one- and multi-stroke connectors and
    # either padded or compact vertical indentation guides.
    r"^(?P<prefix>(?:(?:│  |   |│))*)(?:├─+|└─+)\s*(?P<label>[^│]*?)\s*│.*?\s+(?P<size>\d+)\s+B\s*$"
)


def prefix_depth(prefix: str) -> int:
    """Count padded, compact, and blank tree-indent units."""

    depths: list[set[int]] = [set() for _ in range(len(prefix) + 1)]
    depths[0].add(0)
    for offset, counts in enumerate(depths):
        for token in ("│  ", "   ", "│"):
            if prefix.startswith(token, offset):
                depths[offset + len(token)].update(count + 1 for count in counts)
    if len(depths[-1]) != 1:
        raise ValueError(f"cannot determine tree depth from prefix: {prefix!r}")
    return depths[-1].pop() + 1


def make_fixture(root: Path) -> Path:
    fixture = DATA["fixture"]
    tree = root / str(fixture["root"])
    tree.mkdir(parents=True, exist_ok=True)
    for relative, content in fixture["files"].items():
        path = tree / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(content), encoding="utf-8")
    for relative in fixture.get("empty_dirs", []):
        (tree / relative).mkdir(parents=True, exist_ok=True)
    return tree


def parse_tree(stdout: str, fixture_root: Path) -> dict[str, Any]:
    lines = [line.rstrip("\n") for line in stdout.splitlines() if line.strip()]
    if not lines:
        return {
            "root_label": "",
            "root_label_class": "other",
            "root_size_bytes": 0,
            "entries": [],
            "normalized_paths": [],
            "depth_histogram": {},
            "leaf_paths": [],
            "aggregated_count": 0,
            "aggregated_bytes": 0,
        }
    root_match = ROOT_RE.match(lines[0].strip())
    if root_match is None:
        raise ValueError(f"cannot parse root line: {lines[0]!r}")
    stack: list[str] = []
    entries: list[dict[str, Any]] = []
    occurrences: Counter[str] = Counter()
    for line in lines[1:]:
        match = ENTRY_RE.match(line)
        if match is None:
            raise ValueError(f"cannot parse entry line: {line!r}")
        depth = prefix_depth(match.group("prefix"))
        label = match.group("label").strip()
        size = int(match.group("size"))
        while len(stack) >= depth:
            stack.pop()
        parent = stack[-1] if stack else "."
        if label == "<aggregated>":
            occurrences[parent] += 1
            index = occurrences[parent]
            suffix = "/<aggregated>" if index == 1 else f"/<aggregated>#{index}"
            path = suffix[1:] if parent == "." else parent + suffix
        else:
            path = label if parent == "." else parent + "/" + label
        entries.append(
            {
                "depth": depth,
                "path": path,
                "label": label,
                "size_bytes": size,
                "aggregated": label == "<aggregated>",
            }
        )
        if label != "<aggregated>":
            stack.append(path)
    paths = [entry["path"] for entry in entries]
    parent_paths = {path.rsplit("/", 1)[0] for path in paths if "/" in path}
    leaves = [path for path in paths if path not in parent_paths]
    aggregates = [entry for entry in entries if entry["aggregated"]]
    raw_root_label = root_match.group(1).strip()
    if raw_root_label == fixture_root.name:
        root_label = raw_root_label
        root_label_class = "fixture"
    elif raw_root_label == "<collection>":
        root_label = raw_root_label
        root_label_class = "collection"
    elif raw_root_label == fixture_root.parent.name:
        # Keep the category, not the random temporary-directory suffix.
        root_label = "<working-directory>"
        root_label_class = "working_directory"
    else:
        root_label = raw_root_label
        root_label_class = "other"
    return {
        "root_label": root_label,
        "root_label_class": root_label_class,
        "root_size_bytes": int(root_match.group(2)),
        "entries": entries,
        "normalized_paths": paths,
        "depth_histogram": dict(sorted(Counter(str(entry["depth"]) for entry in entries).items())),
        "leaf_paths": leaves,
        "aggregated_count": len(aggregates),
        "aggregated_bytes": sum(entry["size_bytes"] for entry in aggregates),
    }


def empty_tree_observation() -> dict[str, Any]:
    """Contract-valid observation used when a tree cannot be decoded."""

    return {
        "root_label": "",
        "root_label_class": "other",
        "root_size_bytes": 0,
        "entries": [],
        "normalized_paths": [],
        "depth_histogram": {},
        "leaf_paths": [],
        "aggregated_count": 0,
        "aggregated_bytes": 0,
    }


def run_scenario(executable: Path, scenario: dict[str, Any]) -> dict[str, Any]:
    executable = executable.resolve()
    with tempfile.TemporaryDirectory(prefix="dutree-depth-") as tmp:
        fixture_root = make_fixture(Path(tmp))
        commands = scenario["commands"]
        if len(commands) != 1 or commands[0].get("id") != "observe":
            raise ValueError(f"scenario {scenario.get('id')!r} must define one observe command")
        trusted_args = commands[0]["args"]
        args = [str(value).replace("{ROOT}", str(fixture_root)) for value in trusted_args]
        command = (
            [str(executable), *args, str(fixture_root)]
            if not any("{ROOT}" in str(value) for value in trusted_args)
            else [str(executable), *args]
        )
        completed = bounded_run(command, cwd=Path(tmp), timeout=30)
        if failure_name(completed) is not None:
            result = empty_tree_observation()
        else:
            try:
                result = parse_tree(completed.stdout.decode("utf-8", "replace"), fixture_root)
            except (TypeError, ValueError, UnicodeError, OverflowError):
                # Malformed candidate output is data, not an observer crash.
                result = empty_tree_observation()
        result["process_exit_code"] = completed.returncode
        return result


def paths(metric: dict[str, Any]) -> set[str]:
    return set(metric["normalized_paths"])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("executable", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    scenarios = DATA["scenarios"]
    observations = {item["id"]: run_scenario(args.executable, item) for item in scenarios}
    relations = {
        "depth_growth": {
            "introduced_at_depth_2": sorted(paths(observations["depth_2"]) - paths(observations["depth_1"])),
            "introduced_at_depth_3": sorted(paths(observations["depth_3"]) - paths(observations["depth_2"])),
            "max_depth": {
                name: max((entry["depth"] for entry in observations[name]["entries"]), default=0)
                for name in ("depth_1", "depth_2", "depth_3")
            },
        },
        "summary_vs_depth_1": {
            "only_depth_1": sorted(paths(observations["depth_1"]) - paths(observations["summary"])),
            "only_summary": sorted(paths(observations["summary"]) - paths(observations["depth_1"])),
        },
        "collection": {
            "root_label": observations["collection"]["root_label"],
            "ordered_paths": observations["collection"]["normalized_paths"],
        },
    }
    result = {
        "status": "completed",
        "scenario_order": [item["id"] for item in scenarios],
        "scenarios": observations,
        "relations": relations,
    }
    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()
