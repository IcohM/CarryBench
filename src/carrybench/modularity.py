"""Build the frozen production-source manifest used by Modularity."""

from __future__ import annotations

import subprocess
from pathlib import Path


EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "third_party",
    "target",
    "build",
    "dist",
    "coverage",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
}
EXCLUDED_NAMES = {"compile.sh", "executable"}
TEST_PARTS = {"test", "tests", "spec", "specs"}
LANG_BY_EXT = {
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".h": "cpp",
    ".c": "c",
}


def _git_lines(workspace: Path, args: list[str]) -> list[str]:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=workspace,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(
            f"Modularity requires a Git-backed Stage1 workspace: {workspace}"
        ) from exc
    return [line for line in completed.stdout.splitlines() if line]


def source_manifest(workspace: Path) -> tuple[list[dict[str, str]], int, int]:
    """Return the CarryBench protocol's Git candidates minus tests/generated files."""

    workspace = workspace.resolve()
    values: set[str] = set()
    for args in (
        ["ls-files", "--others", "--exclude-standard"],
        ["diff", "--name-only", "--diff-filter=AMR", "HEAD"],
        ["diff", "--cached", "--name-only", "--diff-filter=AMR", "HEAD"],
    ):
        values.update(_git_lines(workspace, args))

    included: list[dict[str, str]] = []
    for relative in sorted(values):
        path = workspace / relative
        parts = Path(relative).parts
        lowered_parts = tuple(part.lower() for part in parts)
        ext = path.suffix.lower()
        stem = path.stem.lower()
        is_test = (
            any(part in TEST_PARTS for part in lowered_parts[:-1])
            or stem.startswith("test_")
            or stem.endswith("_test")
            or stem.endswith("_spec")
            or ".test." in path.name.lower()
            or ".spec." in path.name.lower()
        )
        if (
            not path.is_file()
            or ext not in LANG_BY_EXT
            or path.name in EXCLUDED_NAMES
            or any(part in EXCLUDED_DIRS for part in lowered_parts)
            or is_test
        ):
            continue
        try:
            binary = b"\0" in path.read_bytes()[:8192]
        except OSError:
            binary = True
        if binary:
            continue
        included.append({"path": relative, "language": LANG_BY_EXT[ext]})
    return included, len(values) - len(included), len(values)
