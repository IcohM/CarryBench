from __future__ import annotations

import shutil
from pathlib import Path


# The analysability agent needs source visibility but should not receive
# generated executables or bulky build artifacts.
PRELOAD_EXCLUDED_NAMES = {
    ".agents",
    ".codex",
    ".git",
    ".hg",
    ".svn",
    "target",
    "__pycache__",
    "quality_plan",
    "design_bundle",
}

PRELOAD_EXCLUDED_FILE_NAMES = {
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".programbench_eval_job.json",
    ".pypirc",
    "executable",
    "auth.json",
    "a.out",
    "cookies.json",
    "credentials.json",
    "run_manifest.json",
    "secrets.json",
    "stage_manifest.json",
    "token.json",
}

PRELOAD_CREDENTIAL_SUFFIXES = {".key", ".p12", ".pem", ".pfx", ".ppk"}

PRELOAD_BINARY_SUFFIXES = {
    ".class",
    ".dll",
    ".dylib",
    ".exe",
    ".jar",
    ".o",
    ".pyc",
    ".pyo",
    ".so",
    ".wasm",
}

PRELOAD_SOURCE_LIKE_SUFFIXES = {
    ".bash",
    ".c",
    ".cc",
    ".cjs",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".js",
    ".json",
    ".kt",
    ".lua",
    ".mjs",
    ".php",
    ".pl",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".swift",
    ".toml",
    ".ts",
    ".txt",
    ".yaml",
    ".yml",
}


def _has_source_like_suffix(path: Path) -> bool:
    return path.suffix.lower() in PRELOAD_SOURCE_LIKE_SUFFIXES


def _looks_binary_file(path: Path) -> bool:
    try:
        chunk = path.read_bytes()[:4096]
    except OSError:
        # Unreadable files cannot be handed to the read-only analysis agent and
        # may otherwise crash preload when copied through a symlink.
        return True
    return b"\0" in chunk


def _read_symlink(source_path: Path) -> Path | None:
    if not source_path.is_symlink():
        return None
    try:
        return source_path.readlink()
    except OSError:
        return None


def _symlink_target(source_path: Path, link_target: Path) -> Path:
    if link_target.is_absolute():
        return link_target
    return source_path.parent / link_target


def excluded_from_handoff(path: Path, *, source_path: Path | None = None) -> bool:
    if any(part in PRELOAD_EXCLUDED_NAMES for part in path.parts):
        return True
    name = path.name
    if name == ".env" or name.startswith(".env."):
        return True
    if name in PRELOAD_EXCLUDED_FILE_NAMES:
        return True
    if path.suffix.lower() in PRELOAD_CREDENTIAL_SUFFIXES:
        return True
    if path.suffix.lower() in PRELOAD_BINARY_SUFFIXES:
        return True
    if source_path is not None and source_path.is_symlink():
        link_target = _read_symlink(source_path)
        if link_target is None:
            return True
        if link_target.is_absolute():
            return True
        if any(part in PRELOAD_EXCLUDED_NAMES for part in link_target.parts):
            return True
        target_path = _symlink_target(source_path, link_target)
        if target_path.name in PRELOAD_EXCLUDED_FILE_NAMES:
            return True
        if target_path.suffix.lower() in PRELOAD_BINARY_SUFFIXES:
            return True
        try:
            if not target_path.exists():
                return True
            if target_path.is_file():
                return _looks_binary_file(target_path)
        except OSError:
            return True
        return False
    if source_path is not None and source_path.is_file() and not _has_source_like_suffix(path):
        return _looks_binary_file(source_path)
    return False


def copy_workspace_for_analysis(source: Path, dest: Path) -> None:
    if not source.exists():
        raise FileNotFoundError(f"source workspace does not exist: {source}")
    if not source.is_dir():
        raise NotADirectoryError(f"source workspace is not a directory: {source}")
    if not (source / "compile.sh").exists():
        raise FileNotFoundError(f"source workspace is missing compile.sh: {source}")

    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True, exist_ok=True)
    for child in sorted(source.iterdir()):
        if excluded_from_handoff(child.relative_to(source), source_path=child):
            continue
        target = dest / child.name
        if child.is_symlink():
            shutil.copy2(child, target, follow_symlinks=False)
        elif child.is_dir():
            shutil.copytree(
                child,
                target,
                symlinks=True,
                ignore=lambda directory, names: {
                    name
                    for name in names
                    if excluded_from_handoff(
                        (Path(directory) / name).relative_to(source),
                        source_path=Path(directory) / name,
                    )
                },
            )
        else:
            shutil.copy2(child, target)
