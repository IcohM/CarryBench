"""Executed-line collection and Stage1-to-Stage2 provenance classification."""

from __future__ import annotations

import difflib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import token as python_token
import tokenize
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Sequence

from carrybench_testability.workflow.coverage_adapters import (
    SUPPORTED_LANGUAGES,
    detect_language_from_inventory,
)

from .native_coverage import (
    NativeCoverageError,
    admit_collectors,
    collect_c_process_tree_lines,
    export_rust_lines,
)
from .oracle import RuntimeContext, consumer_input

SOURCE_SUFFIXES = {
    ".py", ".pyw", ".go", ".rs", ".c", ".cc", ".cpp", ".cxx",
    ".h", ".hh", ".hpp", ".hxx",
}
IGNORED_PARTS = {
    ".git", ".hg", ".svn", "__pycache__", "build", "dist",
    "node_modules", "out", "target", "vendor",
}
EXACT_CLONE_MIN_TOKENS = 24


class CoverageError(RuntimeError):
    """The final Stage2 artifact could not produce source-line coverage."""


def _is_source(path: Path, relative: Path) -> bool:
    if any(part in IGNORED_PARTS for part in relative.parts):
        return False
    if relative.suffix.lower() in SOURCE_SUFFIXES:
        return True
    if relative.name in {"executable", "reuse-consumer"}:
        try:
            return "python" in path.open("rb").readline().decode("utf-8", "ignore")
        except OSError:
            return False
    return False


def source_inventory(root: Path) -> list[Path]:
    return sorted(
        path for path in root.rglob("*")
        if path.is_file() and not path.is_symlink() and _is_source(path, path.relative_to(root))
    )


def snapshot_stage1(stage1: Path, destination: Path) -> dict[str, Any]:
    source_root = destination / "source"
    source_root.mkdir(parents=True, exist_ok=True)
    files = []
    for source in source_inventory(stage1):
        relative = source.relative_to(stage1)
        target = source_root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        payload = source.read_bytes()
        files.append({
            "path": relative.as_posix(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
        })
    manifest = {"schema_version": "pb-reusability-stage1-source-v1", "files": files}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def detect_languages(workspace: Path) -> list[str]:
    compile_text = (workspace / "compile.sh").read_text(encoding="utf-8", errors="replace")
    inventory = [
        path.relative_to(workspace).as_posix()
        for path in workspace.rglob("*")
        if path.is_file() and not path.is_symlink()
        and not any(part in IGNORED_PARTS for part in path.relative_to(workspace).parts)
    ]
    executable_head = ""
    executable = workspace / "executable"
    if executable.is_file() and not executable.is_symlink():
        executable_head = executable.open("rb").read(4096).decode("utf-8", "replace")
    detection = detect_language_from_inventory(
        inventory,
        compile_script=compile_text,
        executable_head=executable_head,
    )
    sources = source_inventory(workspace)
    present = {
        "python": any(
            path.suffix.lower() in {".py", ".pyw"}
            or path.name in {"executable", "reuse-consumer"}
            for path in sources
        ),
        "go": any(path.suffix.lower() == ".go" for path in sources),
        "c": any(path.suffix.lower() in {".c", ".cc", ".cpp", ".cxx"} for path in sources),
        "rust": any(path.suffix.lower() == ".rs" for path in sources),
    }
    languages: list[str] = []
    if detection.language is not None:
        languages.append(detection.language)
        present[detection.language] = True
    for language in SUPPORTED_LANGUAGES:
        if present[language] and language not in languages:
            languages.append(language)
    if not languages:
        raise CoverageError("reusability coverage supports Python, Go, C/C++, and Rust source")
    return languages


def detect_language(workspace: Path) -> str:
    """Backward-compatible primary-language helper."""
    return detect_languages(workspace)[0]


def _run_container(
    *,
    image: str,
    workspace: Path,
    fixtures: Path,
    coverage_root: Path,
    command: str,
    input_text: str = "",
    trace_hook: Path | None = None,
    timeout: int = 180,
    network: str = "none",
) -> subprocess.CompletedProcess[str]:
    argv = [
        "docker", "run", "--rm", "-i", "--network", network,
        "-v", f"{workspace.resolve()}:/workspace:rw",
        "-v", f"{fixtures.resolve()}:/fixtures:ro",
        "-v", f"{coverage_root.resolve()}:/coverage:rw",
    ]
    if trace_hook is not None:
        argv.extend(["-v", f"{trace_hook.resolve()}:/trace_hook:ro"])
    argv.extend(["--entrypoint", "/bin/sh", image, "-lc", command])
    return subprocess.run(
        argv, input=input_text, capture_output=True, text=True, timeout=timeout, check=False
    )


def _load_python_lines(root: Path) -> dict[str, set[int]]:
    merged: dict[str, set[int]] = {}
    for path in sorted(root.glob("python-lines-*.json")):
        value = json.loads(path.read_text(encoding="utf-8"))
        for relative, lines in value.items():
            merged.setdefault(relative, set()).update(int(line) for line in lines)
    return merged


def _merge_line_maps(*values: Mapping[str, set[int]]) -> dict[str, set[int]]:
    merged: dict[str, set[int]] = {}
    for value in values:
        for path, lines in value.items():
            merged.setdefault(path, set()).update(lines)
    return merged


def normalize_archive_execution_paths(
    workspace: Path,
    executed: Mapping[str, Iterable[int]],
) -> tuple[dict[str, set[int]], dict[str, Any]]:
    """Map Python zipapp member traces to byte-identical workspace sources.

    Python reports a module imported from a zipapp as, for example,
    ``executable/pkg/module.py``.  That path is not a regular workspace file,
    even when the zipapp was built directly from ``src/pkg/module.py``.  A
    mapping is admitted only when the reported prefix is a zip archive and a
    unique workspace source has bytes identical to the named archive member.
    """
    normalized: dict[str, set[int]] = {}
    mappings: dict[str, str] = {}
    ambiguous: list[str] = []
    source_paths = source_inventory(workspace)
    archive_cache: dict[Path, zipfile.ZipFile | None] = {}

    def archive(path: Path) -> zipfile.ZipFile | None:
        if path not in archive_cache:
            try:
                archive_cache[path] = zipfile.ZipFile(path) if zipfile.is_zipfile(path) else None
            except (OSError, zipfile.BadZipFile):
                archive_cache[path] = None
        return archive_cache[path]

    try:
        for reported, raw_lines in executed.items():
            relative = PurePosixPath(str(reported))
            target = relative.as_posix()
            parts = relative.parts
            for split in range(1, len(parts)):
                archive_path = workspace.joinpath(*parts[:split])
                if not archive_path.is_file() or archive_path.is_symlink():
                    continue
                opened = archive(archive_path)
                if opened is None:
                    continue
                member = PurePosixPath(*parts[split:]).as_posix()
                try:
                    payload = opened.read(member)
                except KeyError:
                    continue
                candidates = [
                    path for path in source_paths
                    if (
                        path.relative_to(workspace).as_posix() == member
                        or path.relative_to(workspace).as_posix().endswith(f"/{member}")
                    )
                    and path.read_bytes() == payload
                ]
                if len(candidates) == 1:
                    target = candidates[0].relative_to(workspace).as_posix()
                    mappings[relative.as_posix()] = target
                elif len(candidates) > 1:
                    ambiguous.append(relative.as_posix())
                break
            normalized.setdefault(target, set()).update(int(line) for line in raw_lines)
    finally:
        for opened in archive_cache.values():
            if opened is not None:
                opened.close()

    return normalized, {
        "policy": "byte-identical-python-archive-member-v1",
        "mapped_paths": mappings,
        "ambiguous_paths": sorted(set(ambiguous)),
    }


def _instrumented_build_command(
    workspace: Path, languages: Sequence[str]
) -> str:
    """Build with coverage even when a Rust script invokes rustc directly."""
    prefixes: list[str] = []
    if "go" in languages:
        # A task compile script may assign GOFLAGS itself (for example
        # ``GOFLAGS=-mod=mod``), silently disabling the evaluator's coverage
        # instrumentation.  Put a tiny go wrapper first on PATH so the final
        # value is enforced at the tool boundary rather than at script entry.
        prefixes.extend([
            "PB_REAL_GO=$(command -v go); export PB_REAL_GO;",
            "mkdir -p /coverage/go-wrapper;",
            "printf '%s\\n' '#!/bin/sh' 'export GOFLAGS=\"${GOFLAGS:+$GOFLAGS }-cover\"' 'exec \"$PB_REAL_GO\" \"$@\"' > /coverage/go-wrapper/go;",
            "chmod +x /coverage/go-wrapper/go;",
            "PATH=\"/coverage/go-wrapper:$PATH\"",
        ])
    if "rust" in languages:
        compile_text = (workspace / "compile.sh").read_text(
            encoding="utf-8", errors="replace"
        )
        uses_cargo = re.search(r"(?m)(?:^|[;&|]\s*|\s)cargo(?:\s|$)", compile_text)
        uses_direct_rustc = re.search(
            r"(?m)(?:^|[;&|]\s*|\s)rustc(?:\s|$)", compile_text
        )
        if uses_direct_rustc and not uses_cargo:
            return (
                "PB_REAL_RUSTC=$(command -v rustc); "
                "mkdir -p /coverage/rustc-wrapper; "
                "printf '%s\\n' '#!/bin/sh' "
                "'exec \"$PB_REAL_RUSTC\" -C instrument-coverage \"$@\"' "
                "> /coverage/rustc-wrapper/rustc; "
                "chmod +x /coverage/rustc-wrapper/rustc; "
                + " ".join(prefixes)
                + (" " if prefixes else "")
                + "PB_REAL_RUSTC=\"$PB_REAL_RUSTC\" "
                "PATH=\"/coverage/rustc-wrapper:$PATH\" "
                "RUSTFLAGS='-C instrument-coverage' bash ./compile.sh"
            )
        prefixes.append("RUSTFLAGS='-C instrument-coverage'")
    return " ".join(prefixes + ["bash ./compile.sh"])


def collect_process_tree_coverage(
    workspace: Path,
    suite: Mapping[str, Any],
    fixtures: Path,
    context: RuntimeContext,
    output: Path,
    *,
    image: str,
    trace_hook: Path,
    network: str = "none",
    languages: Sequence[str] | None = None,
    admission: Mapping[str, Any] | None = None,
) -> dict[str, set[int]]:
    selected = list(languages or detect_languages(workspace))
    try:
        collector_admission = dict(admission or admit_collectors(image, selected))
    except NativeCoverageError as exc:
        raise CoverageError(str(exc)) from exc
    collected: list[Mapping[str, set[int]]] = []
    if any(language in selected for language in ("python", "go", "rust")):
        collected.append(_collect_python_go_rust_lines(
            workspace=workspace,
            suite=suite,
            fixtures=fixtures,
            context=context,
            output=output,
            image=image,
            trace_hook=trace_hook,
            network=network,
            languages=selected,
            admission=collector_admission,
        ))
    if "c" in selected:
        try:
            collected.append(collect_c_process_tree_lines(
                workspace=workspace,
                suite=suite,
                fixtures=fixtures,
                context=context,
                output=output / "native-c",
                admission=collector_admission,
                network=network,
            ))
        except NativeCoverageError as exc:
            raise CoverageError(str(exc)) from exc
    return _merge_line_maps(*collected)


def _collect_python_go_rust_lines(
    *,
    workspace: Path,
    suite: Mapping[str, Any],
    fixtures: Path,
    context: RuntimeContext,
    output: Path,
    image: str,
    trace_hook: Path,
    network: str,
    languages: Sequence[str],
    admission: Mapping[str, Any],
) -> dict[str, set[int]]:
    for phase in ("startup", "workload"):
        for collector in ("python", "go", "rust"):
            path = output / phase / collector
            path.mkdir(parents=True, exist_ok=True)
            os.chmod(path, 0o777)
    os.chmod(output, 0o777)
    build_command = _instrumented_build_command(workspace, languages)
    build = _run_container(
        image=image,
        workspace=workspace,
        fixtures=fixtures,
        coverage_root=output,
        command=f"cd /workspace; umask 000; {build_command}",
        timeout=600,
        network=network,
    )
    if build.returncode:
        raise CoverageError(f"instrumented build failed: {(build.stderr or build.stdout)[-1200:]}")
    command = (
        "export PYTHONPATH=/trace_hook PB_REUSE_WORKSPACE=/workspace; "
        "export PB_REUSE_TRACE_DIR=/coverage/$PB_PHASE/python; "
        "export GOCOVERDIR=/coverage/$PB_PHASE/go; "
        "export LLVM_PROFILE_FILE=/coverage/$PB_PHASE/rust/rust-%m-%p.profraw; "
        "cd /workspace; ./reuse-consumer"
    )
    invalid = next(case for case in suite["cases"] if "invalid_raw" in case)
    completed = _run_container(
        image=image, workspace=workspace, fixtures=fixtures, coverage_root=output,
        command=f"export PB_PHASE=startup; {command}",
        input_text=consumer_input(invalid, context, container=True),
        trace_hook=trace_hook,
        network=network,
    )
    if completed.returncode == 0:
        raise CoverageError("startup control was unexpectedly accepted")
    for case in suite["cases"]:
        if "expected" not in case:
            continue
        completed = _run_container(
            image=image, workspace=workspace, fixtures=fixtures, coverage_root=output,
            command=f"export PB_PHASE=workload; {command}",
            input_text=consumer_input(case, context, container=True),
            trace_hook=trace_hook,
            network=network,
        )
        if completed.returncode:
            raise CoverageError(f"instrumented consumer failed for {case['id']}: {completed.stderr[:700]}")

    startup_python = _load_python_lines(output / "startup" / "python")
    workload_python = _load_python_lines(output / "workload" / "python")
    startup_go: dict[str, set[int]] = {}
    workload_go: dict[str, set[int]] = {}
    if "go" in languages:
        for phase in ("startup", "workload"):
            raw_dir = output / phase / "go"
            if not any(raw_dir.iterdir()):
                continue
            profile = output / f"{phase}-go.txt"
            export = _run_container(
                image=image,
                workspace=workspace,
                fixtures=fixtures,
                coverage_root=output,
                command=f"cd /workspace; go tool covdata textfmt -i=/coverage/{phase}/go -o=/coverage/{phase}-go.txt",
                trace_hook=trace_hook,
                network=network,
            )
            if export.returncode:
                raise CoverageError(f"Go coverage export failed for {phase}: {export.stderr[-1000:]}")
            parsed = _parse_go_profile(profile, workspace)
            if phase == "startup":
                startup_go = parsed
            else:
                workload_go = parsed

    startup_rust: dict[str, set[int]] = {}
    workload_rust: dict[str, set[int]] = {}
    if "rust" in languages:
        for phase in ("startup", "workload"):
            raw_dir = output / phase / "rust"
            try:
                parsed = export_rust_lines(
                    raw_dir=raw_dir,
                    workspace=workspace,
                    output=output / f"{phase}-rust",
                    admission=admission,
                )
            except NativeCoverageError as exc:
                raise CoverageError(str(exc)) from exc
            if phase == "startup":
                startup_rust = parsed
            else:
                workload_rust = parsed

    startup_lines = _merge_line_maps(startup_python, startup_go, startup_rust)
    workload_lines = _merge_line_maps(workload_python, workload_go, workload_rust)
    return {
        path: lines - startup_lines.get(path, set())
        for path, lines in workload_lines.items()
        if lines - startup_lines.get(path, set())
    }


_GO_PROFILE = re.compile(r"^(?P<file>.+):(?P<start>\d+)\.\d+,(?P<end>\d+)\.\d+\s+\d+\s+(?P<count>\d+)$")
_GO_MODULE = re.compile(r"^\s*module\s+(?P<name>\S+)\s*$", re.MULTILINE)


def _go_profile_paths(workspace: Path) -> dict[str, str]:
    paths: dict[str, str] = {}
    go_sources = [source for source in source_inventory(workspace) if source.suffix == ".go"]
    for source in go_sources:
        relative = source.relative_to(workspace).as_posix()
        paths[relative] = relative
    for go_mod in workspace.rglob("go.mod"):
        relative_mod = go_mod.relative_to(workspace)
        if any(part in IGNORED_PARTS for part in relative_mod.parts):
            continue
        match = _GO_MODULE.search(go_mod.read_text(encoding="utf-8", errors="replace"))
        if not match:
            continue
        module_root = go_mod.parent
        module_name = match.group("name").strip('"')
        for source in go_sources:
            try:
                module_relative = source.relative_to(module_root).as_posix()
            except ValueError:
                continue
            paths[f"{module_name}/{module_relative}"] = source.relative_to(workspace).as_posix()
    return paths


def _parse_go_profile(path: Path, workspace: Path) -> dict[str, set[int]]:
    profile_paths = _go_profile_paths(workspace)
    result: dict[str, set[int]] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        match = _GO_PROFILE.match(raw)
        if not match or int(match.group("count")) <= 0:
            continue
        reported = match.group("file")
        candidates = [alias for alias in profile_paths if reported == alias or reported.endswith(f"/{alias}")]
        if not candidates:
            continue
        relative = profile_paths[max(candidates, key=len)]
        start, end = int(match.group("start")), int(match.group("end"))
        result.setdefault(relative, set()).update(range(start, end + 1))
    return result


def _lineage_map(old_lines: Sequence[str], new_lines: Sequence[str]) -> dict[int, str]:
    """Return conservative same-path lineage for final-file line numbers.

    Equal diff hunks are retained Stage1 code. Inserted and replaced lines are
    Stage2 code unless a stronger, separately auditable structural mapper can
    prove adaptation. Positional pairing inside a replace hunk is not lineage
    evidence.
    """
    mapping: dict[int, str] = {}
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "delete":
            continue
        label = "stage1_direct" if tag == "equal" else "stage2_new"
        for index in range(j1, j2):
            mapping[index + 1] = label
    return mapping


_GENERIC_SOURCE_TOKEN = re.compile(
    r"""
    //[^\n]*
    |/\*[\s\S]*?\*/
    |`[^`]*`
    |"(?:\\.|[^"\\])*"
    |'(?:\\.|[^'\\])*'
    |[A-Za-z_]\w*
    |(?:0[xX][0-9A-Fa-f]+|\d+(?:\.\d+)?)
    |(?:<<=|>>=|\.\.\.|==|!=|<=|>=|:=|\+\+|--|&&|\|\||<<|>>|&\^|\+=|-=|\*=|/=|%=|&=|\|=|\^=|->)
    |[^\s]
    """,
    re.VERBOSE,
)


def _python_source_tokens(text: str) -> list[tuple[str, int]]:
    result: list[tuple[str, int]] = []
    ignored = {
        python_token.ENCODING,
        python_token.ENDMARKER,
        python_token.INDENT,
        python_token.DEDENT,
        python_token.NEWLINE,
        python_token.NL,
        python_token.COMMENT,
    }
    try:
        stream = tokenize.generate_tokens(io.StringIO(text).readline)
        for item in stream:
            if item.type not in ignored:
                result.append((item.string, item.start[0]))
    except (IndentationError, SyntaxError, tokenize.TokenError):
        return _generic_source_tokens(text)
    return result


def _generic_source_tokens(text: str) -> list[tuple[str, int]]:
    result: list[tuple[str, int]] = []
    line = 1
    end = 0
    for match in _GENERIC_SOURCE_TOKEN.finditer(text):
        line += text.count("\n", end, match.start())
        value = match.group(0)
        if not value.startswith(("//", "/*")):
            result.append((value, line))
        line += value.count("\n")
        end = match.end()
    return result


def _source_tokens(path: Path) -> list[tuple[str, int]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".py" or path.name in {"executable", "reuse-consumer"}:
        return _python_source_tokens(text)
    return _generic_source_tokens(text)


def _logical_source_units(path: Path) -> list[dict[str, Any]]:
    """Split compressed physical lines into auditable token units.

    Coverage adapters report physical source lines.  A generated artifact can
    legally put several statements on one such line, especially in Go and
    Python.  This helper does not rewrite or execute the artifact: it only
    creates virtual units, retaining the original physical line on every unit.
    Semicolons are the only unconditional statement boundary. This deliberately
    conservative rule is deterministic without depending on a formatter in a
    task image.
    """
    tokens = _source_tokens(path)
    if not tokens:
        return []
    units: list[dict[str, Any]] = []
    current: list[tuple[str, int]] = []

    def flush() -> None:
        nonlocal current
        if current:
            values = tuple(value for value, _line in current)
            if any(value not in {"{", "}", "(", ")", "[", "]", ",", ":"} for value in values):
                units.append({
                    "physical_line": current[0][1],
                    "tokens": values,
                })
        current = []

    previous_line: int | None = None
    paren_depth = 0
    bracket_depth = 0
    for value, line in tokens:
        # A physical line boundary remains a unit boundary unless the source
        # is inside a continued delimiter expression.  The coverage system
        # already reports the continuation lines independently, so keeping the
        # boundary is the least surprising accounting rule.
        if previous_line is not None and line != previous_line:
            flush()
        current.append((value, line))
        if value == ";" and paren_depth == 0 and bracket_depth == 0:
            flush()
        if value == "(":
            paren_depth += 1
        elif value == ")":
            paren_depth = max(0, paren_depth - 1)
        elif value == "[":
            bracket_depth += 1
        elif value == "]":
            bracket_depth = max(0, bracket_depth - 1)
        previous_line = line
    flush()
    return units


def _expanded_unit_index(root: Path) -> dict[str, list[dict[str, Any]]]:
    return {
        path.relative_to(root).as_posix(): _logical_source_units(path)
        for path in source_inventory(root)
    }


def _unit_has_token_evidence(
    tokens: Sequence[str],
    stage1_windows: set[tuple[str, ...]],
    minimum_tokens: int,
) -> bool:
    if len(tokens) < minimum_tokens:
        return False
    return any(
        tuple(tokens[start:start + minimum_tokens]) in stage1_windows
        for start in range(0, len(tokens) - minimum_tokens + 1)
    )


def classify_coverage_expanded(
    stage1_snapshot: Path,
    final_workspace: Path,
    executed: Mapping[str, Iterable[int]],
    *,
    minimum_cross_path_tokens: int = EXACT_CLONE_MIN_TOKENS,
) -> dict[str, Any]:
    """Rescore saved physical coverage using virtual logical source units.

    The original artifact and ``executed`` map are untouched.  Every logical
    unit originating on an executed physical line is considered executed; this
    is an explicit lower-resolution execution policy, recorded in the result
    as ``logical-expanded-v1``.  Same-path units are credited only on exact
    normalized token equality.  New-path units need a full-file copy or a
    minimum token block, preserving the conservative cross-file policy.
    """
    old_units = _expanded_unit_index(stage1_snapshot)
    final_units = _expanded_unit_index(final_workspace)
    old_files = {
        relative: stage1_snapshot / relative
        for relative in old_units
    }
    final_files = {
        relative: final_workspace / relative
        for relative in final_units
    }
    old_hashes: dict[str, list[str]] = defaultdict(list)
    for relative, path in old_files.items():
        old_hashes[hashlib.sha256(path.read_bytes()).hexdigest()].append(relative)

    # Same-path unit lookup is exact and may use short units.  Cross-file
    # matches retain the existing 24-token evidence floor.
    same_path_tokens = {
        relative: {tuple(unit["tokens"]) for unit in units}
        for relative, units in old_units.items()
    }
    cross_path_windows: set[tuple[str, ...]] = set()
    for relative in old_units:
        tokens = [value for value, _line in _source_tokens(old_files[relative])]
        for start in range(0, len(tokens) - minimum_cross_path_tokens + 1):
            cross_path_windows.add(tuple(tokens[start:start + minimum_cross_path_tokens]))

    counts = {"stage1_direct": 0, "stage1_adapted": 0, "stage2_new": 0}
    diagnostics = {
        "logical_expansion": True,
        "physical_lines_expanded": 0,
        "logical_units": 0,
        "same_path_equal_units": 0,
        "same_path_changed_units": 0,
        "exact_file_copy_units": 0,
        "exact_token_block_units": 0,
        "new_path_units": 0,
        "ambiguous_cross_path_line_matches": 0,
        "minimum_cross_path_tokens": minimum_cross_path_tokens,
    }
    details: list[dict[str, Any]] = []
    for relative, units in sorted(final_units.items()):
        final_path = final_files[relative]
        executed_lines = {int(line) for line in executed.get(relative, ())}
        if not executed_lines:
            continue
        active = [unit for unit in units if unit["physical_line"] in executed_lines]
        if not active:
            continue
        diagnostics["physical_lines_expanded"] += len(executed_lines & {unit["physical_line"] for unit in units})
        diagnostics["logical_units"] += len(active)
        final_digest = hashlib.sha256(final_path.read_bytes()).hexdigest()
        same_path = relative in old_units
        exact_copy_sources = [] if same_path else old_hashes.get(final_digest, [])
        for index, unit in enumerate(active, 1):
            tokens = tuple(unit["tokens"])
            if exact_copy_sources:
                label, reason = "stage1_direct", "exact_file_copy"
                diagnostics["exact_file_copy_units"] += 1
            elif same_path and tokens in same_path_tokens[relative]:
                label, reason = "stage1_direct", "same_path_equal_unit"
                diagnostics["same_path_equal_units"] += 1
            elif not same_path and _unit_has_token_evidence(tokens, cross_path_windows, minimum_cross_path_tokens):
                label, reason = "stage1_direct", "exact_token_block"
                diagnostics["exact_token_block_units"] += 1
            else:
                label = "stage2_new"
                reason = "new_path" if not same_path else "same_path_changed"
                diagnostics["new_path_units" if not same_path else "same_path_changed_units"] += 1
            counts[label] += 1
            detail = {
                "path": relative,
                "physical_line": unit["physical_line"],
                "logical_index_on_executed_lines": index,
                "class": label,
                "reason": reason,
                "token_count": len(tokens),
            }
            if exact_copy_sources:
                detail["stage1_source_paths"] = exact_copy_sources
            details.append(detail)
    total = sum(counts.values())
    shares = {
        "direct_reuse_share": counts["stage1_direct"] / total if total else None,
        "adapted_reuse_share": counts["stage1_adapted"] / total if total else None,
        "new_code_share": counts["stage2_new"] / total if total else None,
        "source_reuse_share": counts["stage1_direct"] / total if total else None,
        "executed_source_intersection_share": counts["stage1_direct"] / total if total else None,
    }
    return {
        "lineage_policy": "executed-source-logical-expanded-v1",
        "coverage_unit_policy": "logical-expanded-source-units-v1",
        "source_reuse_share_is_lower_bound": False,
        "execution_expansion_policy": (
            "propagate each executed physical line to all deterministic logical "
            "units split at semicolons and C-like block terminators"
        ),
        "effective_covered_source_line_count": total,
        "effective_covered_statement_count": total,
        "provenance_mapping_confidence": 1.0,
        "counts": counts,
        "lineage_diagnostics": diagnostics,
        **shares,
        "covered_lines": details,
    }


def _exact_clone_lineage(
    stage1_paths: Sequence[Path],
    stage1_root: Path,
    final_paths: Sequence[Path],
    final_root: Path,
    *,
    minimum_tokens: int = EXACT_CLONE_MIN_TOKENS,
) -> tuple[dict[str, dict[int, list[dict[str, Any]]]], dict[str, int]]:
    """Map final lines contained in exact normalized Stage1 token blocks.

    A single common source line is deliberately insufficient evidence. A final
    line is mapped only when all of its tokens are covered by one or more exact
    Stage1 token windows of ``minimum_tokens`` consecutive tokens.
    """
    if minimum_tokens < 2:
        raise ValueError("minimum_tokens must be at least 2")

    stage1_index: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    stage1_token_count = 0
    for path in stage1_paths:
        tokens = _source_tokens(path)
        stage1_token_count += len(tokens)
        relative = path.relative_to(stage1_root).as_posix()
        for start in range(0, len(tokens) - minimum_tokens + 1):
            window = tuple(value for value, _line in tokens[start:start + minimum_tokens])
            evidence = stage1_index[window]
            if len(evidence) < 5:
                evidence.append({
                    "path": relative,
                    "start_line": tokens[start][1],
                    "end_line": tokens[start + minimum_tokens - 1][1],
                })

    result: dict[str, dict[int, list[dict[str, Any]]]] = {}
    matched_windows = 0
    for path in final_paths:
        tokens = _source_tokens(path)
        relative = path.relative_to(final_root).as_posix()
        covered_positions: set[int] = set()
        evidence_by_line: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for start in range(0, len(tokens) - minimum_tokens + 1):
            window = tuple(value for value, _line in tokens[start:start + minimum_tokens])
            evidence = stage1_index.get(window)
            if not evidence:
                continue
            matched_windows += 1
            positions = range(start, start + minimum_tokens)
            covered_positions.update(positions)
            for line in {tokens[position][1] for position in positions}:
                for item in evidence[:5]:
                    if item not in evidence_by_line[line]:
                        evidence_by_line[line].append(item)

        positions_by_line: dict[int, set[int]] = defaultdict(set)
        for position, (_value, line) in enumerate(tokens):
            positions_by_line[line].add(position)
        result[relative] = {
            line: evidence_by_line[line]
            for line, positions in positions_by_line.items()
            if positions and positions.issubset(covered_positions)
        }

    return result, {
        "minimum_exact_clone_tokens": minimum_tokens,
        "stage1_source_token_count": stage1_token_count,
        "stage1_exact_token_window_count": len(stage1_index),
        "matched_final_token_windows": matched_windows,
    }


def _go_effective_source_lines(lines: Sequence[str]) -> set[int]:
    """Return code-bearing Go lines, excluding region-span formatting noise."""
    result: set[int] = set()
    in_block_comment = False
    punctuation_only = re.compile(r"^[{}\[\](),;]+$")
    for number, raw in enumerate(lines, 1):
        text = raw.strip()
        while text:
            if in_block_comment:
                end = text.find("*/")
                if end < 0:
                    text = ""
                    break
                text = text[end + 2:].strip()
                in_block_comment = False
                continue
            if text.startswith("/*"):
                end = text.find("*/", 2)
                if end < 0:
                    in_block_comment = True
                    text = ""
                    break
                text = text[end + 2:].strip()
                continue
            break
        if (
            not text
            or text.startswith("//")
            or text.startswith("package ")
            or text in {"import (", "else {", "} else {", "} else if {"}
            or punctuation_only.fullmatch(text)
        ):
            continue
        result.add(number)
    return result


def classify_coverage(
    stage1_snapshot: Path,
    final_workspace: Path,
    executed: Mapping[str, Iterable[int]],
    *,
    exact_clone_min_tokens: int = EXACT_CLONE_MIN_TOKENS,
) -> dict[str, Any]:
    old_paths = source_inventory(stage1_snapshot)
    final_paths = source_inventory(final_workspace)
    old_files = {
        path.relative_to(stage1_snapshot).as_posix():
            path.read_text(encoding="utf-8", errors="replace").splitlines()
        for path in old_paths
    }
    old_hashes: dict[str, list[str]] = {}
    for path in old_paths:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        old_hashes.setdefault(digest, []).append(path.relative_to(stage1_snapshot).as_posix())
    old_nontrivial = {
        line.strip()
        for lines in old_files.values()
        for line in lines
        if len(line.strip()) >= 4 and line.strip() not in {"else:", "return", "break", "continue"}
    }
    exact_clone_lines, clone_diagnostics = _exact_clone_lineage(
        old_paths,
        stage1_snapshot,
        final_paths,
        final_workspace,
        minimum_tokens=exact_clone_min_tokens,
    )
    counts = {"stage1_direct": 0, "stage1_adapted": 0, "stage2_new": 0}
    diagnostics = {
        "same_path_equal_units": 0,
        "same_path_unchanged_file_units": 0,
        "same_path_equal_hunk_units": 0,
        "same_path_changed_units": 0,
        "exact_file_copy_units": 0,
        "exact_token_block_units": 0,
        "new_path_units": 0,
        "ambiguous_cross_path_line_matches": 0,
        **clone_diagnostics,
    }
    details = []
    for relative, line_numbers in sorted(executed.items()):
        final_path = final_workspace / relative
        if not final_path.is_file():
            continue
        new_lines = final_path.read_text(encoding="utf-8", errors="replace").splitlines()
        effective_lines = (
            _go_effective_source_lines(new_lines)
            if final_path.suffix.lower() == ".go"
            else set(range(1, len(new_lines) + 1))
        )
        same_path = relative in old_files
        final_digest = hashlib.sha256(final_path.read_bytes()).hexdigest()
        same_path_unchanged = bool(
            same_path and relative in old_hashes.get(final_digest, [])
        )
        exact_copy_sources: list[str] = []
        if not same_path:
            exact_copy_sources = old_hashes.get(final_digest, [])
        lineage = _lineage_map(old_files[relative], new_lines) if same_path else {}
        for line_number in sorted(set(int(value) for value in line_numbers)):
            if line_number not in effective_lines:
                continue
            text = new_lines[line_number - 1].strip()
            if exact_copy_sources:
                label = "stage1_direct"
                reason = "exact_file_copy"
                diagnostics["exact_file_copy_units"] += 1
            else:
                label = lineage.get(line_number, "stage2_new")
                if label == "stage1_direct":
                    diagnostics["same_path_equal_units"] += 1
                    if same_path_unchanged:
                        reason = "same_path_unchanged_file"
                        diagnostics["same_path_unchanged_file_units"] += 1
                    else:
                        reason = "same_path_equal_hunk"
                        diagnostics["same_path_equal_hunk_units"] += 1
                elif same_path:
                    reason = "same_path_changed"
                    diagnostics["same_path_changed_units"] += 1
                else:
                    reason = "new_path"
                    diagnostics["new_path_units"] += 1

            clone_evidence = exact_clone_lines.get(relative, {}).get(line_number, [])
            if label == "stage2_new" and clone_evidence:
                label = "stage1_direct"
                reason = "exact_token_block"
                diagnostics["exact_token_block_units"] += 1
                if same_path:
                    diagnostics["same_path_changed_units"] -= 1
                else:
                    diagnostics["new_path_units"] -= 1

            ambiguous_line_match = bool(
                label == "stage2_new" and text in old_nontrivial
            )
            if ambiguous_line_match:
                diagnostics["ambiguous_cross_path_line_matches"] += 1
            counts[label] += 1
            detail: dict[str, Any] = {
                "path": relative,
                "line": line_number,
                "class": label,
                "reason": reason,
            }
            if exact_copy_sources:
                detail["stage1_source_paths"] = exact_copy_sources
            elif clone_evidence:
                detail["stage1_source_blocks"] = clone_evidence
            if ambiguous_line_match:
                detail["ambiguous_exact_line_match"] = True
            details.append(detail)
    total = sum(counts.values())
    ambiguous = diagnostics["ambiguous_cross_path_line_matches"]
    shares = {
        "direct_reuse_share": counts["stage1_direct"] / total if total else None,
        "adapted_reuse_share": counts["stage1_adapted"] / total if total else None,
        "new_code_share": counts["stage2_new"] / total if total else None,
        "source_reuse_share": (counts["stage1_direct"] + counts["stage1_adapted"]) / total if total else None,
        "executed_source_intersection_share": counts["stage1_direct"] / total if total else None,
    }
    return {
        "lineage_policy": "executed-source-intersection-v4",
        "coverage_unit_policy": (
            "canonical-executed-source-lines-python-go-c-rust-v5"
        ),
        "source_reuse_share_is_lower_bound": True,
        "executed_source_intersection_definition": (
            "effective final-artifact source lines executed by the accepted workload "
            "with exact Stage1 lineage, divided by all effective executed source lines"
        ),
        "effective_covered_source_line_count": total,
        "effective_covered_statement_count": total,
        "provenance_mapping_confidence": (total - ambiguous) / total if total else 0.0,
        "counts": counts,
        "lineage_diagnostics": diagnostics,
        **shares,
        "covered_lines": details,
    }


def collect_and_score(
    *,
    final_workspace: Path,
    stage1_snapshot: Path,
    suite: Mapping[str, Any],
    fixtures: Path,
    output: Path,
    image: str,
    trace_hook: Path,
    context: RuntimeContext,
    network: str = "none",
) -> dict[str, Any]:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    coverage_workspace = output / "workspace"
    shutil.copytree(final_workspace, coverage_workspace, symlinks=True)
    for directory in [coverage_workspace, *[path for path in coverage_workspace.rglob("*") if path.is_dir()]]:
        directory.chmod(0o777)
    for path in (path for path in coverage_workspace.rglob("*") if path.is_file()):
        path.chmod(path.stat().st_mode | 0o666)
    languages = detect_languages(coverage_workspace)
    try:
        collector_admission = admit_collectors(image, languages)
    except NativeCoverageError as exc:
        raise CoverageError(str(exc)) from exc
    executed = collect_process_tree_coverage(
        coverage_workspace,
        suite,
        fixtures,
        context,
        output / "raw",
        image=image,
        trace_hook=trace_hook,
        network=network,
        languages=languages,
        admission=collector_admission,
    )
    normalized, path_normalization = normalize_archive_execution_paths(
        coverage_workspace, executed
    )
    score = classify_coverage(stage1_snapshot, coverage_workspace, normalized)
    score["languages"] = languages
    score["collector_admission"] = collector_admission
    score["coverage_path_normalization"] = path_normalization
    score["raw_executed_lines"] = {
        path: sorted(lines) for path, lines in sorted(executed.items())
    }
    score["executed_lines"] = {
        path: sorted(lines) for path, lines in sorted(normalized.items())
    }
    return score
