"""Language coverage adapters and canonical artifact helpers.

This module deliberately does not execute a compiler, a profiler, or a
container.  The workflow runtime can use the capability descriptions and
parsers after it has performed those operations in a trusted measurement
environment.  Keeping parsing pure makes the native tool output auditable and
keeps language-specific concerns out of the scoring aggregator.
"""

from __future__ import annotations

import gzip
import json
import os
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any


COVERAGE_SCHEMA = "pb-testability-coverage-artifact-v2"
ADAPTER_SCHEMA = "pb-testability-coverage-adapter-v2"
SUPPORTED_LANGUAGES = ("python", "go", "c", "rust")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

JsonObject = dict[str, Any]
Dimension = dict[str, int | float]


class CoverageParseError(ValueError):
    """Raised when a native coverage report cannot be safely interpreted."""


@dataclass(frozen=True)
class LanguageDetection:
    """A bounded, explainable language detection result."""

    language: str | None
    confidence: str
    evidence: tuple[str, ...]
    scores: tuple[tuple[str, int], ...]

    def to_dict(self) -> JsonObject:
        return {
            "language": self.language,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "scores": {name: score for name, score in self.scores},
        }


@dataclass(frozen=True)
class CoverageAdapterCapability:
    """Static requirements and dimensions exposed by one adapter."""

    language: str
    adapter: str
    tool: str
    native_format: str
    required_commands: tuple[str, ...]
    required_python_modules: tuple[str, ...]
    dimensions: tuple[str, ...]
    primary_dimension: str
    primary_count_unit: str
    requires_rebuild: bool
    notes: tuple[str, ...]

    def to_dict(self) -> JsonObject:
        return {
            "schema_version": ADAPTER_SCHEMA,
            "language": self.language,
            "adapter": self.adapter,
            "tool": self.tool,
            "native_format": self.native_format,
            "required_commands": list(self.required_commands),
            "required_python_modules": list(self.required_python_modules),
            "dimensions": list(self.dimensions),
            "primary_dimension": self.primary_dimension,
            "primary_count_unit": self.primary_count_unit,
            "requires_rebuild": self.requires_rebuild,
            "notes": list(self.notes),
        }


ADAPTER_CAPABILITIES: dict[str, CoverageAdapterCapability] = {
    "python": CoverageAdapterCapability(
        language="python",
        adapter="python-stdlib-trace-v1",
        tool="python trace",
        native_format="trace-count-json",
        required_commands=("python3",),
        required_python_modules=(),
        dimensions=("statement",),
        primary_dimension="statement",
        primary_count_unit="python_executable_source_line",
        requires_rebuild=False,
        notes=(
            "The trusted evaluator wrapper uses Python's standard-library trace module.",
            "coverage.py JSON remains accepted by parse_python_coverage_json for provisioned images.",
        ),
    ),
    "go": CoverageAdapterCapability(
        language="go",
        adapter="go-coverdata-v1",
        tool="go tool cover",
        native_format="coverprofile-or-covdata",
        required_commands=("go",),
        required_python_modules=(),
        dimensions=("statement", "function"),
        primary_dimension="statement",
        primary_count_unit="go_statement",
        requires_rebuild=True,
        notes=(
            "Go native coverage is statement/basic-block weighted, not branch coverage.",
            "Use GOCOVERDIR for binaries built with go build -cover.",
        ),
    ),
    "c": CoverageAdapterCapability(
        language="c",
        adapter="c-gcov-json-v1",
        tool="gcov",
        native_format="gcov-json",
        required_commands=("gcc", "gcov"),
        required_python_modules=(),
        dimensions=("statement", "branch", "function"),
        # The workflow's cross-language contract uses source statements/lines
        # as the common primary unit. Branch counts remain diagnostic data.
        primary_dimension="statement",
        primary_count_unit="gcov_executable_source_line",
        requires_rebuild=True,
        notes=(
            "The statement unit is a deduplicated source line.",
            "gcov JSON is preferred over parsing human-readable gcov output.",
        ),
    ),
    "rust": CoverageAdapterCapability(
        language="rust",
        adapter="rust-llvm-cov-json-v1",
        tool="llvm-cov",
        native_format="llvm-cov-export-json",
        required_commands=("cargo", "rustc", "llvm-profdata", "llvm-cov"),
        required_python_modules=(),
        dimensions=("statement", "branch", "function"),
        primary_dimension="statement",
        primary_count_unit="llvm_coverage_line",
        requires_rebuild=True,
        notes=(
            "llvm-profdata and llvm-cov must come from the rustc-matched LLVM toolchain.",
            "Branch data is optional because rustc versions differ in branch export support.",
        ),
    ),
}


def get_adapter_capability(language: str) -> CoverageAdapterCapability:
    """Return the static capability description for ``language``."""

    try:
        return ADAPTER_CAPABILITIES[language.lower()]
    except (AttributeError, KeyError) as exc:
        raise ValueError(f"unsupported coverage language: {language!r}") from exc


def assess_adapter_capability(
    language: str,
    *,
    available_commands: Iterable[str] = (),
    available_python_modules: Iterable[str] = (),
) -> JsonObject:
    """Assess a capability against an externally collected tool probe.

    The function intentionally accepts probe data instead of invoking
    ``command -v`` or importing packages.  Runtime probing belongs in the
    sandbox and should be recorded separately from this pure decision.
    """

    capability = get_adapter_capability(language)
    commands = {str(item) for item in available_commands}
    modules = {str(item) for item in available_python_modules}
    missing_commands = sorted(set(capability.required_commands) - commands)
    missing_modules = sorted(set(capability.required_python_modules) - modules)
    supported = not missing_commands and not missing_modules
    result = capability.to_dict()
    result.update(
        {
            "available": supported,
            "missing_commands": missing_commands,
            "missing_python_modules": missing_modules,
            "status": "available" if supported else "unavailable",
        }
    )
    return result


_IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    "target",
    "vendor",
}
_LANGUAGE_EXTENSIONS = {
    "python": {".py", ".pyw"},
    "go": {".go"},
    "rust": {".rs"},
    "c": {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"},
}


def _score_language_signals(
    paths: Iterable[str],
    *,
    compile_script: str = "",
    executable_head: str = "",
) -> LanguageDetection:
    scores = {language: 0 for language in SUPPORTED_LANGUAGES}
    evidence: list[str] = []
    script = compile_script[:65536]
    head = executable_head[:4096]

    def add(language: str, points: int, reason: str) -> None:
        scores[language] += points
        if reason not in evidence:
            evidence.append(reason)

    if re.search(r"\bcargo\s+(?:build|run|test|install)\b|\brustc\b", script):
        add("rust", 100, "compile script invokes cargo/rustc")
    if re.search(r"\bgo\s+(?:build|run|install|test)\b", script):
        add("go", 100, "compile script invokes go")
    if re.search(r"\b(?:gcc|g\+\+|clang\+\+|clang|cc)\b", script):
        add("c", 100, "compile script invokes a C/C++ compiler")
    if re.search(r"\bpython(?:3)?\b", script):
        add("python", 100, "compile script invokes Python")
    if re.search(r"\b(?:cp|install)\s+[^\n]*\.(?:py|pyw)\b", script):
        add("python", 90, "compile script installs a Python entrypoint")
    if re.search(r"^#![^\n]*\bpython(?:3)?\b", head, re.MULTILINE):
        add("python", 90, "executable has a Python shebang")

    for raw_path in paths:
        path = Path(str(raw_path))
        name = path.name
        lower_name = name.lower()
        if lower_name == "cargo.toml":
            add("rust", 45, "Cargo.toml is present")
        elif lower_name == "go.mod":
            add("go", 45, "go.mod is present")
        elif lower_name in {"pyproject.toml", "setup.py", "setup.cfg"}:
            add("python", 45, f"{name} is present")
        elif lower_name in {"makefile", "cmakelists.txt"}:
            evidence.append(f"{name} is present")
        for language, extensions in _LANGUAGE_EXTENSIONS.items():
            if path.suffix.lower() in extensions:
                scores[language] += 1

    ordered = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    top_language, top_score = ordered[0]
    second_score = ordered[1][1]
    if top_score <= 0:
        language = None
        confidence = "unknown"
    elif top_score == second_score:
        language = None
        confidence = "ambiguous"
        evidence.append("top language signals are tied")
    else:
        language = top_language
        confidence = "high" if top_score >= 80 else "medium"
    return LanguageDetection(
        language=language,
        confidence=confidence,
        evidence=tuple(evidence),
        scores=tuple(ordered),
    )


def detect_language_from_inventory(
    paths: Iterable[str],
    *,
    compile_script: str = "",
    executable_head: str = "",
) -> LanguageDetection:
    """Detect a primary implementation language from bounded inventory data."""

    return _score_language_signals(
        paths,
        compile_script=compile_script,
        executable_head=executable_head,
    )


def detect_stage1_language(
    workspace: Path | str,
    *,
    max_files: int = 20_000,
) -> LanguageDetection:
    """Detect a Stage1 language without following symlinked directories."""

    root = Path(workspace)
    if not root.is_dir():
        raise ValueError(f"workspace is not a directory: {workspace}")
    paths: list[str] = []
    compile_script = ""
    executable_head = ""
    seen = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames if name not in _IGNORED_DIRS
        )
        for name in sorted(filenames):
            seen += 1
            if seen > max_files:
                break
            path = Path(directory) / name
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                continue
            paths.append(relative)
            if relative == "compile.sh" and path.is_file() and not path.is_symlink():
                try:
                    compile_script = path.read_text(
                        encoding="utf-8", errors="replace"
                    )
                except OSError:
                    pass
            if relative == "executable" and path.is_file() and not path.is_symlink():
                try:
                    with path.open("rb") as handle:
                        executable_head = handle.read(4096).decode(
                            "utf-8", errors="replace"
                        )
                except OSError:
                    pass
        if seen > max_files:
            break
    return detect_language_from_inventory(
        paths,
        compile_script=compile_script,
        executable_head=executable_head,
    )


def _as_nonnegative_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CoverageParseError(f"{field} must be a non-negative integer")
    return value


def make_dimension(covered: int, total: int) -> Dimension:
    """Create a canonical coverage dimension from integer counts."""

    covered = _as_nonnegative_int(covered, "covered")
    total = _as_nonnegative_int(total, "total")
    if total <= 0:
        raise CoverageParseError("total must be positive")
    if covered > total:
        raise CoverageParseError("covered cannot exceed total")
    return {
        "covered": covered,
        "total": total,
        "ratio": covered / total,
    }


def _normalise_dimension(raw: Mapping[str, Any], name: str) -> Dimension:
    if "covered" not in raw or "total" not in raw:
        raise CoverageParseError(f"{name} dimension needs covered and total")
    dimension = make_dimension(raw["covered"], raw["total"])
    if "ratio" in raw:
        ratio = raw["ratio"]
        if (
            isinstance(ratio, bool)
            or not isinstance(ratio, (int, float))
            or abs(float(ratio) - float(dimension["ratio"])) > 1e-9
        ):
            raise CoverageParseError(f"{name} ratio disagrees with counts")
    return dimension


def build_coverage_artifact(
    *,
    language: str,
    dimensions: Mapping[str, Mapping[str, Any]],
    adapter: str | None = None,
    tool: str | None = None,
    tool_version: str | None = None,
    workload_sha256: str | None = None,
    source_scope: Mapping[str, Any],
    metadata: Mapping[str, Any] | None = None,
) -> JsonObject:
    """Build a strict, evaluator-owned coverage artifact."""

    capability = get_adapter_capability(language)
    artifact: JsonObject = {
        "schema_version": COVERAGE_SCHEMA,
        "adapter_schema_version": ADAPTER_SCHEMA,
        "adapter": adapter or capability.adapter,
        "language": capability.language,
        "tool": tool or capability.tool,
        "count_unit": capability.primary_count_unit,
    }
    if tool_version is not None:
        artifact["tool_version"] = str(tool_version)
    if workload_sha256 is not None:
        if not isinstance(workload_sha256, str) or not _SHA256_RE.fullmatch(
            workload_sha256
        ):
            raise CoverageParseError("workload_sha256 must be a lowercase SHA-256")
        artifact["workload_sha256"] = workload_sha256
    artifact["source_scope"] = dict(source_scope)
    collected = 0
    for name in ("statement", "branch", "function"):
        raw = dimensions.get(name)
        if raw is None:
            continue
        if not isinstance(raw, Mapping):
            raise CoverageParseError(f"{name} dimension must be an object")
        artifact[name] = _normalise_dimension(raw, name)
        collected += 1
    if not collected:
        raise CoverageParseError("at least one coverage dimension is required")
    if metadata is not None:
        artifact["metadata"] = dict(metadata)
    errors = validate_coverage_artifact(artifact)
    if errors:
        raise CoverageParseError("; ".join(errors))
    return artifact


def validate_coverage_artifact(artifact: Mapping[str, Any]) -> list[str]:
    """Return schema errors without mutating or executing anything."""

    errors: list[str] = []
    if not isinstance(artifact, Mapping):
        return ["artifact must be an object"]
    if artifact.get("schema_version") != COVERAGE_SCHEMA:
        errors.append("schema_version is missing or unsupported")
    if not isinstance(artifact.get("adapter"), str) or not artifact.get("adapter"):
        errors.append("adapter is required")
    language = artifact.get("language")
    if language not in SUPPORTED_LANGUAGES:
        errors.append("language is unsupported")
    elif artifact.get("count_unit") != get_adapter_capability(
        str(language)
    ).primary_count_unit:
        errors.append("count_unit does not match the language adapter")
    source_scope = artifact.get("source_scope")
    if not isinstance(source_scope, Mapping):
        errors.append("source_scope is required")
    else:
        if (
            not isinstance(source_scope.get("kind"), str)
            or not source_scope["kind"].strip()
        ):
            errors.append("source_scope.kind is required")
        for field in ("eligible_source_files", "denominator_source_files"):
            files = source_scope.get(field)
            if not isinstance(files, list) or any(
                not isinstance(item, str) or not item for item in files
            ):
                errors.append(f"source_scope.{field} must be a string list")
            elif len(files) != len(set(files)):
                errors.append(f"source_scope.{field} contains duplicates")
        eligible = source_scope.get("eligible_source_files")
        denominator = source_scope.get("denominator_source_files")
        if isinstance(eligible, list) and isinstance(denominator, list):
            if not set(denominator) <= set(eligible):
                errors.append(
                    "source_scope.denominator_source_files is outside the eligible scope"
                )
        manifest = source_scope.get("source_manifest_sha256")
        if not isinstance(manifest, str) or not _SHA256_RE.fullmatch(manifest):
            errors.append("source_scope.source_manifest_sha256 is invalid")
    if "workload_sha256" in artifact and (
        not isinstance(artifact["workload_sha256"], str)
        or not _SHA256_RE.fullmatch(artifact["workload_sha256"])
    ):
        errors.append("workload_sha256 is not a lowercase SHA-256")
    dimensions = 0
    for name in ("statement", "branch", "function"):
        raw = artifact.get(name)
        if raw is None:
            continue
        dimensions += 1
        if not isinstance(raw, Mapping):
            errors.append(f"{name} must be an object")
            continue
        try:
            _normalise_dimension(raw, name)
        except CoverageParseError as exc:
            errors.append(str(exc))
    if dimensions == 0:
        errors.append("artifact has no coverage dimensions")
    return errors


def _filter_file(path: str, include_files: set[str] | None) -> bool:
    if include_files is None:
        return True
    normalised = path.replace("\\", "/")
    return normalised in include_files


def _sum_file_dimensions(
    dimensions: Iterable[tuple[int, int]],
) -> Dimension | None:
    covered = 0
    total = 0
    for item_covered, item_total in dimensions:
        covered += item_covered
        total += item_total
    if total <= 0:
        return None
    return make_dimension(covered, total)


def _json_object(value: Mapping[str, Any] | str | bytes) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    try:
        if isinstance(value, bytes):
            value = value.decode("utf-8")
        parsed = json.loads(value)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CoverageParseError("native coverage report is not valid JSON") from exc
    if not isinstance(parsed, Mapping):
        raise CoverageParseError("native coverage report must be a JSON object")
    return parsed


def parse_python_coverage_json(
    report: Mapping[str, Any] | str | bytes,
    *,
    include_files: Iterable[str] | None = None,
) -> JsonObject:
    """Parse coverage.py JSON into canonical dimensions.

    When a file filter is supplied, totals are recomputed from the selected
    files rather than trusting the report's global totals.
    """

    root = _json_object(report)
    selected = (
        {str(path).replace("\\", "/") for path in include_files}
        if include_files is not None
        else None
    )
    files = root.get("files")
    file_items = files.items() if isinstance(files, Mapping) else ()
    statement_parts: list[tuple[int, int]] = []
    branch_parts: list[tuple[int, int]] = []
    for filename, raw_file in file_items:
        if not isinstance(raw_file, Mapping) or not _filter_file(str(filename), selected):
            continue
        summary = raw_file.get("summary")
        summary = summary if isinstance(summary, Mapping) else raw_file
        total = summary.get("num_statements")
        covered = summary.get("covered_lines")
        if total is None:
            executed = raw_file.get("executed_lines")
            missing = raw_file.get("missing_lines")
            if isinstance(executed, list) and isinstance(missing, list):
                total = len(executed) + len(missing)
                covered = len(executed)
        if isinstance(total, int) and isinstance(covered, int) and total > 0:
            statement_parts.append(
                (_as_nonnegative_int(covered, "covered_lines"), total)
            )
        branch_total = summary.get("num_branches")
        branch_covered = summary.get("covered_branches")
        if (
            isinstance(branch_total, int)
            and isinstance(branch_covered, int)
            and branch_total > 0
        ):
            branch_parts.append((branch_covered, branch_total))
    if selected is None and isinstance(root.get("totals"), Mapping):
        totals = root["totals"]
        total = totals.get("num_statements")
        covered = totals.get("covered_lines")
        if isinstance(total, int) and isinstance(covered, int) and total > 0:
            statement_parts = [(covered, total)]
        branch_total = totals.get("num_branches")
        branch_covered = totals.get("covered_branches")
        if (
            isinstance(branch_total, int)
            and isinstance(branch_covered, int)
            and branch_total > 0
        ):
            branch_parts = [(branch_covered, branch_total)]
    dimensions: JsonObject = {}
    statement = _sum_file_dimensions(statement_parts)
    branch = _sum_file_dimensions(branch_parts)
    if statement is not None:
        dimensions["statement"] = statement
    if branch is not None:
        dimensions["branch"] = branch
    if not dimensions:
        raise CoverageParseError("coverage.py JSON has no usable file totals")
    return dimensions


def parse_python_trace_json(
    report: Mapping[str, Any] | str | bytes,
    *,
    include_files: Iterable[str] | None = None,
) -> JsonObject:
    """Parse the evaluator wrapper's stdlib-trace line fact format."""

    root = _json_object(report)
    files = root.get("files")
    if not isinstance(files, Mapping):
        raise CoverageParseError("trace report has no files object")
    selected = (
        {str(path).replace("\\", "/") for path in include_files}
        if include_files is not None
        else None
    )
    covered = 0
    total = 0
    for filename, raw in files.items():
        if not isinstance(raw, Mapping) or not _filter_file(str(filename), selected):
            continue
        eligible = raw.get("eligible_lines")
        hit = raw.get("covered_lines")
        if not isinstance(eligible, list) or not isinstance(hit, list):
            raise CoverageParseError("trace file entry needs eligible_lines and covered_lines")
        eligible_set = {
            int(line)
            for line in eligible
            if isinstance(line, int) and not isinstance(line, bool) and line > 0
        }
        hit_set = {
            int(line)
            for line in hit
            if isinstance(line, int) and not isinstance(line, bool) and line > 0
        }
        if not hit_set <= eligible_set:
            raise CoverageParseError("trace covered line is outside eligible lines")
        total += len(eligible_set)
        covered += len(hit_set)
    if total <= 0:
        raise CoverageParseError("trace report has no eligible source lines")
    return {"statement": make_dimension(covered, total)}


_GO_PROFILE_RE = re.compile(
    r"^(?P<file>.+):(?P<start_line>\d+)\.\d+,\d+\.\d+\s+"
    r"(?P<statements>\d+)\s+(?P<count>\d+)$"
)
_GO_FUNCTION_RE = re.compile(
    r"^(?P<file>.+):\d+:\s+(?P<name>\S+)\s+(?P<percent>\d+(?:\.\d+)?)%$"
)


def parse_go_coverprofile(
    profile: str,
    *,
    function_report: str | None = None,
    include_files: Iterable[str] | None = None,
) -> JsonObject:
    """Parse Go's coverprofile and optional ``go tool cover -func`` output."""

    selected = (
        {str(path).replace("\\", "/") for path in include_files}
        if include_files is not None
        else None
    )
    statement_parts: list[tuple[int, int]] = []
    for raw_line in profile.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("mode:"):
            continue
        match = _GO_PROFILE_RE.match(line)
        if match is None:
            raise CoverageParseError(f"invalid Go coverprofile line: {line!r}")
        filename = match.group("file")
        if not _filter_file(filename, selected):
            continue
        statements = int(match.group("statements"))
        count = int(match.group("count"))
        if statements <= 0:
            continue
        statement_parts.append((statements if count > 0 else 0, statements))
    statement = _sum_file_dimensions(statement_parts)
    dimensions: JsonObject = {}
    if statement is not None:
        dimensions["statement"] = statement
    if function_report is not None:
        function_total = 0
        function_covered = 0
        for raw_line in function_report.splitlines():
            line = raw_line.strip()
            match = _GO_FUNCTION_RE.match(line)
            if match is None:
                if line.startswith("total:") or not line:
                    continue
                raise CoverageParseError(f"invalid Go function line: {line!r}")
            if not _filter_file(match.group("file"), selected):
                continue
            function_total += 1
            if float(match.group("percent")) > 0:
                function_covered += 1
        if function_total:
            dimensions["function"] = make_dimension(function_covered, function_total)
    if not dimensions:
        raise CoverageParseError("Go coverprofile has no usable statements")
    return dimensions


def _load_gcov_json(report: Mapping[str, Any] | str | bytes) -> Mapping[str, Any]:
    if isinstance(report, bytes):
        try:
            report = gzip.decompress(report)
        except OSError:
            pass
    return _json_object(report)


def parse_gcov_json(
    report: Mapping[str, Any] | str | bytes,
    *,
    include_files: Iterable[str] | None = None,
) -> JsonObject:
    """Parse GCC's ``gcov --json-format`` report."""

    root = _load_gcov_json(report)
    selected = (
        {str(path).replace("\\", "/") for path in include_files}
        if include_files is not None
        else None
    )
    files = root.get("files")
    if not isinstance(files, list):
        raise CoverageParseError("gcov JSON has no files array")
    line_counts: dict[tuple[str, int], int] = {}
    branch_parts: list[tuple[int, int]] = []
    function_parts: list[tuple[int, int]] = []
    for raw_file in files:
        if not isinstance(raw_file, Mapping):
            continue
        filename = str(raw_file.get("file", ""))
        if not filename or not _filter_file(filename, selected):
            continue
        lines = raw_file.get("lines")
        if isinstance(lines, list):
            for raw_line in lines:
                if not isinstance(raw_line, Mapping):
                    continue
                line_number = raw_line.get("line_number")
                count = raw_line.get("count", 0)
                if not isinstance(line_number, int) or line_number < 1:
                    continue
                if not isinstance(count, int) or count < 0:
                    count = 0
                key = (filename, line_number)
                line_counts[key] = max(line_counts.get(key, 0), count)
                branches = raw_line.get("branches")
                if isinstance(branches, list):
                    for branch in branches:
                        if not isinstance(branch, Mapping):
                            continue
                        branch_count = branch.get("count", 0)
                        if not isinstance(branch_count, int) or branch_count < 0:
                            branch_count = 0
                        branch_parts.append((1 if branch_count > 0 else 0, 1))
        functions = raw_file.get("functions")
        if isinstance(functions, list):
            for function in functions:
                if not isinstance(function, Mapping):
                    continue
                execution_count = function.get("execution_count", 0)
                if not isinstance(execution_count, int) or execution_count < 0:
                    execution_count = 0
                function_parts.append((1 if execution_count > 0 else 0, 1))
    statement = _sum_file_dimensions(
        (1 if count > 0 else 0, 1) for count in line_counts.values()
    )
    dimensions: JsonObject = {}
    if statement is not None:
        dimensions["statement"] = statement
    branch = _sum_file_dimensions(branch_parts)
    if branch is not None:
        dimensions["branch"] = branch
    function = _sum_file_dimensions(function_parts)
    if function is not None:
        dimensions["function"] = function
    if not dimensions:
        raise CoverageParseError("gcov JSON has no usable lines")
    return dimensions


def _llvm_summary_dimension(
    summary: Mapping[str, Any],
    name: str,
) -> Dimension | None:
    raw = summary.get(name)
    if not isinstance(raw, Mapping):
        return None
    covered = raw.get("covered")
    total = raw.get("count")
    if not isinstance(covered, int) or not isinstance(total, int) or total <= 0:
        return None
    return make_dimension(covered, total)


def parse_llvm_cov_json(
    report: Mapping[str, Any] | str | bytes,
    *,
    include_files: Iterable[str] | None = None,
) -> JsonObject:
    """Parse ``llvm-cov export --format=text`` JSON."""

    root = _json_object(report)
    selected = (
        {str(path).replace("\\", "/") for path in include_files}
        if include_files is not None
        else None
    )
    data = root.get("data")
    if not isinstance(data, list):
        raise CoverageParseError("llvm-cov JSON has no data array")
    dimensions: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for raw_data in data:
        if not isinstance(raw_data, Mapping):
            continue
        files = raw_data.get("files")
        if not isinstance(files, list):
            continue
        for raw_file in files:
            if not isinstance(raw_file, Mapping):
                continue
            filename = str(raw_file.get("filename", ""))
            if not filename or not _filter_file(filename, selected):
                continue
            summary = raw_file.get("summary")
            if not isinstance(summary, Mapping):
                continue
            for name in ("lines", "branches", "functions"):
                dimension = _llvm_summary_dimension(summary, name)
                if dimension is not None:
                    dimensions[name].append(
                        (int(dimension["covered"]), int(dimension["total"]))
                    )
    result: JsonObject = {}
    aliases = {"lines": "statement", "branches": "branch", "functions": "function"}
    for source_name, canonical_name in aliases.items():
        dimension = _sum_file_dimensions(dimensions[source_name])
        if dimension is not None:
            result[canonical_name] = dimension
    if not result and selected is None:
        totals = (
            data[0].get("totals")
            if data and isinstance(data[0], Mapping)
            else None
        )
        if isinstance(totals, Mapping):
            for source_name, canonical_name in aliases.items():
                dimension = _llvm_summary_dimension(totals, source_name)
                if dimension is not None:
                    result[canonical_name] = dimension
    if not result:
        raise CoverageParseError("llvm-cov JSON has no usable summaries")
    return result


__all__ = [
    "ADAPTER_CAPABILITIES",
    "ADAPTER_SCHEMA",
    "COVERAGE_SCHEMA",
    "SUPPORTED_LANGUAGES",
    "CoverageAdapterCapability",
    "CoverageParseError",
    "LanguageDetection",
    "assess_adapter_capability",
    "build_coverage_artifact",
    "detect_language_from_inventory",
    "detect_stage1_language",
    "get_adapter_capability",
    "make_dimension",
    "parse_gcov_json",
    "parse_go_coverprofile",
    "parse_llvm_cov_json",
    "parse_python_coverage_json",
    "parse_python_trace_json",
    "validate_coverage_artifact",
]
