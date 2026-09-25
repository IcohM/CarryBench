"""Construction-cost and standard Python suite-complexity metrics."""

from __future__ import annotations

import ast
import io
import keyword
import math
import tokenize
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping


METRICS_SCHEMA = "pb-testability-golden-cost-metrics-v1"


def _python_files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in (root / "stage2_tests").rglob("*.py")
        if path.is_file() and not path.is_symlink()
    )


def _cyclomatic(tree: ast.AST) -> tuple[int, list[int]]:
    decision_total = 0
    per_function: list[int] = []
    function_nodes = (
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.Lambda,
    )
    decision_nodes = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.IfExp,
        ast.Assert,
        ast.comprehension,
    )
    for node in ast.walk(tree):
        if isinstance(node, decision_nodes):
            decision_total += 1
        elif isinstance(node, ast.BoolOp):
            decision_total += max(len(node.values) - 1, 0)
    for function in (node for node in ast.walk(tree) if isinstance(node, function_nodes)):
        decisions = 0
        for node in ast.walk(function):
            if node is not function and isinstance(node, function_nodes):
                continue
            if isinstance(node, decision_nodes):
                decisions += 1
            elif isinstance(node, ast.BoolOp):
                decisions += max(len(node.values) - 1, 0)
        per_function.append(1 + decisions)
    return 1 + decision_total, per_function


def _max_nesting(tree: ast.AST) -> int:
    nesting_nodes = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.Try,
        ast.With,
        ast.AsyncWith,
        ast.Match,
    )
    maximum = 0

    def visit(node: ast.AST, depth: int) -> None:
        nonlocal maximum
        child_depth = depth + 1 if isinstance(node, nesting_nodes) else depth
        maximum = max(maximum, child_depth)
        for child in ast.iter_child_nodes(node):
            visit(child, child_depth)

    visit(tree, 0)
    return maximum


def _halstead(source: str) -> dict[str, float | int]:
    operators: Counter[str] = Counter()
    operands: Counter[str] = Counter()
    stream = tokenize.generate_tokens(io.StringIO(source).readline)
    for token in stream:
        if token.type == tokenize.OP:
            operators[token.string] += 1
        elif token.type == tokenize.NAME:
            if keyword.iskeyword(token.string):
                operators[token.string] += 1
            else:
                operands[token.string] += 1
        elif token.type in {tokenize.NUMBER, tokenize.STRING}:
            operands[token.string] += 1
    n1, n2 = len(operators), len(operands)
    N1, N2 = sum(operators.values()), sum(operands.values())
    vocabulary = n1 + n2
    length = N1 + N2
    volume = length * math.log2(vocabulary) if vocabulary and length else 0.0
    difficulty = (n1 / 2) * (N2 / n2) if n2 else 0.0
    return {
        "distinct_operators": n1,
        "distinct_operands": n2,
        "total_operators": N1,
        "total_operands": N2,
        "vocabulary": vocabulary,
        "length": length,
        "volume": round(volume, 6),
        "difficulty": round(difficulty, 6),
        "effort": round(volume * difficulty, 6),
    }


def measure_suite_complexity(submission: Path | str) -> dict[str, Any]:
    root = Path(submission).expanduser().resolve(strict=True)
    paths = _python_files(root)
    total_bytes = 0
    physical_lines = 0
    sloc = 0
    statement_count = 0
    function_count = 0
    class_count = 0
    call_count = 0
    subprocess_call_count = 0
    max_nesting = 0
    total_cyclomatic = 0
    function_complexities: list[int] = []
    sources: list[str] = []
    per_file: list[dict[str, Any]] = []

    for path in paths:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=path.relative_to(root).as_posix())
        lines = source.splitlines()
        file_sloc = sum(
            1 for line in lines if line.strip() and not line.lstrip().startswith("#")
        )
        file_cc, file_function_cc = _cyclomatic(tree)
        file_nesting = _max_nesting(tree)
        file_statements = sum(isinstance(node, ast.stmt) for node in ast.walk(tree))
        file_functions = sum(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            for node in ast.walk(tree)
        )
        file_calls = sum(isinstance(node, ast.Call) for node in ast.walk(tree))
        file_subprocess = sum(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
            for node in ast.walk(tree)
        )
        size = len(source.encode("utf-8"))
        total_bytes += size
        physical_lines += len(lines)
        sloc += file_sloc
        statement_count += file_statements
        function_count += file_functions
        class_count += sum(isinstance(node, ast.ClassDef) for node in ast.walk(tree))
        call_count += file_calls
        subprocess_call_count += file_subprocess
        max_nesting = max(max_nesting, file_nesting)
        total_cyclomatic += file_cc
        function_complexities.extend(file_function_cc)
        sources.append(source)
        per_file.append(
            {
                "path": path.relative_to(root).as_posix(),
                "bytes": size,
                "physical_lines": len(lines),
                "sloc": file_sloc,
                "statement_count": file_statements,
                "cyclomatic_complexity": file_cc,
                "max_nesting_depth": file_nesting,
                "function_count": file_functions,
                "call_count": file_calls,
                "candidate_launch_call_sites": file_subprocess,
            }
        )

    halstead = _halstead("\n".join(sources))
    return {
        "schema_version": METRICS_SCHEMA,
        "suite_language": "python",
        "python_file_count": len(paths),
        "python_bytes": total_bytes,
        "physical_lines": physical_lines,
        "source_lines_of_code": sloc,
        "statement_count": statement_count,
        "function_count": function_count,
        "class_count": class_count,
        "call_count": call_count,
        "candidate_launch_call_sites": subprocess_call_count,
        "cyclomatic_complexity": {
            "suite_total": total_cyclomatic,
            "per_function_mean": (
                round(sum(function_complexities) / len(function_complexities), 6)
                if function_complexities
                else 0.0
            ),
            "per_function_max": max(function_complexities, default=0),
        },
        "max_nesting_depth": max_nesting,
        "halstead": halstead,
        "files": per_file,
        "metric_definitions": {
            "sloc": "nonblank non-comment physical source lines",
            "cyclomatic_complexity": "McCabe control-flow decision count plus one",
            "halstead": "token-based Python operators and operands",
            "max_nesting_depth": "maximum nested control-structure depth",
        },
    }


def _collected(value: Any) -> int | float:
    if isinstance(value, Mapping) and value.get("status") == "collected":
        raw = value.get("value")
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            return raw
    return 0


def construction_cost(
    run_metadata: Mapping[str, Any],
    *,
    quality_metrics: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    quality = quality_metrics or {}
    efficiency = quality.get("efficiency")
    efficiency = efficiency if isinstance(efficiency, Mapping) else {}
    agent = run_metadata.get("agent_result")
    agent = agent if isinstance(agent, Mapping) else {}
    tools = agent.get("tool_usage")
    tools = tools if isinstance(tools, Mapping) else {}
    runtime = run_metadata.get("runtime")
    runtime = runtime if isinstance(runtime, Mapping) else {}
    budget = runtime.get("candidate_budget")
    budget = budget if isinstance(budget, Mapping) else {}
    successes = tools.get("successes")
    failures = tools.get("failures")
    successes = successes if isinstance(successes, Mapping) else {}
    failures = failures if isinstance(failures, Mapping) else {}
    authoring_wall = run_metadata.get("authoring_elapsed_seconds")
    if (
        isinstance(authoring_wall, bool)
        or not isinstance(authoring_wall, (int, float))
    ):
        authoring_wall = (
            _collected(efficiency.get("wall_seconds"))
            or run_metadata.get("elapsed_seconds", 0)
            or 0
        )
    return {
        "api_calls": int(_collected(efficiency.get("api_calls"))),
        "input_tokens": int(_collected(efficiency.get("input_tokens"))),
        "cached_input_tokens": int(
            _collected(efficiency.get("cached_input_tokens"))
        ),
        "output_tokens": int(_collected(efficiency.get("output_tokens"))),
        "reasoning_tokens": int(_collected(efficiency.get("reasoning_tokens"))),
        "total_tokens": int(_collected(efficiency.get("total_tokens"))),
        "wall_seconds": float(authoring_wall),
        "source_calls": int(tools.get("source_calls", 0) or 0),
        "source_bytes_returned": int(tools.get("source_bytes_returned", 0) or 0),
        "tool_successes": int(sum(int(value) for value in successes.values())),
        "tool_failures": int(sum(int(value) for value in failures.values())),
        "harness_attempts": int(tools.get("harness_attempts", 0) or 0),
        "harness_runs": int(tools.get("harness_runs", 0) or 0),
        "candidate_starts": int(budget.get("used", 0) or 0),
    }


def cumulative_cost(attempt_costs: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    costs = list(attempt_costs)
    numeric_fields = (
        "api_calls",
        "input_tokens",
        "cached_input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "total_tokens",
        "wall_seconds",
        "source_calls",
        "source_bytes_returned",
        "tool_successes",
        "tool_failures",
        "harness_attempts",
        "harness_runs",
        "candidate_starts",
    )
    result = {
        field: round(sum(float(cost.get(field, 0) or 0) for cost in costs), 6)
        for field in numeric_fields
    }
    for field in numeric_fields:
        if field != "wall_seconds":
            result[field] = int(result[field])
    result["attempts_to_first_valid"] = len(costs)
    return result


__all__ = [
    "METRICS_SCHEMA",
    "construction_cost",
    "cumulative_cost",
    "measure_suite_complexity",
]
