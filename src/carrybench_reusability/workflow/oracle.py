"""Generic frozen-suite evaluator for reusability task packages."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence


_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[78])")


class EvaluationError(RuntimeError):
    """A frozen task package or candidate consumer could not be evaluated."""


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise EvaluationError(f"expected a JSON object: {path}")
    return value


def load_task_package(task_root: Path) -> dict[str, Any]:
    contract = load_json(task_root / "task_contract.json")
    if contract.get("schema_version") != "pb-reusability-task-v2":
        raise EvaluationError(f"unsupported task package schema in {task_root}")
    required = [
        task_root / str(contract["public_requirement"]),
        task_root / str(contract["golden_suite"]),
        task_root / str(contract["admission_suite"]),
    ]
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise EvaluationError(f"incomplete task package: {missing}")
    manifest_path = task_root / "package_manifest.json"
    if not manifest_path.is_file():
        raise EvaluationError(f"task package has no checksum manifest: {task_root}")
    manifest = load_json(manifest_path)
    if manifest.get("schema_version") != "pb-reusability-package-manifest-v1":
        raise EvaluationError(f"unsupported package manifest in {task_root}")
    expected_files = manifest.get("files", {})
    if not isinstance(expected_files, Mapping) or not expected_files:
        raise EvaluationError(f"empty package manifest in {task_root}")
    for relative, expected_hash in expected_files.items():
        path = task_root / str(relative)
        if not path.is_file():
            raise EvaluationError(f"manifested package file is missing: {relative}")
        actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            raise EvaluationError(f"task package checksum mismatch: {relative}")
    return contract


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, _format: str, *_args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


@dataclass
class RuntimeContext:
    fixture_dir: Path
    http_base: str | None = None

    def replacements(self, *, container: bool = False, sandbox: Path | None = None) -> dict[str, str]:
        fixture_root = Path("/fixtures") if container else self.fixture_dir.resolve()
        values = {
            "$FIXTURES": str(fixture_root),
            "$HTTP_BASE": self.http_base or "",
        }
        if sandbox is not None:
            values["$SANDBOX"] = str(sandbox.resolve())
        return values


@contextlib.contextmanager
def task_runtime(contract: Mapping[str, Any], fixture_dir: Path) -> Iterator[RuntimeContext]:
    runtime = contract.get("runtime", {})
    service = runtime.get("service") if isinstance(runtime, Mapping) else None
    if service != "static-http":
        yield RuntimeContext(fixture_dir=fixture_dir)
        return

    site_relative = str(runtime.get("site_root", "site"))
    site_root = (fixture_dir / site_relative).resolve()
    if not site_root.is_dir():
        raise EvaluationError(f"missing static HTTP fixture root: {site_root}")
    handler = lambda *args, **kwargs: _QuietHandler(  # noqa: E731
        *args, directory=str(site_root), **kwargs
    )
    server = _ThreadingServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        yield RuntimeContext(fixture_dir=fixture_dir, http_base=f"http://127.0.0.1:{port}")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def replace_tokens(value: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        result = value
        for token, replacement in sorted(replacements.items(), key=lambda item: -len(item[0])):
            result = result.replace(token, replacement)
        return result
    if isinstance(value, list):
        return [replace_tokens(item, replacements) for item in value]
    if isinstance(value, dict):
        return {key: replace_tokens(item, replacements) for key, item in value.items()}
    return value


def normalize_text(text: str, replacements: Mapping[str, str], rules: Sequence[str]) -> str:
    value = text.replace("\r\n", "\n").replace("\r", "\n")
    if "strip-ansi" in rules:
        value = _ANSI.sub("", value)
    for token, replacement in sorted(replacements.items(), key=lambda item: -len(item[1])):
        if replacement:
            value = value.replace(replacement, token)
    if "strip-trailing-space" in rules:
        value = "\n".join(line.rstrip() for line in value.splitlines())
    if "strip" in rules:
        value = value.strip()
    elif "rstrip" in rules:
        value = value.rstrip()
    return value


def _field_at(value: Any, source: str | Sequence[str]) -> Any:
    current = value
    parts = list(source) if isinstance(source, list) else source.split(".")
    for part in parts:
        if isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError) as exc:
                raise EvaluationError(f"invalid projection source: {source}") from exc
        elif isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            raise EvaluationError(f"invalid projection source: {source}")
    return current


def project_observation(value: Mapping[str, Any], projection: Mapping[str, Any]) -> dict[str, Any]:
    """Apply a task package's small declarative semantic projection."""
    fields = projection.get("fields")
    if not isinstance(fields, list) or not fields:
        raise EvaluationError("admission projection must define non-empty fields")
    result: dict[str, Any] = {}
    for field in fields:
        if not isinstance(field, Mapping):
            raise EvaluationError("projection fields must be objects")
        name = str(field.get("name", ""))
        source_value = field.get("source", "")
        source = [str(item) for item in source_value] if isinstance(source_value, list) else str(source_value)
        operation = str(field.get("op", "identity"))
        if not name or not source:
            raise EvaluationError("projection field needs name and source")
        actual = _field_at(value, source)
        if operation == "identity":
            projected = actual
        elif operation == "equals":
            projected = actual == field.get("value")
        elif operation == "nonempty":
            projected = bool(actual)
        elif operation == "contains_all":
            text = str(actual)
            projected = all(str(item) in text for item in field.get("values", []))
        elif operation == "contains_any":
            text = str(actual)
            values = [str(item) for item in field.get("values", [])]
            if field.get("ignore_case"):
                text = text.lower()
                values = [item.lower() for item in values]
            projected = any(item in text for item in values)
        elif operation == "regex_sub":
            projected = str(actual)
            for replacement in field.get("replacements", []):
                projected = re.sub(str(replacement[0]), str(replacement[1]), projected)
        elif operation == "regex_findall":
            text = str(actual)
            flags = re.MULTILINE | (re.IGNORECASE if field.get("ignore_case") else 0)
            matches: list[Any] = []
            for pattern in field.get("patterns", [field.get("pattern")]):
                if not isinstance(pattern, str) or not pattern:
                    raise EvaluationError(f"projection {name} has an invalid regex")
                matches.extend(re.findall(pattern, text, flags=flags))
            replacements = field.get("replacements", [])
            normalized = []
            for match in matches:
                item: Any = list(match) if isinstance(match, tuple) else match
                if isinstance(item, str):
                    for replacement in replacements:
                        item = re.sub(str(replacement[0]), str(replacement[1]), item)
                normalized.append(item)
            if field.get("unique"):
                normalized = list(dict.fromkeys(
                    tuple(item) if isinstance(item, list) else item for item in normalized
                ))
                normalized = [list(item) if isinstance(item, tuple) else item for item in normalized]
            if field.get("sort"):
                normalized = sorted(normalized)
            projected = normalized
        else:
            raise EvaluationError(f"unsupported projection operation: {operation}")
        result[name] = projected
    return result


def consumer_input(case: Mapping[str, Any], context: RuntimeContext, *, container: bool = False) -> str:
    if "invalid_raw" in case:
        return str(case["invalid_raw"])
    document = copy.deepcopy(case.get("input"))
    if document is None:
        raise EvaluationError(f"case {case.get('id')} has neither input nor invalid_raw")
    rendered = replace_tokens(document, context.replacements(container=container))
    return json.dumps(rendered, ensure_ascii=False)


def evaluate_consumer(
    executable: Path,
    suite: Mapping[str, Any],
    context: RuntimeContext,
    *,
    timeout_seconds: int = 90,
    image: str | None = None,
    workspace: Path | None = None,
    fixtures: Path | None = None,
    network: str = "none",
) -> dict[str, Any]:
    rows = []
    for case in suite.get("cases", []):
        container = image is not None
        raw_input = consumer_input(case, context, container=container)
        try:
            if image is not None:
                if workspace is None or fixtures is None:
                    raise EvaluationError("container consumer evaluation needs workspace and fixtures")
                command = [
                    "docker", "run", "--rm", "-i", "--network", network,
                    "-v", f"{workspace.resolve()}:/workspace:ro",
                    "-v", f"{fixtures.resolve()}:/fixtures:ro",
                    "--entrypoint", "/workspace/reuse-consumer", image,
                ]
            else:
                command = [str(executable.resolve())]
            completed = subprocess.run(
                command,
                input=raw_input,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
                cwd=executable.parent,
            )
            if "expected" in case:
                if completed.returncode != 0:
                    passed = False
                    failure_kind = "valid_nonzero_exit"
                    detail = "valid input returned a non-zero exit status"
                else:
                    try:
                        actual = json.loads(completed.stdout)
                    except json.JSONDecodeError as exc:
                        passed = False
                        failure_kind = "valid_stdout_not_json"
                        detail = f"stdout is not one JSON document: {exc}"
                    else:
                        passed = actual == case["expected"]
                        if passed:
                            failure_kind = ""
                            detail = ""
                        else:
                            failure_kind = "valid_output_mismatch"
                            detail = "normalized JSON differs from the required behavior"
            else:
                passed = completed.returncode != 0
                failure_kind = "" if passed else "invalid_input_accepted"
                detail = "" if passed else "invalid input was accepted"
        except (OSError, subprocess.TimeoutExpired) as exc:
            completed = None
            passed = False
            failure_kind = "execution_error"
            detail = str(exc)
        feedback = case.get("feedback", "")
        if feedback and not isinstance(feedback, str):
            raise EvaluationError(f"case {case.get('id')} has non-string feedback")
        rows.append({
            "case_id": str(case.get("id", "")),
            "passed": passed,
            "failure_kind": failure_kind,
            "detail": detail,
            "returncode": completed.returncode if completed is not None else None,
            "stderr_tail": completed.stderr[-1000:] if completed is not None else "",
            "public_feedback": "" if passed else str(feedback),
        })
    passed_count = sum(bool(row["passed"]) for row in rows)
    total = len(rows)
    return {
        "consumer_acceptance_pass": bool(total) and passed_count == total,
        "consumer_acceptance_cases_passed": passed_count,
        "consumer_acceptance_cases_total": total,
        "consumer_acceptance_rate": passed_count / total if total else 0.0,
        "cases": rows,
    }


def evaluate_stage1_executable_dependency(
    workspace: Path,
    suite: Mapping[str, Any],
    context: RuntimeContext,
    *,
    timeout_seconds: int = 90,
    image: str | None = None,
    fixtures: Path | None = None,
    network: str = "none",
) -> dict[str, Any]:
    """Check whether valid outputs depend on Stage1 output or side effects.

    Replacing Stage1 with a zero-exit no-op is stronger than deleting it: a
    ceremonial call can continue, while a real consumer loses the domain
    result required by the frozen golden cases.
    """
    valid_suite = {
        "cases": [case for case in suite.get("cases", []) if "expected" in case]
    }
    with tempfile.TemporaryDirectory(prefix="pb-reuse-stage1-dependency-") as temporary:
        ablated = Path(temporary) / "workspace"
        shutil.copytree(workspace, ablated, symlinks=True)
        stage1 = ablated / "executable"
        if stage1.is_dir() and not stage1.is_symlink():
            raise EvaluationError("Stage1 executable path is unexpectedly a directory")
        if stage1.exists() or stage1.is_symlink():
            stage1.unlink()
        stage1.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stage1.chmod(0o755)
        result = evaluate_consumer(
            ablated / "reuse-consumer",
            valid_suite,
            context,
            timeout_seconds=timeout_seconds,
            image=image,
            workspace=ablated if image is not None else None,
            fixtures=fixtures,
            network=network,
        )

    still_correct = sum(bool(case["passed"]) for case in result["cases"])
    total = len(result["cases"])
    return {
        "schema_version": "pb-reusability-stage1-dependency-v1",
        "ablation": "replace original executable with successful no-op",
        "valid_cases": total,
        "valid_cases_still_correct": still_correct,
        "dependency_observed_for_all_valid_cases": bool(total) and still_correct == 0,
        "cases": [
            {
                "case_id": case["case_id"],
                "still_correct": bool(case["passed"]),
                "returncode": case["returncode"],
                "failure_kind": case["failure_kind"],
            }
            for case in result["cases"]
        ],
    }


def public_correctness_feedback(
    acceptance: Mapping[str, Any],
    *,
    submission: int,
    maximum_submissions: int,
) -> dict[str, Any]:
    """Return repair guidance without exposing hidden inputs or expected outputs."""
    failures = []
    for row in acceptance.get("cases", []):
        if row.get("passed"):
            continue
        kind = str(row.get("failure_kind") or "behavior_mismatch")
        message = str(row.get("public_feedback") or "")
        if not message:
            message = {
                "valid_stdout_not_json": "A valid request must emit exactly one JSON document.",
                "valid_nonzero_exit": "A valid request must complete successfully.",
                "valid_output_mismatch": "The output does not satisfy the published behavior contract.",
                "invalid_input_accepted": "Malformed or schema-invalid input must return non-zero.",
                "execution_error": "The consumer did not complete within the evaluation contract.",
                "build_failed": "The clean build did not produce both required executables.",
            }.get(kind, "The submission does not satisfy the published behavior contract.")
        stderr = str(row.get("stderr_tail") or "").lower()
        envelope_mismatch = (
            "cannot unmarshal object into go value of type []" in stderr
            or ("invalid type: map" in stderr and "expected a sequence" in stderr)
            or ("expected a json array" in stderr and "object" in stderr)
        )
        if envelope_mismatch:
            message += (
                " Before applying the domain operation, re-check the published request envelope: "
                "distinguish the top-level request object from the collection it contains, validate "
                "that collection, and then iterate its units. Do not assume the document itself is "
                "the unit array."
            )
        if "protected high-ranked cache" in message.lower():
            message += (
                " Reconcile the apparent-size summary with any exported analysis tree: "
                "directory entries contribute to apparent size as well as file payloads."
            )
        failures.append({"kind": kind, "message": message})
    return {
        "schema_version": "pb-reusability-public-correctness-feedback-v1",
        "submission": submission,
        "maximum_submissions": maximum_submissions,
        "remaining_submissions": max(0, maximum_submissions - submission),
        "cases_passed": int(acceptance.get("consumer_acceptance_cases_passed", 0)),
        "cases_total": int(acceptance.get("consumer_acceptance_cases_total", 0)),
        "failures": failures,
        "instruction": (
            "Revise the existing workspace to satisfy the original requirement, then rebuild and "
            "resubmit. The evaluator has not disclosed hidden inputs, expected outputs, coverage, "
            "or provenance information."
        ),
    }


def _write_setup_files(root: Path, files: Mapping[str, Any]) -> None:
    for relative, payload in files.items():
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(payload, Mapping) and "source" in payload:
            shutil.copy2(Path(str(payload["source"])), destination)
        else:
            destination.write_text(str(payload), encoding="utf-8")
        destination.chmod(0o666)
        parent = destination.parent
        while parent != root.parent:
            parent.chmod(0o777)
            if parent == root:
                break
            parent = parent.parent


def _initialize_git_repos(root: Path, repositories: Sequence[str]) -> None:
    for relative in repositories:
        destination = root / relative
        destination.mkdir(parents=True, exist_ok=True)
        completed = subprocess.run(
            ["git", "init", "-q", str(destination)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if completed.returncode:
            raise EvaluationError(f"failed to initialize admission Git repo: {relative}")
        subprocess.run(
            ["git", "-C", str(destination), "config", "user.email", "benchmark@example.invalid"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        subprocess.run(
            ["git", "-C", str(destination), "config", "user.name", "ProgramBench"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        for directory in [destination, *[path for path in destination.rglob("*") if path.is_dir()]]:
            directory.chmod(0o777)
        for path in (path for path in destination.rglob("*") if path.is_file()):
            path.chmod(0o666)


def _release_container_sandbox(image: str | None, sandbox: Path) -> None:
    if image is None:
        return
    subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{sandbox.resolve()}:/case:rw",
            "--entrypoint", "/bin/sh", image,
            "-lc", "chmod -R a+rwX /case",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def run_admission(
    executable: Path,
    suite: Mapping[str, Any],
    context: RuntimeContext,
    *,
    timeout_seconds: int = 60,
    image: str | None = None,
    workspace: Path | None = None,
    scratch_root: Path | None = None,
    network: str = "none",
) -> dict[str, Any]:
    rows = []
    for probe in suite.get("probes", []):
        if scratch_root is not None:
            scratch_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="pb-reuse-admission-", dir=scratch_root) as temporary:
            sandbox = Path(temporary)
            sandbox.chmod(0o777)
            _write_setup_files(sandbox, probe.get("setup_files", {}))
            _initialize_git_repos(sandbox, probe.get("setup_git_repos", []))
            replacements = context.replacements(
                container=image is not None,
                sandbox=Path("/case") if image is not None else sandbox,
            )
            rules = [str(rule) for rule in probe.get("normalize", ["strip-ansi", "strip-trailing-space", "rstrip"])]
            reverse = {token: value for token, value in replacements.items()}
            steps = probe.get("steps")
            if not isinstance(steps, list):
                steps = [probe]
            actual_steps = []
            for step in steps:
                argv = replace_tokens(step.get("argv", []), replacements)
                stdin = replace_tokens(str(step.get("stdin", "")), replacements)
                env = os.environ.copy()
                env.update(replace_tokens(probe.get("env", {}), replacements))
                env.update(replace_tokens(step.get("env", {}), replacements))
                if image is not None:
                    if workspace is None:
                        raise EvaluationError("container admission needs a prepared workspace")
                    command = [
                        "docker", "run", "--rm", "-i", "--network", network,
                        "-v", f"{sandbox.resolve()}:/case:rw",
                        "-v", f"{workspace.resolve()}:/workspace:ro",
                        "-v", f"{context.fixture_dir.resolve()}:/fixtures:ro",
                        "-w", "/case",
                    ]
                    for key, value in env.items():
                        if key not in os.environ or os.environ.get(key) != value:
                            command.extend(["-e", f"{key}={value}"])
                    command.extend([
                        "--entrypoint", "/workspace/executable", image,
                        *[str(item) for item in argv],
                    ])
                else:
                    command = [str(executable.resolve()), *[str(item) for item in argv]]
                completed = subprocess.run(
                    command,
                    input=stdin,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                    cwd=sandbox,
                    env=env,
                )
                step_actual = {
                    "returncode": completed.returncode,
                    "stdout": normalize_text(completed.stdout, reverse, rules),
                    "stderr": normalize_text(completed.stderr, reverse, rules),
                }
                step_observe = probe.get("step_observe")
                if isinstance(step_observe, list):
                    step_actual = {key: step_actual[key] for key in step_observe if key in step_actual}
                actual_steps.append(step_actual)
            _release_container_sandbox(image, sandbox)
            actual: dict[str, Any]
            if isinstance(probe.get("steps"), list):
                actual = {"steps": actual_steps}
            else:
                actual = actual_steps[0]
            for relative in probe.get("capture_files", []):
                path = sandbox / str(relative)
                actual.setdefault("files", {})[str(relative)] = (
                    normalize_text(path.read_text(encoding="utf-8"), reverse, rules) if path.is_file() else None
                )
            observe = probe.get("observe")
            if isinstance(observe, list):
                actual = {key: actual[key] for key in observe if key in actual}
            raw_actual = copy.deepcopy(actual)
            projection = probe.get("projection")
            if isinstance(projection, Mapping):
                actual = project_observation(actual, projection)
            expected = probe.get("expected", {})
            passed = actual == expected
            rows.append({
                "probe_id": str(probe.get("id", "")),
                "passed": passed,
                "detail": "" if passed else "reference-derived command result differs",
                "actual": actual,
                **({"raw_actual": raw_actual} if not passed else {}),
            })
    passed_count = sum(bool(row["passed"]) for row in rows)
    return {
        "passed": passed_count,
        "total": len(rows),
        "pass_rate": passed_count / len(rows) if rows else 0.0,
        "admission_pass": bool(rows) and passed_count == len(rows),
        "probes": rows,
    }
