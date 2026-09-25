from __future__ import annotations

import base64
import json
import posixpath
import subprocess
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from minisweagent.environments.docker import DockerEnvironment, DockerEnvironmentConfig
from minisweagent.exceptions import Submitted

from .answer_sheet import (
    CONTAINER_ANSWER_DIR,
    CONTAINER_ANSWER_SHEET_PATH,
    answer_sheet_readme,
    answer_sheet_status,
    answer_sheet_to_submission,
    build_answer_sheet,
    record_test_answer,
    write_answer_artifacts,
)


class AnalysabilityReadOnlyDockerEnvironmentConfig(DockerEnvironmentConfig):
    artifact_mode: Literal["workspace"] = "workspace"
    artifact_out: str = ""
    preload_dir: str = ""
    exam_path: str = ""
    answer_sheet_out: str = ""
    submission_answer_out: str = ""
    answer_status_out: str = ""
    container_answer_dir: str = CONTAINER_ANSWER_DIR
    container_answer_sheet_path: str = CONTAINER_ANSWER_SHEET_PATH
    container_workspace: str = "/workspace"
    export_on_cleanup: bool = False
    allowed_roots: list[str] = []
    blocked_roots: list[str] = ["/workspace/eval/tests"]
    max_file_bytes: int = 1_000_000
    max_search_file_bytes: int = 1_000_000
    max_output_chars: int = 20_000
    read_tool_budget: int = 0


def normalize_container_path(path: str, *, cwd: str = "/workspace") -> str:
    if "\x00" in path:
        raise ValueError("Path contains NUL byte")
    raw = path or cwd
    pure = PurePosixPath(raw)
    if not pure.is_absolute():
        pure = PurePosixPath(cwd) / pure
    return posixpath.normpath("/" + str(pure).lstrip("/"))


def path_is_under(path: str, root: str) -> bool:
    path = posixpath.normpath(path)
    root = posixpath.normpath(root)
    return path == root or path.startswith(root.rstrip("/") + "/")


def safe_relative_path(path: str) -> str | None:
    if not path or path.startswith("/") or "\x00" in path:
        return None
    normalized = posixpath.normpath(path)
    if normalized == ".":
        return "."
    if normalized == ".." or normalized.startswith("../"):
        return None
    return normalized


class AnalysabilityReadOnlyDockerEnvironment(DockerEnvironment):
    READ_BUDGET_TOOLS = {"list_dir", "read_file", "search"}

    def __init__(self, *, config_class: type = AnalysabilityReadOnlyDockerEnvironmentConfig, **kwargs):
        self._exam: dict[str, Any] = {}
        self._questions: list[dict[str, Any]] = []
        self._answer_sheet: dict[str, Any] = {}
        self._allowed_dir_roots: set[str] = set()
        self._allowed_file_paths: set[str] = set()
        self._read_tool_used = 0
        super().__init__(config_class=config_class, **kwargs)

    @property
    def config(self) -> AnalysabilityReadOnlyDockerEnvironmentConfig:
        return self._config

    @config.setter
    def config(self, value: AnalysabilityReadOnlyDockerEnvironmentConfig) -> None:
        self._config = value

    def _start_container(self):
        super()._start_container()
        self._load_exam()
        self._initialize_allowed_paths()
        if self.config.preload_dir:
            self._copy_preload_dir(Path(self.config.preload_dir))
        self._replay_question_fixtures()
        self._initialize_answer_sheet()

    def _load_exam(self) -> None:
        if not self.config.exam_path:
            return
        path = Path(self.config.exam_path)
        if not path.exists():
            raise FileNotFoundError(f"Exam file does not exist: {path}")
        self._exam = json.loads(path.read_text(encoding="utf-8"))
        questions = self._exam.get("questions", [])
        self._questions = questions if isinstance(questions, list) else []

    def _iter_question_inputs(self):
        for question in self._questions:
            if not isinstance(question, dict):
                continue
            invocations = question.get("invocations")
            if isinstance(invocations, list):
                for invocation in invocations:
                    if not isinstance(invocation, dict):
                        continue
                    question_input = invocation.get("input", {})
                    if isinstance(question_input, dict):
                        yield question_input
                continue
            question_input = question.get("input", {})
            if isinstance(question_input, dict):
                yield question_input

    def _initialize_allowed_paths(self) -> None:
        candidates = [
            self.config.cwd,
            self.config.container_workspace,
            *self.config.allowed_roots,
        ]
        for question_input in self._iter_question_inputs():
            if cwd := question_input.get("cwd"):
                candidates.append(str(cwd))
        for root in candidates:
            try:
                normalized = normalize_container_path(str(root), cwd=self.config.container_workspace)
            except ValueError:
                continue
            if normalized != "/":
                self._allowed_dir_roots.add(normalized)

        for question_input in self._iter_question_inputs():
            for root, snapshot in question_input.get("files_before", {}).items():
                if not isinstance(snapshot, dict):
                    continue
                root_path = normalize_container_path(str(snapshot.get("root") or root), cwd=self.config.container_workspace)
                if self._snapshot_is_single_file(snapshot):
                    self._allowed_file_paths.add(root_path)
                elif root_path != "/":
                    self._allowed_dir_roots.add(root_path)

    def _snapshot_is_single_file(self, snapshot: dict[str, Any]) -> bool:
        entries = snapshot.get("entries", {})
        dot = entries.get(".") if isinstance(entries, dict) else None
        return isinstance(dot, dict) and dot.get("kind") == "file"

    def _copy_preload_dir(self, preload_dir: Path) -> None:
        if not preload_dir.exists():
            raise FileNotFoundError(f"Preload directory does not exist: {preload_dir}")
        assert self.container_id, "Container not started"
        self._docker_exec(["mkdir", "-p", self.config.container_workspace], timeout=self.config.timeout)
        result = subprocess.run(
            [
                self.config.executable,
                "cp",
                f"{preload_dir}/.",
                f"{self.container_id}:{self.config.container_workspace}",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(f"docker cp preload failed: {result.stderr.strip()}")

    def _replay_question_fixtures(self) -> None:
        for question_input in self._iter_question_inputs():
            files_before = question_input.get("files_before", {})
            if not isinstance(files_before, dict):
                continue
            for root, snapshot in files_before.items():
                if not isinstance(snapshot, dict) or not snapshot.get("exists", False):
                    continue
                root_path = normalize_container_path(str(snapshot.get("root") or root), cwd=self.config.container_workspace)
                if self._snapshot_is_single_file(snapshot):
                    self._replay_single_file(root_path, snapshot)
                else:
                    self._replay_directory_snapshot(root_path, snapshot)

    def _replay_single_file(self, container_path: str, snapshot: dict[str, Any]) -> None:
        entry = snapshot.get("entries", {}).get(".")
        if not isinstance(entry, dict) or entry.get("kind") != "file":
            return
        with tempfile.TemporaryDirectory(prefix="pb-analysability-fixture-") as tmp:
            local_path = Path(tmp) / "fixture-file"
            self._write_entry(local_path, entry)
            self._docker_exec(["mkdir", "-p", posixpath.dirname(container_path)], timeout=self.config.timeout)
            self._docker_cp(local_path, container_path)

    def _replay_directory_snapshot(self, container_path: str, snapshot: dict[str, Any]) -> None:
        entries = snapshot.get("entries", {})
        if not isinstance(entries, dict):
            return
        with tempfile.TemporaryDirectory(prefix="pb-analysability-fixture-") as tmp:
            tmp_root = Path(tmp) / "root"
            tmp_root.mkdir()
            for relpath, entry in entries.items():
                if not isinstance(entry, dict):
                    continue
                safe_relpath = safe_relative_path(str(relpath))
                if safe_relpath in (None, "."):
                    continue
                local_path = tmp_root / safe_relpath
                if entry.get("kind") == "file":
                    local_path.parent.mkdir(parents=True, exist_ok=True)
                    self._write_entry(local_path, entry)
                elif entry.get("kind") == "dir":
                    local_path.mkdir(parents=True, exist_ok=True)
            self._docker_exec(["mkdir", "-p", container_path], timeout=self.config.timeout)
            self._docker_cp_contents(tmp_root, container_path)

    def _write_entry(self, path: Path, entry: dict[str, Any]) -> None:
        encoding = entry.get("encoding")
        if encoding == "utf-8":
            path.write_text(str(entry.get("text", "")), encoding="utf-8")
            return
        if encoding == "base64":
            path.write_bytes(base64.b64decode(entry.get("data", "")))
            return
        path.write_bytes(b"")

    def _initialize_answer_sheet(self) -> None:
        self._answer_sheet = build_answer_sheet(self._questions)
        self._answer_sheet["answer_sheet_path"] = self.config.container_answer_sheet_path
        self._sync_answer_artifacts()
        self._write_container_text(
            posixpath.join(self.config.container_answer_dir, "README.md"),
            answer_sheet_readme(),
        )

    def _sync_answer_artifacts(self) -> None:
        write_answer_artifacts(
            self._answer_sheet,
            answer_sheet_path=Path(self.config.answer_sheet_out) if self.config.answer_sheet_out else None,
            submission_answer_path=Path(self.config.submission_answer_out) if self.config.submission_answer_out else None,
            answer_status_path=Path(self.config.answer_status_out) if self.config.answer_status_out else None,
        )
        with tempfile.TemporaryDirectory(prefix="pb-analysability-answer-") as tmp:
            local_path = Path(tmp) / "answer_sheet.json"
            local_path.write_text(
                json.dumps(self._answer_sheet, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            self._docker_exec(["mkdir", "-p", posixpath.dirname(self.config.container_answer_sheet_path)])
            self._docker_cp(local_path, self.config.container_answer_sheet_path)

    def _write_container_text(self, container_path: str, text: str) -> None:
        with tempfile.TemporaryDirectory(prefix="pb-analysability-text-") as tmp:
            local_path = Path(tmp) / "content.txt"
            local_path.write_text(text, encoding="utf-8")
            self._docker_exec(["mkdir", "-p", posixpath.dirname(container_path)])
            self._docker_cp(local_path, container_path)

    def _docker_cp(self, local_path: Path, container_path: str) -> None:
        assert self.container_id, "Container not started"
        result = subprocess.run(
            [self.config.executable, "cp", str(local_path), f"{self.container_id}:{container_path}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(f"docker cp fixture failed: {result.stderr.strip()}")

    def _docker_cp_contents(self, local_dir: Path, container_path: str) -> None:
        assert self.container_id, "Container not started"
        result = subprocess.run(
            [self.config.executable, "cp", f"{local_dir}/.", f"{self.container_id}:{container_path}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(f"docker cp fixture directory failed: {result.stderr.strip()}")

    def _docker_exec(self, args: list[str], *, timeout: int | None = None) -> subprocess.CompletedProcess:
        assert self.container_id, "Container not started"
        result = subprocess.run(
            [self.config.executable, "exec", self.container_id, *args],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout or self.config.timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or result.stdout.strip())
        return result

    def execute(self, action: dict, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
        tool = action.get("tool", "")
        args = action.get("args", {})
        if not isinstance(args, dict):
            return self._tool_error(tool, "Tool args must be an object.")
        if self._tool_consumes_read_budget(tool, args):
            budget_error = self._consume_read_tool_budget(tool, args)
            if budget_error is not None:
                return budget_error
        try:
            if tool == "list_dir":
                return self._tool_list_dir(args, timeout=timeout)
            if tool == "read_file":
                return self._tool_read_file(args, timeout=timeout)
            if tool == "search":
                return self._tool_search(args, timeout=timeout)
            if tool == "record_answer":
                return self._tool_record_answer(args)
            if tool == "answer_status":
                return self._tool_answer_status(args)
            if tool == "finish_exam":
                return self._tool_finish_exam(args)
            return self._tool_error(tool, f"Unknown read-only tool: {tool}")
        except Submitted:
            raise
        except Exception as exc:
            return self._tool_error(tool, str(exc), exception=exc)

    def read_tool_usage(self) -> dict[str, int | None]:
        budget = max(0, int(getattr(self.config, "read_tool_budget", 0) or 0))
        return {
            "read_tool_budget": budget or None,
            "read_tool_used": self._read_tool_used,
            "read_tool_remaining": max(budget - self._read_tool_used, 0) if budget else None,
        }

    def _read_tool_budget_footer(self) -> str:
        usage = self.read_tool_usage()
        budget = usage["read_tool_budget"]
        if budget is None:
            return ""
        return (
            "\n"
            f"[read_tool_budget used={usage['read_tool_used']}/{budget} "
            f"remaining={usage['read_tool_remaining']}]\n"
        )

    def _read_tool_budget_enabled(self) -> bool:
        return self.read_tool_usage()["read_tool_budget"] is not None

    def _tool_consumes_read_budget(self, tool: str, args: dict[str, Any]) -> bool:
        if tool not in self.READ_BUDGET_TOOLS:
            return False
        if not self._read_tool_budget_enabled():
            return False
        path_value = args.get("path")
        if tool == "read_file" and path_value is None:
            return True
        if tool in {"list_dir", "search"} and path_value is None:
            path_value = self.config.container_workspace
        if path_value is None:
            return True
        try:
            path = normalize_container_path(str(path_value), cwd=self.config.cwd or self.config.container_workspace)
            answer_dir = normalize_container_path(self.config.container_answer_dir, cwd=self.config.container_workspace)
        except ValueError:
            return True
        return not path_is_under(path, answer_dir)

    def _consume_read_tool_budget(self, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any] | None:
        budget = max(0, int(getattr(self.config, "read_tool_budget", 0) or 0))
        if not budget:
            return None
        if self._read_tool_used >= budget:
            return self._json_tool_output(
                {
                    "error": "read_tool_budget_exhausted",
                    "message": (
                        "The read-only inspection budget is exhausted. Use prior observations to record answers, "
                        "check answer_status, and finish_exam."
                    ),
                    **self.read_tool_usage(),
                },
                tool=tool,
                returncode=2,
            )
        self._read_tool_used += 1
        return None

    def _tool_list_dir(self, args: dict[str, Any], *, timeout: int | None) -> dict[str, Any]:
        path = self._resolve_allowed_path(str(args.get("path") or self.config.container_workspace))
        max_entries = self._bounded_int(args.get("max_entries", 200), default=200, minimum=1, maximum=1000)
        script = r'''
import json, os, sys
path = sys.argv[1]
max_entries = int(sys.argv[2])
if not os.path.exists(path):
    print(f"not found: {path}")
    sys.exit(2)
if not os.path.isdir(path):
    print(f"not a directory: {path}")
    sys.exit(2)
entries = []
with os.scandir(path) as it:
    for entry in it:
        try:
            stat = entry.stat(follow_symlinks=False)
            kind = "dir" if entry.is_dir(follow_symlinks=False) else "file" if entry.is_file(follow_symlinks=False) else "other"
            entries.append((entry.name, kind, stat.st_size))
        except OSError:
            entries.append((entry.name, "unknown", -1))
entries.sort(key=lambda item: (item[1] != "dir", item[0].lower()))
shown = entries[:max_entries]
for name, kind, size in shown:
    print(f"{kind}\t{size}\t{name}")
if len(entries) > len(shown):
    print(f"... truncated {len(entries) - len(shown)} entries")
'''
        result = self._run_container_python(script, [path, str(max_entries)], timeout=timeout)
        return self._output_from_completed(result, tool="list_dir")

    def _tool_read_file(self, args: dict[str, Any], *, timeout: int | None) -> dict[str, Any]:
        if "path" not in args:
            return self._tool_error("read_file", "Missing required argument: path")
        path = self._resolve_allowed_path(str(args["path"]))
        start_line = self._bounded_int(args.get("start_line", 1), default=1, minimum=1, maximum=1_000_000)
        max_lines = self._bounded_int(args.get("max_lines", 200), default=200, minimum=1, maximum=1000)
        script = r'''
import os, sys
path = sys.argv[1]
start_line = int(sys.argv[2])
max_lines = int(sys.argv[3])
max_file_bytes = int(sys.argv[4])
if not os.path.exists(path):
    print(f"not found: {path}")
    sys.exit(2)
if not os.path.isfile(path):
    print(f"not a file: {path}")
    sys.exit(2)
size = os.path.getsize(path)
if size > max_file_bytes:
    print(f"file too large: {size} bytes > {max_file_bytes}")
    sys.exit(2)
with open(path, "rb") as fh:
    data = fh.read()
try:
    text = data.decode("utf-8")
except UnicodeDecodeError:
    print("not utf-8 text")
    sys.exit(2)
lines = text.splitlines(keepends=True)
start_idx = max(start_line - 1, 0)
end_idx = min(start_idx + max_lines, len(lines))
for lineno in range(start_idx, end_idx):
    sys.stdout.write(f"{lineno + 1}: {lines[lineno]}")
    if lines[lineno] and not lines[lineno].endswith("\\n"):
        sys.stdout.write("\\n")
if end_idx < len(lines):
    print(f"... truncated {len(lines) - end_idx} lines")
'''
        result = self._run_container_python(
            script,
            [path, str(start_line), str(max_lines), str(self.config.max_file_bytes)],
            timeout=timeout,
        )
        return self._output_from_completed(result, tool="read_file")

    def _tool_search(self, args: dict[str, Any], *, timeout: int | None) -> dict[str, Any]:
        if "pattern" not in args:
            return self._tool_error("search", "Missing required argument: pattern")
        pattern = str(args["pattern"])
        path = self._resolve_allowed_path(str(args.get("path") or self.config.container_workspace))
        max_results = self._bounded_int(args.get("max_results", 50), default=50, minimum=1, maximum=500)
        context_lines = self._bounded_int(args.get("context_lines", 2), default=2, minimum=0, maximum=5)
        script = r'''
import os, re, sys
pattern = sys.argv[1]
path = sys.argv[2]
max_results = int(sys.argv[3])
max_file_bytes = int(sys.argv[4])
context_lines = int(sys.argv[5])
try:
    regex = re.compile(pattern)
except re.error as exc:
    print(f"invalid regex: {exc}")
    sys.exit(2)
if not os.path.exists(path):
    print(f"not found: {path}")
    sys.exit(2)
files = []
if os.path.isfile(path):
    files = [path]
else:
    for root, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "target", "__pycache__"}]
        for name in filenames:
            files.append(os.path.join(root, name))
matches = 0
for filename in sorted(files):
    try:
        if os.path.getsize(filename) > max_file_bytes:
            continue
        with open(filename, "rb") as fh:
            data = fh.read()
        text = data.decode("utf-8")
    except Exception:
        continue
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if regex.search(line):
            lineno = idx + 1
            start = max(0, idx - context_lines)
            end = min(len(lines), idx + context_lines + 1)
            print(f"{filename}:{lineno}:")
            for context_idx in range(start, end):
                marker = ">" if context_idx == idx else " "
                preview = lines[context_idx][:240]
                print(f"{marker} {context_idx + 1}: {preview}")
            matches += 1
            if matches >= max_results:
                print("... truncated search results")
                sys.exit(0)
if matches == 0:
    print("no matches")
'''
        result = self._run_container_python(
            script,
            [pattern, path, str(max_results), str(self.config.max_search_file_bytes), str(context_lines)],
            timeout=timeout,
        )
        return self._output_from_completed(result, tool="search")

    def _tool_record_answer(self, args: dict[str, Any]) -> dict[str, Any]:
        try:
            result = record_test_answer(
                self._answer_sheet,
                test_id=args.get("test_id"),
                invocations=args.get("invocations"),
            )
        except Exception as exc:
            return self._tool_error("record_answer", str(exc), exception=exc)
        self._sync_answer_artifacts()
        return self._json_tool_output(result, tool="record_answer")

    def _tool_answer_status(self, args: dict[str, Any]) -> dict[str, Any]:
        test_id = args.get("test_id")
        if test_id is not None and not isinstance(test_id, str):
            return self._tool_error("answer_status", "test_id must be a string when provided")
        return self._json_tool_output(
            answer_sheet_status(self._answer_sheet, test_id=test_id),
            tool="answer_status",
        )

    def _tool_finish_exam(self, args: dict[str, Any]) -> dict[str, Any]:
        if args:
            return self._tool_error("finish_exam", "finish_exam does not accept arguments")
        self._sync_answer_artifacts()
        status = answer_sheet_status(self._answer_sheet, max_missing=200)
        if not status.get("complete"):
            return self._json_tool_output(
                {
                    "finalized": False,
                    "reason": "answer_sheet_incomplete",
                    "status": status,
                },
                tool="finish_exam",
                returncode=2,
            )
        answer = answer_sheet_to_submission(self._answer_sheet)
        submission = json.dumps(answer, ensure_ascii=False, sort_keys=True)
        raise Submitted(
            {
                "role": "exit",
                "content": "Answer sheet finalized.",
                "extra": {
                    "exit_status": "Submitted",
                    "submission": submission,
                    "answer": answer,
                    "answer_sheet": self._answer_sheet,
                    "answer_status": status,
                },
            }
        )

    def _run_container_python(
        self,
        script: str,
        args: list[str],
        *,
        timeout: int | None,
    ) -> subprocess.CompletedProcess:
        assert self.container_id, "Container not started"
        return subprocess.run(
            [self.config.executable, "exec", "-w", self.config.cwd, self.container_id, "python3", "-c", script, *args],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout or self.config.timeout,
        )

    def _output_from_completed(self, result: subprocess.CompletedProcess, *, tool: str) -> dict[str, Any]:
        output = (result.stdout or "") + (result.stderr or "")
        if len(output) > self.config.max_output_chars:
            output = output[: self.config.max_output_chars] + f"\n... truncated {len(output) - self.config.max_output_chars} chars"
        if tool in self.READ_BUDGET_TOOLS:
            output += self._read_tool_budget_footer()
        extra = {"tool": tool}
        if tool in self.READ_BUDGET_TOOLS:
            extra.update(self.read_tool_usage())
        return {
            "output": output,
            "returncode": result.returncode,
            "exception_info": "",
            "extra": extra,
        }

    def _json_tool_output(self, data: dict[str, Any], *, tool: str, returncode: int = 0) -> dict[str, Any]:
        if self._read_tool_budget_enabled():
            data = {**data, **self.read_tool_usage()}
        output = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
        if len(output) > self.config.max_output_chars:
            output = output[: self.config.max_output_chars] + f"\n... truncated {len(output) - self.config.max_output_chars} chars"
        extra = {"tool": tool}
        if self._read_tool_budget_enabled():
            extra.update(self.read_tool_usage())
        return {
            "output": output,
            "returncode": returncode,
            "exception_info": "" if returncode == 0 else output,
            "extra": extra,
        }

    def _tool_error(self, tool: str, message: str, *, exception: Exception | None = None) -> dict[str, Any]:
        extra: dict[str, Any] = {"tool": tool}
        if self._read_tool_budget_enabled():
            extra.update(self.read_tool_usage())
        if exception is not None:
            extra["exception_type"] = type(exception).__name__
        output = message + self._read_tool_budget_footer()
        return {
            "output": output,
            "returncode": 2,
            "exception_info": output,
            "extra": extra,
        }

    def _bounded_int(self, value: Any, *, default: int, minimum: int, maximum: int) -> int:
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            parsed = default
        return max(minimum, min(maximum, parsed))

    def _resolve_allowed_path(self, path: str) -> str:
        normalized = normalize_container_path(path, cwd=self.config.cwd or self.config.container_workspace)
        if not self._path_allowed(normalized):
            raise PermissionError(f"path is not allowed: {normalized}")
        return normalized

    def _path_allowed(self, path: str) -> bool:
        for blocked in self.config.blocked_roots:
            try:
                normalized_blocked = normalize_container_path(blocked, cwd=self.config.container_workspace)
            except ValueError:
                continue
            if path_is_under(path, normalized_blocked):
                return False
        if path in self._allowed_file_paths:
            return True
        return any(path_is_under(path, root) for root in self._allowed_dir_roots)

    def cleanup(self):
        if getattr(self, "_answer_sheet", None):
            try:
                self._sync_answer_artifacts()
            except Exception as exc:
                self.logger.warning("Best-effort answer artifact sync failed: %s", exc)
        if self.config.artifact_out and self.config.export_on_cleanup and getattr(self, "container_id", None):
            target = Path(self.config.artifact_out)
            target.mkdir(parents=True, exist_ok=True)
            result = subprocess.run(
                [
                    self.config.executable,
                    "cp",
                    f"{self.container_id}:{self.config.container_workspace}/.",
                    str(target),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=self.config.timeout,
            )
            if result.returncode != 0:
                self.logger.warning("Best-effort workspace export failed: %s", result.stderr.strip())
        super().cleanup()
