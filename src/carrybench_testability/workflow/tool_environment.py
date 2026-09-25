"""Structured, shell-free environment for a testability Stage2 attempt.

The model can only reach this dispatcher through the seven tools published by
``tool_model``.  Source inspection and submission edits are fixed host-side
operations; candidate and harness execution are delegated to an
attempt-scoped runtime that never accepts a command or executable path.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping, Protocol

from minisweagent.exceptions import Submitted

from .attempt_runtime import HarnessExecutionError
from .coverage_runtime_policy import stage2_limits
from .stage1_reference import SourceView, SourceViewError
from .submission_store import (
    SubmissionConflictError,
    SubmissionStore,
    SubmissionStoreError,
)
from .tool_model import TESTABILITY_TOOL_NAMES


class AttemptRuntimeProtocol(Protocol):
    """The narrow execution surface visible to the tool dispatcher."""

    def run_candidate(
        self,
        *,
        args: list[str],
        stdin: str,
        stdin_encoding: str,
        stdin_mode: str,
        cwd: str,
        env: Mapping[str, str],
        timeout_seconds: float,
        fixture: Mapping[str, Any],
    ) -> Mapping[str, Any]: ...

    def run_harness(
        self,
        store: SubmissionStore,
        *,
        expected_revision: int | None = None,
    ) -> Mapping[str, Any]: ...

    def budget_status(self) -> Mapping[str, Any]: ...

    def set_candidate_authorization_limit(self, limit: int) -> None: ...

    def stop_accepting(self) -> None: ...

    def serialize(self) -> Mapping[str, Any]: ...


def _test_path(value: str, *, allow_root: bool = True) -> str:
    if not isinstance(value, str) or "\x00" in value or "\\" in value:
        raise SubmissionStoreError("invalid_path", "test path must be a relative POSIX path")
    if value in ("", "."):
        if allow_root:
            return "."
        raise SubmissionStoreError("invalid_path", "test path must identify a file")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or any(part in ("", ".", "..") for part in path.parts)
    ):
        raise SubmissionStoreError("invalid_path", "test path must be a normalized relative POSIX path")
    if value != "run_stage2_tests.sh" and path.parts[:1] != ("stage2_tests",):
        raise SubmissionStoreError("path_not_allowed", "the requested test path is unavailable")
    return value


class TestabilityToolEnvironment:
    """Dispatch the frozen testability tool protocol without a generic shell."""

    __test__ = False

    def __init__(
        self,
        *,
        source_view: SourceView,
        submission_store: SubmissionStore,
        runtime: AttemptRuntimeProtocol,
        submission_export: Path | str,
        phase: str = "authoring",
        max_output_chars: int = 20_000,
        required_harness_candidate_starts: int | None = None,
        budget_mode: str = "exact_harness_reservation",
        harness_run_limit: int | None = None,
        initial_candidate_start_limit: int | None = None,
        initial_harness_run_limit: int | None = None,
        submission_admission: (
            Callable[[Path, Mapping[str, Any]], Mapping[str, Any]] | None
        ) = None,
        submission_check_limit: int | None = None,
    ) -> None:
        if phase not in {"authoring", "replay"}:
            raise ValueError("phase must be 'authoring' or 'replay'")
        if max_output_chars < 1_000:
            raise ValueError("max_output_chars must be at least 1000")
        self.source_view = source_view
        self.submission_store = submission_store
        self.runtime = runtime
        self.submission_export = Path(submission_export).expanduser().absolute()
        self.phase = phase
        self.max_output_chars = int(max_output_chars)
        if budget_mode not in {"exact_harness_reservation", "upper_bound"}:
            raise ValueError(
                "budget_mode must be exact_harness_reservation or upper_bound"
            )
        self.budget_mode = budget_mode
        if harness_run_limit is not None and (
            isinstance(harness_run_limit, bool)
            or not isinstance(harness_run_limit, int)
            or harness_run_limit < 1
        ):
            raise ValueError("harness_run_limit must be a positive integer")
        self.harness_run_limit = harness_run_limit
        runtime_limit = self.runtime.budget_status().get("limit")
        if initial_candidate_start_limit is not None and (
            isinstance(initial_candidate_start_limit, bool)
            or not isinstance(initial_candidate_start_limit, int)
            or initial_candidate_start_limit < 1
            or not isinstance(runtime_limit, int)
            or initial_candidate_start_limit > runtime_limit
        ):
            raise ValueError(
                "initial_candidate_start_limit must be within the runtime limit"
            )
        if initial_harness_run_limit is not None and (
            isinstance(initial_harness_run_limit, bool)
            or not isinstance(initial_harness_run_limit, int)
            or initial_harness_run_limit < 1
            or harness_run_limit is None
            or initial_harness_run_limit > harness_run_limit
        ):
            raise ValueError(
                "initial_harness_run_limit must be within the harness limit"
            )
        self.initial_candidate_start_limit = initial_candidate_start_limit
        self.initial_harness_run_limit = initial_harness_run_limit
        if self.initial_candidate_start_limit is not None:
            self.runtime.set_candidate_authorization_limit(
                self.initial_candidate_start_limit
            )
        if (submission_admission is None) != (submission_check_limit is None):
            raise ValueError(
                "submission_admission and submission_check_limit must be set together"
            )
        if submission_check_limit is not None and (
            isinstance(submission_check_limit, bool)
            or not isinstance(submission_check_limit, int)
            or submission_check_limit < 1
        ):
            raise ValueError("submission_check_limit must be a positive integer")
        self.submission_admission = submission_admission
        self.submission_check_limit = submission_check_limit
        if required_harness_candidate_starts is None:
            limit = self.runtime.budget_status().get("limit")
            if not isinstance(limit, int) or limit < 1:
                raise ValueError("runtime budget limit must be a positive integer")
            if budget_mode == "exact_harness_reservation":
                # Legacy observer authoring receives M+2 starts, of which M
                # are reserved for the complete harness run.
                required_harness_candidate_starts = limit - (
                    2 if phase == "authoring" else 0
                )
            else:
                required_harness_candidate_starts = 0
        if (
            isinstance(required_harness_candidate_starts, bool)
            or not isinstance(required_harness_candidate_starts, int)
            or required_harness_candidate_starts
            < (1 if budget_mode == "exact_harness_reservation" else 0)
        ):
            raise ValueError(
                "required_harness_candidate_starts is invalid for the budget mode"
            )
        self.required_harness_candidate_starts = int(required_harness_candidate_starts)
        self._submitted = False
        self._source_calls = 0
        self._source_bytes_returned = 0
        self._tool_successes: Counter[str] = Counter()
        self._tool_failures: Counter[str] = Counter()
        self._harness_runs = 0
        self._harness_attempts = 0
        self._last_harness: dict[str, Any] | None = None
        self._host_errors: list[dict[str, str]] = []
        self._submission_export_metadata: dict[str, Any] | None = None
        self._submission_checks: list[dict[str, Any]] = []
        self._submission_check_attempts = 0
        self._continuation_active = False
        self._continuation_activation_callback: Callable[[], None] | None = None
        self._admission_elapsed_seconds = 0.0

        # A plain dictionary is sufficient for mini-swe-agent's Environment
        # protocol and avoids constructing any Local/Docker shell environment.
        self.config = {
            "environment_class": f"{type(self).__module__}.{type(self).__name__}",
            "cwd": "/workspace",
            "generic_shell_exposed": False,
            "allowed_tools": list(TESTABILITY_TOOL_NAMES),
            "phase": phase,
        }

    def _state(self) -> dict[str, Any]:
        candidate_budget = self._candidate_budget_status()
        remaining = candidate_budget.get("remaining")
        limit = candidate_budget.get("limit")
        if isinstance(remaining, int) and isinstance(limit, int):
            candidate_budget_notice = (
                f"{remaining}/{limit} authorized candidate process starts remain"
            )
            if remaining == 0:
                candidate_budget_notice += (
                    "; further run_candidate or run_harness candidate starts "
                    "will be rejected"
                )
        else:
            candidate_budget_notice = "candidate-start budget status is unavailable"
        if self.budget_mode == "upper_bound":
            run_harness_cost: int | None = None
            run_harness_notice = (
                "run_harness has no reserved or exact candidate-start cost; "
                "the common remaining upper bound is enforced per candidate start"
            )
        else:
            run_harness_cost = self.required_harness_candidate_starts
            run_harness_notice = (
                "run_harness reserves and may consume "
                f"{self.required_harness_candidate_starts} candidate starts; "
                "keep that many starts available before calling it"
            )
        state = {
            "phase": "submitted" if self._submitted else self.phase,
            "submission_revision": self.submission_store.revision,
            "candidate_budget": candidate_budget,
            "candidate_budget_notice": candidate_budget_notice,
            "budget_mode": self.budget_mode,
            "run_harness_cost": run_harness_cost,
            "run_harness_notice": run_harness_notice,
            "harness_run_budget": {
                "used": self._harness_attempts,
                "limit": self._effective_harness_run_limit(),
                "remaining": (
                    None
                    if self._effective_harness_run_limit() is None
                    else max(
                        int(self._effective_harness_run_limit())
                        - self._harness_attempts,
                        0,
                    )
                ),
            },
            "last_harness": dict(self._last_harness)
            if self._last_harness is not None
            else None,
            "source_usage": {
                "calls": self._source_calls,
                "bytes_returned": self._source_bytes_returned,
                "role": "diagnostic_only",
            },
        }
        if self._continuation_active:
            state["submission_checks"] = {
                "used": self._submission_check_attempts,
                "limit": self.submission_check_limit,
                "remaining": (
                    None
                    if self.submission_check_limit is None
                    else max(
                        self.submission_check_limit
                        - self._submission_check_attempts,
                        0,
                    )
                ),
            }
        return state

    def _candidate_budget_status(self) -> dict[str, Any]:
        status = dict(self.runtime.budget_status())
        raw_limit = status.get("limit")
        used = status.get("used")
        if (
            not self._continuation_active
            and self.initial_candidate_start_limit is not None
            and isinstance(raw_limit, int)
            and isinstance(used, int)
        ):
            limit = self.initial_candidate_start_limit
            status["limit"] = limit
            status["remaining"] = max(limit - used, 0)
            status["exhausted"] = used >= limit
        return status

    def _effective_harness_run_limit(self) -> int | None:
        if (
            not self._continuation_active
            and self.initial_harness_run_limit is not None
        ):
            return self.initial_harness_run_limit
        return self.harness_run_limit

    def set_continuation_activation_callback(
        self, callback: Callable[[], None]
    ) -> None:
        if self._continuation_activation_callback is not None:
            raise RuntimeError("continuation activation callback is already installed")
        self._continuation_activation_callback = callback

    def _activate_continuation(self) -> None:
        if self._continuation_active:
            return
        if self.initial_candidate_start_limit is not None:
            raw_limit = self.runtime.budget_status().get("limit")
            if not isinstance(raw_limit, int):
                raise RuntimeError("runtime candidate limit is unavailable")
            self.runtime.set_candidate_authorization_limit(raw_limit)
        if self._continuation_activation_callback is not None:
            self._continuation_activation_callback()
        self._continuation_active = True

    def _payload(
        self,
        *,
        ok: bool,
        data: Mapping[str, Any] | None = None,
        error_code: str | None = None,
        message: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"ok": ok, **self._state()}
        if data is not None:
            payload["data"] = dict(data)
        if error_code is not None:
            payload["error_code"] = error_code
        if message is not None:
            payload["message"] = message
        return payload

    def _output(self, payload: Mapping[str, Any], *, returncode: int) -> dict[str, Any]:
        rendered = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        if len(rendered) > self.max_output_chars:
            # A large harness result is still a successful tool invocation.  Do
            # not turn it into an infrastructure error: the old fallback
            # discarded the candidate observations and made a debuggable test
            # look like a failed run.  Keep the response schema and compact
            # oversized leaves (especially runtime stream ``data`` strings),
            # while reporting enough provenance for the model to know what was
            # omitted.
            rendered = self._bounded_render(payload, original_chars=len(rendered))
        return {"output": rendered + "\n", "returncode": returncode, "exception_info": ""}

    @staticmethod
    def _preview_string(value: str, limit: int) -> tuple[str, bool]:
        if len(value) <= limit:
            return value, False
        if limit <= 32:
            return value[:limit], True
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
        marker = f"\n...[truncated; chars={len(value)}; sha256={digest}]...\n"
        if len(marker) >= limit:
            return value[:limit], True
        remaining = limit - len(marker)
        head = (remaining + 1) // 2
        tail = remaining - head
        return value[:head] + marker + (value[-tail:] if tail else ""), True

    def _compact_value(
        self,
        value: Any,
        *,
        string_limit: int,
        notices: list[dict[str, Any]],
        path: str,
        depth: int = 0,
    ) -> Any:
        """Return a JSON-safe bounded preview without changing scalar types."""

        if isinstance(value, str):
            preview, truncated = self._preview_string(value, string_limit)
            if truncated:
                notices.append(
                    {
                        "path": path or "$",
                        "type": "string",
                        "original_chars": len(value),
                        "preview_chars": len(preview),
                        "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                    }
                )
            return preview
        if isinstance(value, Mapping):
            # A pathological fixture-diff can contain thousands of entries.
            # Preserve the first bounded set and report omitted keys instead of
            # allowing the JSON envelope itself to exhaust the tool budget.
            result: dict[str, Any] = {}
            items = list(value.items())
            item_limit = 96 if depth < 3 else 32
            for index, (key, child) in enumerate(items):
                if index >= item_limit:
                    notices.append(
                        {
                            "path": path or "$",
                            "type": "mapping",
                            "omitted_items": len(items) - item_limit,
                        }
                    )
                    break
                child_path = f"{path}.{key}" if path else str(key)
                result[str(key)] = self._compact_value(
                    child,
                    string_limit=string_limit,
                    notices=notices,
                    path=child_path,
                    depth=depth + 1,
                )
            return result
        if isinstance(value, (list, tuple)):
            item_limit = 96 if depth < 3 else 32
            result = [
                self._compact_value(
                    child,
                    string_limit=string_limit,
                    notices=notices,
                    path=f"{path}[{index}]",
                    depth=depth + 1,
                )
                for index, child in enumerate(value[:item_limit])
            ]
            if len(value) > item_limit:
                notices.append(
                    {
                        "path": path or "$",
                        "type": "list",
                        "omitted_items": len(value) - item_limit,
                    }
                )
            return result
        return value

    def _bounded_render(self, payload: Mapping[str, Any], *, original_chars: int) -> str:
        """Render an oversized response while preserving successful semantics."""

        # Try progressively smaller previews.  The final fallback below is
        # intentionally tiny and therefore remains valid even for a very small
        # configured output limit.
        for string_limit in (4096, 2048, 1024, 512, 256, 128):
            notices: list[dict[str, Any]] = []
            compact: dict[str, Any] = dict(payload)
            if "data" in compact:
                compact["data"] = self._compact_value(
                    compact["data"],
                    string_limit=string_limit,
                    notices=notices,
                    path="data",
                )
            compact["output_truncated"] = {
                "original_chars": original_chars,
                "max_chars": self.max_output_chars,
                "preview": True,
                "omitted": notices[:32],
            }
            rendered = json.dumps(compact, ensure_ascii=False, sort_keys=True)
            if len(rendered) <= self.max_output_chars:
                return rendered

        # Keep the status, budget feedback, and a machine-readable indication
        # that data existed.  This path is only reachable for unusually large
        # key sets or an unusually small output limit.
        minimal: dict[str, Any] = {
            "ok": bool(payload.get("ok", False)),
            "output_truncated": {
                "original_chars": original_chars,
                "max_chars": self.max_output_chars,
                "preview": False,
            },
            "data": {"truncated": True},
        }
        for key in (
            "phase",
            "submission_revision",
            "candidate_budget",
            "candidate_budget_notice",
        ):
            if key in payload:
                minimal[key] = payload[key]
        rendered = json.dumps(minimal, ensure_ascii=False, sort_keys=True)
        if len(rendered) <= self.max_output_chars:
            return rendered
        return json.dumps(
            {"ok": bool(payload.get("ok", False)), "output_truncated": True},
            ensure_ascii=False,
            sort_keys=True,
        )

    def _success(self, tool: str, data: Mapping[str, Any]) -> dict[str, Any]:
        self._tool_successes[tool] += 1
        return self._output(self._payload(ok=True, data=data), returncode=0)

    def _error(self, tool: str, code: str, message: str) -> dict[str, Any]:
        self._tool_failures[tool] += 1
        return self._output(
            self._payload(ok=False, error_code=code, message=message),
            returncode=2,
        )

    @staticmethod
    def _budget_delta(
        before: Mapping[str, Any], after: Mapping[str, Any]
    ) -> int | None:
        used_before = before.get("used")
        used_after = after.get("used")
        if isinstance(used_before, int) and isinstance(used_after, int):
            return used_after - used_before
        return None

    def _record_source_result(self, value: Mapping[str, Any]) -> None:
        self._source_calls += 1
        self._source_bytes_returned += len(
            json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        )

    def _raise_submission_check_limit(self) -> None:
        self.runtime.stop_accepting()
        last_feedback = (
            dict(self._submission_checks[-1]["public_feedback"])
            if self._submission_checks
            else None
        )
        if last_feedback is not None:
            last_feedback["instruction"] = (
                "The submission-check safety ceiling is exhausted; stop."
            )
        terminal = {
            "accepted": False,
            "reason": "submission_check_limit_exhausted",
            "last_feedback": last_feedback,
            "tool_usage": self.tool_usage(),
            **self._state(),
        }
        raise Submitted(
            {
                "role": "exit",
                "content": json.dumps(
                    terminal,
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                "extra": {
                    "exit_status": "SubmissionCheckLimitExceeded",
                    "submission": "",
                },
            }
        )

    def _list_tests(self, path: str, max_entries: int) -> dict[str, Any]:
        normalized = _test_path(path)
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= 1_000:
            raise SubmissionStoreError("invalid_limit", "max_entries must be between 1 and 1000")
        snapshot = self.submission_store.list_files()
        prefix = "" if normalized == "." else normalized.rstrip("/") + "/"
        entries = [
            entry
            for entry in snapshot["entries"]
            if normalized == "."
            or entry["path"] == normalized
            or str(entry["path"]).startswith(prefix)
        ]
        shown = entries[:max_entries]
        return {
            "path": normalized,
            "entries": shown,
            "returned": len(shown),
            "total": len(entries),
            "truncated": len(shown) < len(entries),
            "revision": snapshot["revision"],
        }

    def execute(
        self, action: dict[str, Any], cwd: str = "", *, timeout: int | None = None
    ) -> dict[str, Any]:
        del cwd
        tool = action.get("tool", "")
        args = action.get("args", {})
        if not isinstance(tool, str) or tool not in TESTABILITY_TOOL_NAMES:
            return self._error(str(tool), "unknown_tool", "tool is not allowed")
        if not isinstance(args, dict):
            return self._error(tool, "invalid_arguments", "tool args must be an object")
        tool_limit = int(stage2_limits()["tool_timeout_seconds"])
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
            or timeout > tool_limit
        ):
            return self._error(
                tool,
                "invalid_timeout",
                f"tool timeout must be between 0 and {tool_limit} seconds",
            )
        if self._submitted:
            return self._error(tool, "submission_sealed", "the test submission is already sealed")
        try:
            if tool == "list_files":
                namespace = args["namespace"]
                path = args["path"]
                maximum = args.get("max_entries", 200)
                if namespace == "source":
                    data = self.source_view.list_files(path, max_entries=maximum)
                    self._record_source_result(data)
                elif namespace == "tests":
                    data = self._list_tests(path, maximum)
                else:
                    raise ValueError("namespace must be 'source' or 'tests'")
                return self._success(tool, data)

            if tool == "read_file":
                namespace = args["namespace"]
                path = args["path"]
                start_line = args.get("start_line", 1)
                max_lines = args.get("max_lines", 200)
                if namespace == "source":
                    data = self.source_view.read_file(
                        path, start_line=start_line, max_lines=max_lines
                    )
                    self._record_source_result(data)
                elif namespace == "tests":
                    data = self.submission_store.read_file(
                        path, start_line=start_line, max_lines=max_lines
                    )
                else:
                    raise ValueError("namespace must be 'source' or 'tests'")
                return self._success(tool, data)

            if tool == "search_source":
                data = self.source_view.search_source(
                    args["pattern"],
                    args["path"],
                    max_results=args.get("max_results", 50),
                    context_lines=args.get("context_lines", 2),
                )
                self._record_source_result(data)
                return self._success(tool, data)

            if tool == "edit_test_file":
                operation = args["operation"]
                if operation == "write":
                    if "content" not in args:
                        raise SubmissionStoreError(
                            "missing_content", "content is required for a write"
                        )
                    data = self.submission_store.write_file(
                        args["path"],
                        args["content"],
                        encoding=args.get("encoding", "utf-8"),
                        expected_sha256=args.get("expected_sha256"),
                    )
                elif operation == "delete":
                    if "content" in args:
                        raise SubmissionStoreError(
                            "unexpected_content", "content is not accepted for a delete"
                        )
                    data = self.submission_store.delete_file(
                        args["path"], expected_sha256=args.get("expected_sha256")
                    )
                else:
                    raise SubmissionStoreError("invalid_operation", "operation must be write or delete")
                return self._success(tool, data)

            if tool == "run_candidate":
                effective_budget = self._candidate_budget_status()
                if effective_budget.get("remaining") == 0:
                    return self._error(
                        tool,
                        "candidate_budget_exhausted",
                        "the currently available candidate-start budget is exhausted",
                    )
                if (
                    self.phase == "authoring"
                    and self.budget_mode == "exact_harness_reservation"
                ):
                    budget = effective_budget
                    remaining = budget.get("remaining")
                    if isinstance(remaining, int) and remaining <= self.required_harness_candidate_starts:
                        return self._error(
                            tool,
                            "candidate_budget_reserved",
                            "candidate starts are reserved for one complete run_harness; "
                            f"keep {self.required_harness_candidate_starts} starts available",
                        )
                data = self.runtime.run_candidate(
                    args=list(args["args"]),
                    stdin=str(args.get("stdin", "")),
                    stdin_encoding=str(args.get("stdin_encoding", "utf-8")),
                    stdin_mode=str(
                        args.get(
                            "stdin_mode", "pipe" if "stdin" in args else "null"
                        )
                    ),
                    cwd=str(args.get("cwd", ".")),
                    env=dict(args.get("env", {})),
                    timeout_seconds=float(args.get("timeout", 10.0)),
                    fixture=dict(args.get("fixture", {})),
                )
                data = dict(data)
                if "candidate_budget" in data:
                    data["candidate_budget"] = self._candidate_budget_status()
                return self._success(tool, data)

            if tool == "run_harness":
                budget_before = self._candidate_budget_status()
                remaining = budget_before.get("remaining")
                effective_harness_limit = self._effective_harness_run_limit()
                if (
                    effective_harness_limit is not None
                    and self._harness_attempts >= effective_harness_limit
                ):
                    return self._error(
                        tool,
                        "harness_run_budget_exhausted",
                        "the harness-run upper bound is exhausted",
                    )
                if (
                    (
                        self.budget_mode == "exact_harness_reservation"
                        or self.initial_candidate_start_limit is not None
                    )
                    and
                    isinstance(remaining, int)
                    and remaining < self.required_harness_candidate_starts
                ):
                    return self._error(
                        tool,
                        "insufficient_candidate_budget",
                        "run_harness requires "
                        f"{self.required_harness_candidate_starts} remaining candidate starts; "
                        f"only {remaining} remain; no harness was started",
                    )
                if (
                    self.budget_mode == "upper_bound"
                    and isinstance(remaining, int)
                    and remaining < 1
                ):
                    return self._error(
                        tool,
                        "candidate_budget_exhausted",
                        "no candidate starts remain for another diagnostic harness",
                    )
                self._harness_attempts += 1
                try:
                    data = self.runtime.run_harness(
                        self.submission_store,
                        expected_revision=args.get("expected_revision"),
                    )
                except Exception as exc:
                    # A harness can consume candidate starts before timing out
                    # or failing.  Preserve the post-attempt budget and a
                    # path-free error type in the next tool response so the
                    # model can make an informed submission decision.
                    budget_after = self._candidate_budget_status()
                    self._last_harness = {
                        "attempted": True,
                        "completed": False,
                        "error_type": type(exc).__name__,
                        "budget_before": budget_before,
                        "budget_after": budget_after,
                        "candidate_starts_consumed": self._budget_delta(
                            budget_before, budget_after
                        ),
                        "budget_complete": (
                            False
                            if self.budget_mode == "exact_harness_reservation"
                            else None
                        ),
                    }
                    raise
                self._harness_runs += 1
                data = dict(data)
                budget_after = self._candidate_budget_status()
                if "candidate_budget" in data:
                    data["candidate_budget"] = budget_after
                used_before = budget_before.get("used")
                used_after = budget_after.get("used")
                consumed = self._budget_delta(budget_before, budget_after)
                self._last_harness = {
                    "attempted": True,
                    "completed": True,
                    "revision": data.get("revision"),
                    "exit_code": data.get("exit_code"),
                    "result_available": data.get("result_available"),
                    "budget_before": budget_before,
                    "budget_after": budget_after,
                    "candidate_starts_consumed": consumed,
                    "budget_complete": (
                        consumed == self.required_harness_candidate_starts
                        if self.budget_mode == "exact_harness_reservation"
                        else None
                    ),
                    "within_upper_bound": (
                        consumed <= int(budget_before.get("remaining", 0))
                        if self.budget_mode == "upper_bound"
                        and isinstance(budget_before.get("remaining"), int)
                        else None
                    ),
                }
                return self._success(tool, data)

            if tool == "submit_tests":
                expected = args.get("expected_revision")
                if self.submission_admission is not None:
                    if self._submission_check_attempts >= int(
                        self.submission_check_limit or 0
                    ):
                        self._raise_submission_check_limit()
                    check_index = self._submission_check_attempts + 1
                    snapshot_root = (
                        self.submission_export.parent
                        / "submission_checks"
                        / f"s{check_index:03d}"
                        / "snapshot"
                    )
                    snapshot = self.submission_store.export_snapshot(
                        snapshot_root,
                        expected_revision=expected,
                    )
                    self._submission_check_attempts = check_index
                    admission_started = time.monotonic()
                    try:
                        admission = dict(
                            self.submission_admission(snapshot_root, snapshot)
                        )
                    except BaseException:
                        self._activate_continuation()
                        raise
                    finally:
                        self._admission_elapsed_seconds += (
                            time.monotonic() - admission_started
                        )
                    accepted = admission.get("accepted")
                    public_feedback = admission.get("public_feedback")
                    if not isinstance(accepted, bool) or not isinstance(
                        public_feedback, Mapping
                    ):
                        raise RuntimeError(
                            "submission admission returned an invalid result"
                        )
                    self._submission_checks.append(admission)
                    public_snapshot = {
                        key: value
                        for key, value in snapshot.items()
                        if key != "export_path"
                    }
                    if not accepted:
                        self._activate_continuation()
                        if check_index >= int(self.submission_check_limit or 0):
                            self._raise_submission_check_limit()
                        return self._success(
                            tool,
                            {
                                "accepted": False,
                                "check_index": check_index,
                                "snapshot": public_snapshot,
                                "feedback": dict(public_feedback),
                                "continue_authoring": True,
                            },
                        )

                seal = self.submission_store.seal(expected_revision=expected)
                exported = self.submission_store.export(self.submission_export)
                # ``SubmissionStore.export`` intentionally returns the resolved
                # host destination for trusted provenance.  The Submitted
                # message is model-visible and is commonly copied verbatim into
                # the trajectory, so expose only fields already authenticated by
                # the path-free seal.  Keep the complete export receipt solely
                # in host diagnostics.
                self._submission_export_metadata = dict(exported)
                public_export = {
                    key: exported[key]
                    for key in seal
                    if key in exported
                }
                self.runtime.stop_accepting()
                self._submitted = True
                self._tool_successes[tool] += 1
                submission = {
                    "seal": seal,
                    "export": public_export,
                    "tool_usage": self.tool_usage(),
                    **self._state(),
                }
                if self.submission_admission is not None:
                    submission["admission"] = {
                        "accepted": True,
                        "check_index": len(self._submission_checks),
                        "feedback": dict(
                            self._submission_checks[-1]["public_feedback"]
                        ),
                    }
                raise Submitted(
                    {
                        "role": "exit",
                        "content": json.dumps(submission, ensure_ascii=False, sort_keys=True),
                        "extra": {
                            "exit_status": "Submitted",
                            "submission": submission,
                        },
                    }
                )
        except Submitted:
            raise
        except HarnessExecutionError as exc:
            # The sandbox ran agent-authored code; this is a test outcome, not
            # an executor outage that should remove the attempt denominator.
            # The exception can contain canonical host paths or subprocess
            # details, so keep it in host diagnostics and expose only a stable
            # model-facing message.  ``last_harness`` above already carries
            # the path-free budget/attempt state.
            self._host_errors.append(
                {
                    "tool": tool,
                    "exception_type": type(exc).__name__,
                    "message": str(exc),
                    "category": "harness_failure",
                }
            )
            return self._error(
                tool,
                "harness_failed",
                "harness execution failed; inspect last_harness for attempt status",
            )
        except (SourceViewError, SubmissionStoreError) as exc:
            return self._error(tool, exc.code, str(exc))
        except (KeyError, TypeError, ValueError) as exc:
            return self._error(tool, "invalid_arguments", str(exc))
        except Exception as exc:
            # The model sees only a stable error.  The concrete exception may
            # contain canonical host paths or runtime implementation details,
            # so retain it exclusively for the host-side run metadata.
            self._host_errors.append(
                {
                    "tool": tool,
                    "exception_type": type(exc).__name__,
                    "message": str(exc),
                }
            )
            return self._error(
                tool,
                "runtime_error",
                "tool execution failed; details are available only in host metadata",
            )
        return self._error(tool, "unknown_tool", "tool is not allowed")

    def tool_usage(self) -> dict[str, Any]:
        return {
            "successes": dict(sorted(self._tool_successes.items())),
            "failures": dict(sorted(self._tool_failures.items())),
            "source_calls": self._source_calls,
            "source_bytes_returned": self._source_bytes_returned,
            "harness_runs": self._harness_runs,
            "harness_attempts": self._harness_attempts,
            "submitted": self._submitted,
            "submission_checks": len(self._submission_checks),
            "submission_check_attempts": self._submission_check_attempts,
            "admission_elapsed_seconds": round(
                self._admission_elapsed_seconds, 6
            ),
        }

    def host_diagnostics(self) -> dict[str, Any]:
        """Return diagnostics for persisted host metadata, never tool output."""

        result: dict[str, Any] = {
            "runtime_errors": [dict(value) for value in self._host_errors],
        }
        if self.submission_admission is not None:
            result["submission_check_attempts"] = self._submission_check_attempts
        if self._submission_export_metadata is not None:
            result["submission_export"] = dict(self._submission_export_metadata)
        if self._submission_checks:
            result["submission_checks"] = [
                dict(value) for value in self._submission_checks
            ]
        return result

    def get_template_vars(self, **kwargs: Any) -> dict[str, Any]:
        return {**self.config, **kwargs}

    def serialize(self) -> dict[str, Any]:
        return {
            "info": {
                "config": {
                    "environment": dict(self.config),
                    "environment_type": f"{type(self).__module__}.{type(self).__name__}",
                },
                "testability": {
                    "tool_usage": self.tool_usage(),
                    "runtime": dict(self.runtime.serialize()),
                },
            }
        }

    def close(self) -> None:
        self.source_view.close()
        self.submission_store.close()

    cleanup = close


__all__ = ["AttemptRuntimeProtocol", "TestabilityToolEnvironment"]
