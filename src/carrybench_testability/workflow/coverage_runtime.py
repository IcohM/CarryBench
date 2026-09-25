"""Trusted execution and native collection for one coverage-only run.

Python, Go, and C share one sealed-harness executor and emit the same normalized
coverage artifact. Rust remains fail-closed until its matched LLVM builder is
available; missing language infrastructure never becomes a synthetic zero.
"""

from __future__ import annotations

import base64
import ast
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import tempfile
import tokenize
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Mapping

from .coverage_errors import (
    CoverageAgentInvalid,
    CoverageCollectorFailure,
    CoverageToolUnavailable,
)

if TYPE_CHECKING:
    from .attempt_runtime import AttemptRuntime
    from .stage1_reference import Stage1Reference


COVERAGE_EXECUTION_RECEIPT_SCHEMA = (
    "pb-testability-coverage-execution-receipt-v1"
)
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_TRACE_REPORT_BYTES = 8 * 1024 * 1024
MAX_TRACE_LINES_PER_FILE = 1_000_000
MAX_TRACE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_TRACE_REPORT_COUNT = 256
MAX_PYTHON_SOURCE_FILES = 20_000
MAX_PYTHON_SOURCE_ENTRIES = 100_000
MAX_PYTHON_COMPILE_SCRIPT_BYTES = 1_000_000
PYTHON_SOURCE_MANIFEST_SCHEMA = "pb-testability-python-source-manifest-v1"
PYTHON_PREFLIGHT_SCHEMA = "pb-testability-python-coverage-preflight-v2"
NATIVE_PREFLIGHT_SCHEMA = "pb-testability-native-coverage-preflight-v1"
_PYTHON_SHEBANG = re.compile(
    rb"^#![^\r\n]*\bpython(?:3(?:\.\d+)*)?\b",
    re.IGNORECASE,
)
_LITERAL_HEREDOC = re.compile(
    r"^(?P<prefix>.+?)\s+<<\s*'(?P<delimiter>[A-Za-z_][A-Za-z0-9_]*)'\s*$"
)
_ROOT_EXECUTABLE_TARGETS = frozenset(
    {
        "executable",
        "./executable",
        "$SCRIPT_DIR/executable",
        "${SCRIPT_DIR}/executable",
    }
)
_PYTHON_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        "target",
        "vendor",
        "third_party",
        "tests",
        "test",
        "fixtures",
        "fixture",
    }
)


class CoverageExecutionReceiptError(ValueError):
    """A coverage-only harness receipt is missing or malformed."""


def _integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise CoverageExecutionReceiptError(
            f"{label} must be an integer greater than or equal to {minimum}"
        )
    return value


@dataclass(frozen=True)
class CoverageLogDigest:
    size_bytes: int
    retained_bytes: int
    sha256: str
    truncated: bool

    @classmethod
    def from_mapping(
        cls, value: Any, *, label: str
    ) -> "CoverageLogDigest":
        if not isinstance(value, Mapping):
            raise CoverageExecutionReceiptError(f"{label} must be an object")
        expected = {"size_bytes", "retained_bytes", "sha256", "truncated"}
        if set(value) != expected:
            raise CoverageExecutionReceiptError(
                f"{label} fields must be exactly {sorted(expected)}"
            )
        size_bytes = _integer(value["size_bytes"], f"{label}.size_bytes")
        retained_bytes = _integer(
            value["retained_bytes"], f"{label}.retained_bytes"
        )
        if retained_bytes > size_bytes:
            raise CoverageExecutionReceiptError(
                f"{label}.retained_bytes exceeds size_bytes"
            )
        digest = value["sha256"]
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise CoverageExecutionReceiptError(
                f"{label}.sha256 must be a lowercase SHA-256 digest"
            )
        truncated = value["truncated"]
        if not isinstance(truncated, bool):
            raise CoverageExecutionReceiptError(
                f"{label}.truncated must be a boolean"
            )
        if truncated != (retained_bytes < size_bytes):
            raise CoverageExecutionReceiptError(
                f"{label}.truncated disagrees with retained_bytes"
            )
        return cls(
            size_bytes=size_bytes,
            retained_bytes=retained_bytes,
            sha256=digest,
            truncated=truncated,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "size_bytes": self.size_bytes,
            "retained_bytes": self.retained_bytes,
            "sha256": self.sha256,
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class CoverageExecutionReceipt:
    harness_exit_code: int
    stdout: CoverageLogDigest
    stderr: CoverageLogDigest

    @classmethod
    def from_bytes(cls, data: bytes) -> "CoverageExecutionReceipt":
        try:
            value = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CoverageExecutionReceiptError(
                "coverage execution receipt is not valid UTF-8 JSON"
            ) from exc
        if not isinstance(value, Mapping):
            raise CoverageExecutionReceiptError(
                "coverage execution receipt must be an object"
            )
        expected = {
            "schema_version",
            "harness_exit_code",
            "stdout",
            "stderr",
        }
        if set(value) != expected:
            raise CoverageExecutionReceiptError(
                f"coverage execution receipt fields must be exactly {sorted(expected)}"
            )
        if value["schema_version"] != COVERAGE_EXECUTION_RECEIPT_SCHEMA:
            raise CoverageExecutionReceiptError(
                "coverage execution receipt schema_version mismatch"
            )
        return cls(
            harness_exit_code=_integer(
                value["harness_exit_code"],
                "harness_exit_code",
                minimum=-(2**31),
            ),
            stdout=CoverageLogDigest.from_mapping(
                value["stdout"], label="stdout"
            ),
            stderr=CoverageLogDigest.from_mapping(
                value["stderr"], label="stderr"
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": COVERAGE_EXECUTION_RECEIPT_SCHEMA,
            "harness_exit_code": self.harness_exit_code,
            "stdout": self.stdout.to_dict(),
            "stderr": self.stderr.to_dict(),
        }


def _runtime_stream_bytes(value: Any) -> bytes:
    if not isinstance(value, Mapping):
        raise CoverageExecutionReceiptError(
            "runtime coverage result stream must be an object"
        )
    if set(value) != {"encoding", "data", "truncated"}:
        raise CoverageExecutionReceiptError(
            "runtime coverage result stream fields are invalid"
        )
    if value["truncated"] is not False:
        raise CoverageExecutionReceiptError(
            "runtime coverage result stream must not be truncated"
        )
    encoding = value.get("encoding")
    data = value.get("data")
    if not isinstance(data, str):
        raise CoverageExecutionReceiptError(
            "runtime coverage result stream data must be a string"
        )
    if encoding == "utf-8":
        return data.encode("utf-8")
    if encoding == "base64":
        try:
            return base64.b64decode(data, validate=True)
        except ValueError as exc:
            raise CoverageExecutionReceiptError(
                "runtime coverage result stream is invalid base64"
            ) from exc
    raise CoverageExecutionReceiptError(
        "runtime coverage result stream encoding is unsupported"
    )


def parse_runtime_coverage_receipt(
    runtime_result: Mapping[str, Any],
) -> CoverageExecutionReceipt:
    """Validate the trusted runner result and decode its coverage receipt."""

    if runtime_result.get("exit_code") != 0:
        raise CoverageExecutionReceiptError(
            "trusted coverage runner did not exit successfully"
        )
    if runtime_result.get("result_available") is not True:
        raise CoverageExecutionReceiptError(
            "trusted coverage runner did not emit a receipt"
        )
    return CoverageExecutionReceipt.from_bytes(
        _runtime_stream_bytes(runtime_result.get("result"))
    )


def run_sealed_coverage_harness(
    runtime: "AttemptRuntime",
    seal_dir: Path | str,
    *,
    seal_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one sealed harness and attach its validated execution receipt."""

    if getattr(runtime, "harness_mode", None) != "coverage":
        raise CoverageExecutionReceiptError(
            "AttemptRuntime must use harness_mode='coverage'"
        )
    runtime_result = dict(
        runtime.run_sealed_harness(
            seal_dir,
            seal_metadata=seal_metadata,
        )
    )
    receipt = parse_runtime_coverage_receipt(runtime_result)
    runtime_result["coverage_execution_receipt"] = receipt.to_dict()
    return runtime_result


def _raise_zero_start(runtime_result: Mapping[str, Any]) -> None:
    """Classify a sealed harness that produced no accepted candidate starts."""

    log = runtime_result.get("log")
    log_data = (
        log.get("data")
        if isinstance(log, Mapping)
        and log.get("encoding") == "utf-8"
        and isinstance(log.get("data"), str)
        else ""
    )
    log_tail = log_data[-2048:].strip()
    if "PB_EXEC_METER_UNAVAILABLE:" in log_tail:
        raise CoverageCollectorFailure(
            "coverage execution broker was unavailable before the "
            f"first candidate start: {log_tail}"
        )
    receipt = runtime_result.get("coverage_execution_receipt")
    harness_exit_code = (
        receipt.get("harness_exit_code")
        if isinstance(receipt, Mapping)
        else None
    )
    if harness_exit_code not in (None, 0):
        detail = f"; harness log tail: {log_tail}" if log_tail else ""
        raise CoverageAgentInvalid(
            "submitted harness exited "
            f"{harness_exit_code} before starting the Stage1 candidate"
            f"{detail}"
        )
    raise CoverageAgentInvalid(
        "submitted harness completed without starting the Stage1 candidate"
    )


def execute_instrumented_harness(
    *,
    stage1_reference: "Stage1Reference",
    stage1_id: str,
    task_image_id: str,
    sealed_harness: Path | str,
    seal_metadata: Mapping[str, Any],
    runtime_root: Path | str,
    instrumented_candidate: Path | str,
    instrumented_executable_sha256: str,
    coverage_output_dir: Path | str,
    trusted_candidate_env: Mapping[str, str],
    candidate_limit: int,
    coverage_support_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Execute one instrumented candidate behind the shared trusted broker."""

    from .attempt_runtime import AttemptRuntime

    runtime = AttemptRuntime(
        stage1_reference=stage1_reference,
        stage1_id=stage1_id,
        task_image_id=task_image_id,
        support_bundle=Path(__file__).resolve().parents[1]
        / "tasks"
        / "coverage_only",
        support_files=(),
        result_file=".pb_coverage_execution_receipt.json",
        candidate_limit=candidate_limit,
        attempt_dir=Path(runtime_root) / "attempt-runtime",
        phase="measurement",
        harness_mode="coverage",
        instrumented_candidate=instrumented_candidate,
        instrumented_executable_sha256=instrumented_executable_sha256,
        coverage_output_dir=coverage_output_dir,
        coverage_support_dir=coverage_support_dir,
        trusted_candidate_env=trusted_candidate_env,
    )
    runtime_result: dict[str, Any] | None = None
    ledger_sha256: str | None = None
    candidate_event_summary: tuple[str, ...] = ()
    try:
        runtime.__enter__()
        try:
            runtime_result = run_sealed_coverage_harness(
                runtime,
                sealed_harness,
                seal_metadata=seal_metadata,
            )
            runtime.stop_accepting()
            ledger_path = runtime.ledger_path
            if not ledger_path.is_file() or ledger_path.is_symlink():
                raise CoverageCollectorFailure(
                    "coverage runtime did not produce a trusted execution ledger"
                )
            ledger_bytes = ledger_path.read_bytes()
            ledger_sha256 = hashlib.sha256(ledger_bytes).hexdigest()
            try:
                ledger_value = json.loads(ledger_bytes)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CoverageCollectorFailure(
                    "coverage execution ledger is not valid JSON"
                ) from exc
            if not isinstance(ledger_value, Mapping):
                raise CoverageCollectorFailure(
                    "coverage execution ledger is invalid"
                )
            accepted = ledger_value.get("accepted")
            if (
                isinstance(accepted, bool)
                or not isinstance(accepted, int)
                or accepted < 0
            ):
                raise CoverageCollectorFailure(
                    "coverage execution ledger count is invalid"
                )
            if accepted == 0:
                _raise_zero_start(runtime_result)
            events = ledger_value.get("events")
            if isinstance(events, list):
                candidate_event_summary = tuple(
                    f"{event.get('status', 'unknown')}:{event.get('returncode', 'unknown')}"
                    for event in events[:candidate_limit]
                    if isinstance(event, Mapping)
                    and event.get("accepted") is True
                )
        finally:
            cleanup = runtime.close()
            if cleanup.get("status") != "completed":
                errors = cleanup.get("errors")
                detail = (
                    "; ".join(str(item) for item in errors[:8])
                    if isinstance(errors, list)
                    else "unknown cleanup error"
                )
                raise CoverageCollectorFailure(
                    f"coverage runtime cleanup was incomplete: {detail}"
                )
    except (CoverageCollectorFailure, CoverageAgentInvalid):
        raise
    except (CoverageExecutionReceiptError, OSError, RuntimeError) as exc:
        raise CoverageCollectorFailure(
            "coverage runtime execution failed: "
            f"{type(exc).__name__}: {str(exc)[:2048]}"
        ) from exc
    if runtime_result is None or ledger_sha256 is None:
        raise CoverageCollectorFailure(
            "coverage runtime completed without trusted execution metadata"
        )
    return {
        "runtime_result": runtime_result,
        "ledger_sha256": ledger_sha256,
        "candidate_event_summary": candidate_event_summary,
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _remove_coverage_runtime_tree(root: Path) -> None:
    """Remove one evaluator-owned tree and fail if any residue survives."""

    if not root.exists():
        return
    for directory, dirnames, filenames in os.walk(
        root, topdown=False, followlinks=False
    ):
        parent = Path(directory)
        for name in filenames:
            path = parent / name
            try:
                if not path.is_symlink():
                    path.chmod(0o600)
            except OSError:
                pass
        for name in dirnames:
            path = parent / name
            try:
                if not path.is_symlink():
                    path.chmod(0o700)
            except OSError:
                pass
        try:
            parent.chmod(0o700)
        except OSError:
            pass
    try:
        shutil.rmtree(root)
    except OSError as exc:
        raise CoverageCollectorFailure(
            f"coverage runtime cleanup failed: {type(exc).__name__}"
        ) from exc
    if root.exists():
        raise CoverageCollectorFailure(
            "coverage runtime cleanup left persistent residue"
        )


def _classify_python_bytes(data: bytes, *, filename: str) -> bool:
    """Return whether ``data`` is syntactically valid Python source."""

    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        source = data.decode(encoding)
        compile(source, filename, "exec")
    except (SyntaxError, UnicodeDecodeError, LookupError):
        return False
    return True


def _recover_literal_compiled_executable(
    workspace: Path,
    *,
    executable_sha256: str | None,
) -> bytes | None:
    """Recover an execute-only launcher from a literal ``compile.sh`` heredoc.

    The compile script is never executed.  Only a single-quoted heredoc written
    directly to the root executable is eligible, and the recovered bytes must
    match the already-frozen executable identity.
    """

    if executable_sha256 is None or not SHA256.fullmatch(executable_sha256):
        return None
    compile_script = workspace / "compile.sh"
    try:
        info = compile_script.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_size > MAX_PYTHON_COMPILE_SCRIPT_BYTES
        ):
            return None
        lines = compile_script.read_bytes().splitlines(keepends=True)
    except OSError:
        return None

    recovered: list[bytes] = []
    for index, raw_line in enumerate(lines):
        try:
            line = raw_line.rstrip(b"\r\n").decode("utf-8")
        except UnicodeDecodeError:
            continue
        match = _LITERAL_HEREDOC.fullmatch(line)
        if match is None:
            continue
        try:
            prefix = shlex.split(match.group("prefix"), comments=False, posix=True)
        except ValueError:
            continue
        if (
            len(prefix) != 3
            or prefix[0] != "cat"
            or prefix[1] != ">"
            or prefix[2] not in _ROOT_EXECUTABLE_TARGETS
        ):
            continue
        delimiter = match.group("delimiter").encode("ascii")
        body: list[bytes] = []
        for candidate in lines[index + 1 :]:
            if candidate.rstrip(b"\r\n") == delimiter:
                value = b"".join(body)
                if hashlib.sha256(value).hexdigest() == executable_sha256:
                    recovered.append(value)
                break
            body.append(candidate)
    if len(recovered) != 1:
        return None
    return recovered[0]


def _read_python_entrypoint(
    executable: Path,
    workspace: Path,
    *,
    executable_sha256: str | None,
) -> bytes | None:
    try:
        return executable.read_bytes()
    except OSError:
        return _recover_literal_compiled_executable(
            workspace,
            executable_sha256=executable_sha256,
        )


def _classify_python_source(
    path: Path,
    *,
    source: bytes | None = None,
) -> bool | None:
    """Classify an executable as Python, or return ``None`` if unavailable."""

    data = source
    if data is None:
        try:
            data = path.read_bytes()
        except OSError:
            return None
    return _classify_python_bytes(data, filename=str(path))


def _has_unambiguous_local_python_import(
    executable: Path,
    workspace: Path,
    source_files: tuple[str, ...],
    *,
    source: bytes | None = None,
) -> bool:
    """Recognize a generated Python launcher that imports workspace code.

    A root ``executable`` is often generated by ``compile.sh`` and imports a
    module from ``src/``.  The launcher itself is production code, but an
    arbitrary generated script must not silently become part of the
    denominator.  Requiring exactly one workspace source target for at least
    one non-stdlib import keeps that distinction explicit.
    """

    try:
        if source is None:
            source_text = executable.read_text(encoding="utf-8")
        else:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
            source_text = source.decode(encoding)
        tree = ast.parse(source_text, filename=str(executable))
    except (OSError, UnicodeDecodeError, LookupError, SyntaxError):
        return False

    candidates: dict[str, list[str]] = {}
    for relative in source_files:
        path = PurePosixPath(relative)
        if path.name == "__init__.py":
            module = path.parent.name
        elif path.suffix == ".py":
            module = path.stem
        else:
            continue
        candidates.setdefault(module, []).append(relative)

    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[-1] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[-1])
    return any(len(candidates.get(module, ())) == 1 for module in imported)


def _unique_shebang_copy(
    entrypoint: bytes | None,
    workspace: Path,
    source_files: tuple[str, ...],
    *,
    executable_sha256: str | None,
) -> str | None:
    """Match ``shebang + source`` to exactly one production Python file."""

    if (
        entrypoint is None
        or executable_sha256 is None
        or hashlib.sha256(entrypoint).hexdigest() != executable_sha256
    ):
        return None
    newline = entrypoint.find(b"\n")
    if newline < 0 or _PYTHON_SHEBANG.search(entrypoint[:newline]) is None:
        return None
    body = entrypoint[newline + 1 :]
    matches: list[str] = []
    for relative in source_files:
        try:
            if (workspace / relative).read_bytes() == body:
                matches.append(relative)
        except OSError:
            return None
    return matches[0] if len(matches) == 1 else None


def _python_source_manifest(
    workspace: Path,
    *,
    executable: Path,
    executable_sha256: str | None = None,
    blocked_mount_paths: tuple[tuple[str, str], ...] = (),
) -> tuple[str, ...]:
    """Freeze the production Python files used for the coverage denominator.

    ``trace`` reports only files that executed.  The evaluator therefore
    creates a bounded allowlist before the run so untouched production files
    still contribute eligible lines while tests, VCS metadata, and fixtures do
    not silently enter the denominator.
    """

    blocked = {
        str(relative).replace("\\", "/").strip("/")
        for relative, _kind in blocked_mount_paths
    }
    files: list[str] = []
    stack = [workspace]
    visited_entries = 0
    while stack:
        current = stack.pop()
        try:
            entries = sorted(
                current.iterdir(),
                key=lambda item: item.name.encode("utf-8", errors="surrogateescape"),
                reverse=True,
            )
        except OSError as exc:
            raise CoverageExecutionReceiptError(
                "cannot enumerate Python production source"
            ) from exc
        for path in entries:
            visited_entries += 1
            if visited_entries > MAX_PYTHON_SOURCE_ENTRIES:
                raise CoverageExecutionReceiptError(
                    "Python production source tree is too large to enumerate"
                )
            try:
                info = path.lstat()
            except OSError as exc:
                raise CoverageExecutionReceiptError(
                    "cannot stat Python production source"
                ) from exc
            relative = path.relative_to(workspace).as_posix()
            if any(
                relative == item or relative.startswith(item + "/")
                for item in blocked
                if item
            ):
                continue
            if stat.S_ISLNK(info.st_mode):
                # Do not follow source symlinks into an uncommitted denominator.
                continue
            if stat.S_ISDIR(info.st_mode):
                if path.name in _PYTHON_EXCLUDED_DIRS:
                    continue
                stack.append(path)
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if path.suffix.lower() in {".py", ".pyw"}:
                files.append(relative)
    executable_relative = executable.relative_to(workspace).as_posix()
    if executable_relative != "executable":
        raise CoverageExecutionReceiptError(
            "Stage1 Python executable must be the root-level executable"
        )
    if executable_sha256 is not None and not re.fullmatch(
        r"[0-9a-f]{64}", executable_sha256
    ):
        raise CoverageExecutionReceiptError(
            "Python executable identity hash is invalid"
        )
    source_hashes = {
        relative: _sha256_file(workspace / relative) for relative in files
    }
    duplicates = sorted(
        relative
        for relative, digest in source_hashes.items()
        if executable_sha256 is not None and digest == executable_sha256
    )
    source_files = tuple(files)
    entrypoint = _read_python_entrypoint(
        executable,
        workspace,
        executable_sha256=executable_sha256,
    )
    executable_kind = _classify_python_source(
        executable,
        source=entrypoint,
    )
    if executable_kind is True and not duplicates:
        shebang_copy = _unique_shebang_copy(
            entrypoint,
            workspace,
            source_files,
            executable_sha256=executable_sha256,
        )
        if shebang_copy is not None:
            duplicates.append(shebang_copy)
    if executable_kind is None and not duplicates:
        raise CoverageExecutionReceiptError(
            "execute-only Python entrypoint cannot be attributed to a source file"
        )
    if (
        executable_kind is True
        and files
        and not duplicates
        and not _has_unambiguous_local_python_import(
            executable,
            workspace,
            source_files,
            source=entrypoint,
        )
    ):
        raise CoverageExecutionReceiptError(
            "generated Python executable has no unambiguous source mapping"
        )
    if executable_kind is True or duplicates:
        # A common compile.sh copies main.py byte-for-byte to `executable`.
        # Count that source once under the runtime filename that trace sees.
        if duplicates:
            files.remove(duplicates[0])
        files.append("executable")
    files = sorted(set(files))
    if not files or len(files) > MAX_PYTHON_SOURCE_FILES:
        raise CoverageExecutionReceiptError(
            "Python production source manifest is empty or too large"
        )
    return tuple(files)


def _python_manifest_sha256(files: tuple[str, ...]) -> str:
    rendered = json.dumps(list(files), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest()


def preflight_stage1_coverage(
    *,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    language: str,
    task_image_id: str | None = None,
    tool_probe: Mapping[str, Any] | None = None,
    blocked_mount_paths: tuple[tuple[str, str], ...] = (),
) -> dict[str, Any]:
    """Prove that the active adapter can construct a stable denominator."""

    if language == "go":
        from .attempt_runtime import PROJECT_RUNTIME_PARENT
        from .coverage_protocol import canonical_json_sha256
        from .native_go_coverage import build_go_coverage_candidate
        from .resource_pool import GLOBAL_RESOURCE_POOL

        if task_image_id is None:
            raise CoverageToolUnavailable(
                "Go coverage preflight requires the pinned task image"
            )
        PROJECT_RUNTIME_PARENT.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch = Path(
            tempfile.mkdtemp(
                prefix="pbts-go-preflight-",
                dir=PROJECT_RUNTIME_PARENT,
            )
        )
        try:
            with GLOBAL_RESOURCE_POOL.attempt_slot():
                with build_go_coverage_candidate(
                    canonical_stage1_path=canonical_stage1_path,
                    task_image_id=task_image_id,
                    expected_stage1_identity=canonical_stage1_identity,
                    runtime_parent=scratch,
                ) as build:
                    return {
                        "schema_version": NATIVE_PREFLIGHT_SCHEMA,
                        "status": "passed",
                        "language": language,
                        "source_file_count": len(build.source_files),
                        "source_manifest_sha256": build.source_manifest_sha256,
                        "instrumented_executable_sha256": (
                            build.instrumented_executable_sha256
                        ),
                        "build_receipt_sha256": canonical_json_sha256(
                            build.build_receipt
                        ),
                    }
        except CoverageToolUnavailable:
            raise
        except CoverageCollectorFailure as exc:
            raise CoverageToolUnavailable(
                f"Stage1 Go coverage build is unsupported: {exc}"
            ) from exc
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    if language == "c":
        from .attempt_runtime import PROJECT_RUNTIME_PARENT
        from .coverage_protocol import canonical_json_sha256
        from .native_c_coverage import (
            CNativeCoverageError,
            prepare_c_coverage_build,
        )
        from .resource_pool import GLOBAL_RESOURCE_POOL

        if task_image_id is None:
            raise CoverageToolUnavailable(
                "C coverage preflight requires the pinned task image"
            )
        PROJECT_RUNTIME_PARENT.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch = Path(
            tempfile.mkdtemp(
                prefix="pbts-c-preflight-",
                dir=PROJECT_RUNTIME_PARENT,
            )
        )
        try:
            with GLOBAL_RESOURCE_POOL.attempt_slot():
                with prepare_c_coverage_build(
                    canonical_stage1_path,
                    task_image_id,
                    scratch_parent=scratch,
                ) as build:
                    executable_sha256 = _sha256_file(
                        build.instrumented_executable
                    )
                    return {
                        "schema_version": NATIVE_PREFLIGHT_SCHEMA,
                        "status": "passed",
                        "language": language,
                        "source_file_count": len(build.source_manifest),
                        "source_manifest_sha256": build.source_manifest_sha256,
                        "instrumented_executable_sha256": executable_sha256,
                        "build_receipt_sha256": canonical_json_sha256(
                            build.build_receipt
                        ),
                    }
        except CNativeCoverageError as exc:
            raise CoverageToolUnavailable(
                f"Stage1 C coverage build is unsupported ({exc.code}): {exc}"
            ) from exc
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    if language == "rust":
        from .attempt_runtime import PROJECT_RUNTIME_PARENT
        from .coverage_protocol import canonical_json_sha256
        from .native_rust_runtime import (
            RustNativeCoverageError,
            prepare_rust_coverage_build,
        )
        from .resource_pool import GLOBAL_RESOURCE_POOL

        if task_image_id is None:
            raise CoverageToolUnavailable(
                "Rust coverage preflight requires the pinned task image"
            )
        if not isinstance(tool_probe, Mapping):
            raise CoverageToolUnavailable(
                "Rust coverage preflight requires a frozen tools probe"
            )
        PROJECT_RUNTIME_PARENT.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch = Path(
            tempfile.mkdtemp(
                prefix="pbts-rust-preflight-",
                dir=PROJECT_RUNTIME_PARENT,
            )
        )
        try:
            with GLOBAL_RESOURCE_POOL.attempt_slot():
                with prepare_rust_coverage_build(
                    canonical_stage1_path,
                    task_image_id,
                    tool_probe=tool_probe,
                    scratch_parent=scratch,
                ) as build:
                    return {
                        "schema_version": NATIVE_PREFLIGHT_SCHEMA,
                        "status": "passed",
                        "language": language,
                        "source_file_count": len(build.source_manifest),
                        "source_manifest_sha256": (
                            build.source_manifest_sha256
                        ),
                        "instrumented_executable_sha256": (
                            build.instrumented_executable_sha256
                        ),
                        "build_receipt_sha256": canonical_json_sha256(
                            build.build_receipt
                        ),
                        "tools_image_id": build.tools_image_id,
                    }
        except RustNativeCoverageError as exc:
            raise CoverageToolUnavailable(
                f"Stage1 Rust coverage build is unsupported "
                f"({exc.code}): {exc}"
            ) from exc
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    if language != "python":
        raise CoverageToolUnavailable(
            f"no enabled trusted coverage preflight for {language}"
        )
    root = Path(canonical_stage1_path).expanduser().resolve()
    try:
        files = _python_source_manifest(
            root,
            executable=root / "executable",
            executable_sha256=str(
                canonical_stage1_identity.get("executable_sha256", "")
            ),
            blocked_mount_paths=blocked_mount_paths,
        )
    except CoverageExecutionReceiptError as exc:
        raise CoverageToolUnavailable(
            f"Stage1 Python coverage denominator is unsupported: {exc}"
        ) from exc
    return {
        "schema_version": PYTHON_PREFLIGHT_SCHEMA,
        "status": "passed",
        "language": language,
        "source_file_count": len(files),
        "source_manifest_sha256": _python_manifest_sha256(files),
    }


def _python_trace_wrapper(
    root: Path,
    *,
    source_files: tuple[str, ...],
) -> tuple[Path, Path, str]:
    """Create evaluator-owned wrapper/support files in a disposable root."""

    support = root / "support"
    support.mkdir(mode=0o755)
    source = (
        Path(__file__).resolve().parents[0]
        / "runtime_assets"
        / "python_trace_runner.py"
    )
    # Python imports this evaluator-owned module before running either a Python
    # executable or a Python child selected by a shell launcher.
    destination = support / "sitecustomize.py"
    shutil.copy2(source, destination)
    destination.chmod(0o555)
    manifest = support / "python_files.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": PYTHON_SOURCE_MANIFEST_SCHEMA,
                "files": list(source_files),
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    manifest.chmod(0o444)
    support.chmod(0o555)
    wrapper = root / "instrumented-python"
    wrapper.write_text(
        "#!/bin/sh\n"
        "PYTHONPATH=/pb_coverage_support${PYTHONPATH:+:$PYTHONPATH}\n"
        "export PYTHONPATH\n"
        "exec /workspace/.pb_original_executable \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o555)
    return wrapper, support, _python_manifest_sha256(source_files)


def _trace_line_set(value: Any, *, label: str) -> set[int]:
    if not isinstance(value, list):
        raise CoverageExecutionReceiptError(f"{label} must be an array")
    if len(value) > MAX_TRACE_LINES_PER_FILE:
        raise CoverageExecutionReceiptError(f"{label} exceeds the line limit")
    if any(
        isinstance(line, bool) or not isinstance(line, int) or line < 1
        for line in value
    ):
        raise CoverageExecutionReceiptError(
            f"{label} contains an invalid source line"
        )
    return set(value)


def _trace_source_name(value: Any) -> str:
    if not isinstance(value, str):
        raise CoverageExecutionReceiptError("Python trace filename is invalid")
    path = PurePosixPath(value)
    if (
        not value
        or path.is_absolute()
        or path == PurePosixPath(".")
        or path.as_posix() != value
        or ".." in path.parts
        or "\\" in value
        or "\x00" in value
    ):
        raise CoverageExecutionReceiptError("Python trace filename is unsafe")
    return value


def _merge_python_trace_reports(
    output: Path,
    *,
    max_reports: int,
    expected_manifest_sha256: str,
    expected_source_files: tuple[str, ...],
) -> dict[str, Any]:
    files: dict[str, dict[str, set[int]]] = {
        filename: {"eligible_lines": set(), "covered_lines": set()}
        for filename in expected_source_files
    }
    raw_root = output / "raw"
    try:
        raw_info = raw_root.lstat()
    except OSError as exc:
        raise CoverageExecutionReceiptError(
            "instrumented Python candidate did not produce a trace directory"
        ) from exc
    if stat.S_ISLNK(raw_info.st_mode) or not stat.S_ISDIR(raw_info.st_mode):
        raise CoverageExecutionReceiptError(
            "instrumented Python trace directory is unsafe"
        )
    entries = sorted(raw_root.iterdir(), key=lambda item: item.name)
    reports: list[Path] = []
    for path in entries:
        try:
            info = path.lstat()
        except OSError as exc:
            raise CoverageExecutionReceiptError(
                "instrumented Python trace directory changed during collection"
            ) from exc
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or not re.fullmatch(r"trace-[0-9]+\.json", path.name)
        ):
            raise CoverageExecutionReceiptError(
                "instrumented Python trace directory contains an unsafe or unexpected entry"
            )
        reports.append(path)
    if not reports:
        raise CoverageExecutionReceiptError(
            "instrumented Python candidate did not produce a trace report"
        )
    if len(reports) > max_reports:
        raise CoverageExecutionReceiptError(
            "instrumented Python candidate produced too many trace reports"
        )
    total_bytes = 0
    expected_files = set(expected_source_files)
    for path in reports:
        try:
            info = path.lstat()
        except OSError as exc:
            raise CoverageExecutionReceiptError(
                "instrumented Python trace report is unavailable"
            ) from exc
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or info.st_size > MAX_TRACE_REPORT_BYTES
        ):
            raise CoverageExecutionReceiptError(
                "instrumented Python trace report is unsafe"
            )
        total_bytes += int(info.st_size)
        if total_bytes > MAX_TRACE_TOTAL_BYTES:
            raise CoverageExecutionReceiptError(
                "instrumented Python trace reports exceed the total size bound"
            )
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CoverageExecutionReceiptError(
                "instrumented Python trace report is unreadable"
            ) from exc
        if not isinstance(value, Mapping) or value.get("format") != "pb-python-trace-v1":
            raise CoverageExecutionReceiptError("unsupported Python trace report")
        if value.get("source_manifest_sha256") != expected_manifest_sha256:
            raise CoverageExecutionReceiptError(
                "Python trace report source manifest does not match the frozen denominator"
            )
        raw_files = value.get("files")
        if not isinstance(raw_files, Mapping):
            raise CoverageExecutionReceiptError("Python trace report lacks files")
        for filename, raw in raw_files.items():
            if not isinstance(raw, Mapping):
                raise CoverageExecutionReceiptError("Python trace file entry is invalid")
            source_name = _trace_source_name(filename)
            if source_name == ".pb_original_executable":
                source_name = "executable"
            if source_name not in expected_files:
                raise CoverageExecutionReceiptError(
                    "Python trace report contains a file outside the frozen denominator"
                )
            eligible = _trace_line_set(
                raw.get("eligible_lines"),
                label=f"{source_name}.eligible_lines",
            )
            covered = _trace_line_set(
                raw.get("covered_lines"),
                label=f"{source_name}.covered_lines",
            )
            if not covered <= eligible:
                raise CoverageExecutionReceiptError(
                    "Python trace covered line is outside eligible lines"
                )
            entry = files.setdefault(
                source_name,
                {"eligible_lines": set(), "covered_lines": set()},
            )
            entry["eligible_lines"].update(eligible)
            entry["covered_lines"].update(covered)
    return {
        "format": "pb-python-trace-v1",
        "files": {
            filename: {
                "eligible_lines": sorted(values["eligible_lines"]),
                "covered_lines": sorted(
                    values["covered_lines"] & values["eligible_lines"]
                ),
            }
            for filename, values in sorted(files.items())
        },
    }


def _execution_metadata(
    execution: Mapping[str, Any],
    *,
    collector_plan: Mapping[str, Any],
    task_image_id: str,
    task_image_tag: str | None,
) -> dict[str, Any]:
    from .coverage_protocol import canonical_json_sha256

    runtime_result = execution.get("runtime_result")
    if not isinstance(runtime_result, Mapping):
        raise CoverageCollectorFailure(
            "coverage execution metadata is missing its runtime result"
        )
    receipt = runtime_result.get("coverage_execution_receipt")
    ledger_sha256 = execution.get("ledger_sha256")
    if not isinstance(receipt, Mapping) or not isinstance(ledger_sha256, str):
        raise CoverageCollectorFailure(
            "coverage execution metadata is incomplete"
        )
    candidate_budget = runtime_result.get("candidate_budget")
    candidate_starts = (
        candidate_budget.get("used")
        if isinstance(candidate_budget, Mapping)
        else None
    )
    stdout = receipt.get("stdout")
    stderr = receipt.get("stderr")
    return {
        "collector_plan_sha256": canonical_json_sha256(collector_plan),
        "task_image_id": task_image_id,
        "task_image_tag": task_image_tag,
        "candidate_starts": candidate_starts,
        "execution_summary": {
            "harness_runs": 1,
            "candidate_starts": candidate_starts,
            "harness_wall_seconds": runtime_result.get("elapsed_seconds"),
            "harness_exit_code": receipt.get("harness_exit_code"),
            "stdout_bytes": (
                stdout.get("size_bytes") if isinstance(stdout, Mapping) else None
            ),
            "stderr_bytes": (
                stderr.get("size_bytes") if isinstance(stderr, Mapping) else None
            ),
        },
        "harness_receipt_sha256": canonical_json_sha256(receipt),
        "execution_ledger_sha256": ledger_sha256,
    }


def _measure_go_sealed_harness(
    *,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    sealed_harness: Path | str,
    seal_metadata: Mapping[str, Any],
    task_image_id: str,
    task_image_tag: str | None,
    collector_plan: Mapping[str, Any],
    measurement_policy: Mapping[str, Any],
    workload_sha256: str,
    attempt_dir: Path | str,
) -> Mapping[str, Any]:
    from .native_go_coverage import (
        build_go_coverage_candidate,
        finalize_go_coverage,
    )
    from .stage1_reference import Stage1Reference, docker_executable_sha256

    root = Path(attempt_dir).expanduser().resolve() / "coverage-runtime"
    if root.exists():
        raise CoverageCollectorFailure("coverage runtime directory already exists")
    root.mkdir(parents=True, mode=0o700)
    reference: Stage1Reference | None = None
    try:
        output = root / "output"
        output.mkdir(mode=0o777)
        output.chmod(0o777)
        reference = Stage1Reference(
            Path(canonical_stage1_path),
            executable_sha256_provider=lambda: docker_executable_sha256(
                Path(canonical_stage1_path), task_image_id
            ),
        )
        if reference.identity.to_dict() != dict(canonical_stage1_identity):
            raise CoverageCollectorFailure(
                "Stage1 identity changed before coverage run"
            )
        candidate_limit = int(
            measurement_policy["candidate_start_policy"]["limit"]
        )
        with build_go_coverage_candidate(
            canonical_stage1_path=canonical_stage1_path,
            task_image_id=task_image_id,
            expected_stage1_identity=canonical_stage1_identity,
            runtime_parent=root / "native-build",
        ) as build:
            execution = execute_instrumented_harness(
                stage1_reference=reference,
                stage1_id=str(
                    canonical_stage1_identity.get("tree_sha256", "")
                )[:64],
                task_image_id=task_image_id,
                sealed_harness=sealed_harness,
                seal_metadata=seal_metadata,
                runtime_root=root,
                instrumented_candidate=build.instrumented_executable,
                instrumented_executable_sha256=(
                    build.instrumented_executable_sha256
                ),
                coverage_output_dir=output,
                trusted_candidate_env=build.trusted_candidate_env,
                candidate_limit=candidate_limit,
            )
            artifact = finalize_go_coverage(
                build=build,
                raw_covdata_dir=output,
                workload_sha256=workload_sha256,
            )
            metadata = artifact.get("metadata")
            if not isinstance(metadata, Mapping):
                raise CoverageCollectorFailure(
                    "Go coverage artifact metadata is invalid"
                )
            artifact["metadata"] = {
                **dict(metadata),
                **_execution_metadata(
                    execution,
                    collector_plan=collector_plan,
                    task_image_id=task_image_id,
                    task_image_tag=task_image_tag,
                ),
            }
            reference.verify_identity(full_tree=True)
            return artifact
    except (CoverageToolUnavailable, CoverageAgentInvalid, CoverageCollectorFailure):
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise CoverageCollectorFailure(
            "Go coverage measurement failed: "
            f"{type(exc).__name__}: {str(exc)[:2048]}"
        ) from exc
    finally:
        if reference is not None:
            reference.close()
        _remove_coverage_runtime_tree(root)


def _measure_c_sealed_harness(
    *,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    sealed_harness: Path | str,
    seal_metadata: Mapping[str, Any],
    task_image_id: str,
    task_image_tag: str | None,
    collector_plan: Mapping[str, Any],
    measurement_policy: Mapping[str, Any],
    workload_sha256: str,
    attempt_dir: Path | str,
) -> Mapping[str, Any]:
    from .coverage_protocol import canonical_json_sha256
    from .native_c_coverage import (
        CNativeCoverageError,
        finalize_c_coverage,
        prepare_c_coverage_build,
    )
    from .stage1_reference import Stage1Reference, docker_executable_sha256

    root = Path(attempt_dir).expanduser().resolve() / "coverage-runtime"
    if root.exists():
        raise CoverageCollectorFailure("coverage runtime directory already exists")
    root.mkdir(parents=True, mode=0o700)
    reference: Stage1Reference | None = None
    try:
        reference = Stage1Reference(
            Path(canonical_stage1_path),
            executable_sha256_provider=lambda: docker_executable_sha256(
                Path(canonical_stage1_path), task_image_id
            ),
        )
        if reference.identity.to_dict() != dict(canonical_stage1_identity):
            raise CoverageCollectorFailure(
                "Stage1 identity changed before coverage run"
            )
        candidate_limit = int(
            measurement_policy["candidate_start_policy"]["limit"]
        )
        with prepare_c_coverage_build(
            canonical_stage1_path,
            task_image_id,
            scratch_parent=root / "native-build",
        ) as build:
            reference.verify_identity(full_tree=True)
            instrumented_sha256 = _sha256_file(
                build.instrumented_executable
            )
            execution = execute_instrumented_harness(
                stage1_reference=reference,
                stage1_id=str(
                    canonical_stage1_identity.get("tree_sha256", "")
                )[:64],
                task_image_id=task_image_id,
                sealed_harness=sealed_harness,
                seal_metadata=seal_metadata,
                runtime_root=root,
                instrumented_candidate=build.instrumented_executable,
                instrumented_executable_sha256=instrumented_sha256,
                coverage_output_dir=build.raw_profile_dir,
                trusted_candidate_env=build.candidate_env,
                candidate_limit=candidate_limit,
            )
            artifact = finalize_c_coverage(
                build,
                workload_sha256=workload_sha256,
            )
            metadata = artifact.get("metadata")
            if not isinstance(metadata, Mapping):
                raise CoverageCollectorFailure(
                    "C coverage artifact metadata is invalid"
                )
            artifact["metadata"] = {
                **dict(metadata),
                "instrumented_artifact_sha256": instrumented_sha256,
                "build_receipt_sha256": canonical_json_sha256(
                    build.build_receipt
                ),
                **_execution_metadata(
                    execution,
                    collector_plan=collector_plan,
                    task_image_id=task_image_id,
                    task_image_tag=task_image_tag,
                ),
            }
            reference.verify_identity(full_tree=True)
            return artifact
    except (CoverageToolUnavailable, CoverageAgentInvalid, CoverageCollectorFailure):
        raise
    except CNativeCoverageError as exc:
        raise CoverageCollectorFailure(
            f"C coverage measurement failed ({exc.code}): {exc}"
        ) from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise CoverageCollectorFailure(
            "C coverage measurement failed: "
            f"{type(exc).__name__}: {str(exc)[:2048]}"
        ) from exc
    finally:
        if reference is not None:
            reference.close()
        _remove_coverage_runtime_tree(root)


def _measure_rust_sealed_harness(
    *,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    sealed_harness: Path | str,
    seal_metadata: Mapping[str, Any],
    task_image_id: str,
    task_image_tag: str | None,
    collector_plan: Mapping[str, Any],
    tool_probe: Mapping[str, Any],
    measurement_policy: Mapping[str, Any],
    workload_sha256: str,
    attempt_dir: Path | str,
) -> Mapping[str, Any]:
    from .native_rust_runtime import (
        RustNativeCoverageError,
        finalize_rust_coverage,
        prepare_rust_coverage_build,
    )
    from .stage1_reference import Stage1Reference, docker_executable_sha256

    root = Path(attempt_dir).expanduser().resolve() / "coverage-runtime"
    if root.exists():
        raise CoverageCollectorFailure(
            "coverage runtime directory already exists"
        )
    root.mkdir(parents=True, mode=0o700)
    reference: Stage1Reference | None = None
    try:
        output = root / "output"
        output.mkdir(mode=0o777)
        output.chmod(0o777)
        reference = Stage1Reference(
            Path(canonical_stage1_path),
            executable_sha256_provider=lambda: docker_executable_sha256(
                Path(canonical_stage1_path), task_image_id
            ),
        )
        if reference.identity.to_dict() != dict(canonical_stage1_identity):
            raise CoverageCollectorFailure(
                "Stage1 identity changed before coverage run"
            )
        candidate_limit = int(
            measurement_policy["candidate_start_policy"]["limit"]
        )
        with prepare_rust_coverage_build(
            canonical_stage1_path,
            task_image_id,
            tool_probe=tool_probe,
            scratch_parent=root / "native-build",
        ) as build:
            execution = execute_instrumented_harness(
                stage1_reference=reference,
                stage1_id=str(
                    canonical_stage1_identity.get("tree_sha256", "")
                )[:64],
                task_image_id=task_image_id,
                sealed_harness=sealed_harness,
                seal_metadata=seal_metadata,
                runtime_root=root,
                instrumented_candidate=build.instrumented_executable,
                instrumented_executable_sha256=(
                    build.instrumented_executable_sha256
                ),
                coverage_output_dir=output,
                trusted_candidate_env=build.trusted_candidate_env,
                candidate_limit=candidate_limit,
            )
            artifact = finalize_rust_coverage(
                build=build,
                raw_profile_dir=output,
                workload_sha256=workload_sha256,
            )
            metadata = artifact.get("metadata")
            if not isinstance(metadata, Mapping):
                raise CoverageCollectorFailure(
                    "Rust coverage artifact metadata is invalid"
                )
            artifact["metadata"] = {
                **dict(metadata),
                **_execution_metadata(
                    execution,
                    collector_plan=collector_plan,
                    task_image_id=task_image_id,
                    task_image_tag=task_image_tag,
                ),
            }
            reference.verify_identity(full_tree=True)
            return artifact
    except (
        CoverageToolUnavailable,
        CoverageAgentInvalid,
        CoverageCollectorFailure,
    ):
        raise
    except RustNativeCoverageError as exc:
        raise CoverageCollectorFailure(
            f"Rust coverage measurement failed ({exc.code}): {exc}"
        ) from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise CoverageCollectorFailure(
            "Rust coverage measurement failed: "
            f"{type(exc).__name__}: {str(exc)[:2048]}"
        ) from exc
    finally:
        if reference is not None:
            reference.close()
        _remove_coverage_runtime_tree(root)


def measure_sealed_harness(
    *,
    canonical_stage1_path: Path | str,
    canonical_stage1_identity: Mapping[str, Any],
    sealed_harness: Path | str,
    seal_metadata: Mapping[str, Any],
    task_image_id: str,
    task_image_tag: str | None,
    language: str,
    adapter: str,
    collector_plan: Mapping[str, Any],
    tool_probe: Mapping[str, Any] | None = None,
    measurement_policy: Mapping[str, Any],
    workload_sha256: str,
    attempt_dir: Path | str,
) -> Mapping[str, Any]:
    """Run one sealed harness and collect its language-native coverage."""

    from .coverage_adapters import (
        CoverageParseError,
        build_coverage_artifact,
        parse_python_trace_json,
    )
    from .stage1_reference import Stage1Reference, docker_executable_sha256
    if not isinstance(seal_metadata, Mapping):
        raise CoverageCollectorFailure("sealed harness metadata is missing")
    if not isinstance(measurement_policy, Mapping):
        raise CoverageCollectorFailure("measurement policy is missing")
    if language == "go":
        if adapter != "go-coverdata-v1":
            raise CoverageToolUnavailable(
                f"no trusted builder is installed for {language}/{adapter}"
            )
        from .resource_pool import GLOBAL_RESOURCE_POOL

        with GLOBAL_RESOURCE_POOL.attempt_slot():
            return _measure_go_sealed_harness(
                canonical_stage1_path=canonical_stage1_path,
                canonical_stage1_identity=canonical_stage1_identity,
                sealed_harness=sealed_harness,
                seal_metadata=seal_metadata,
                task_image_id=task_image_id,
                task_image_tag=task_image_tag,
                collector_plan=collector_plan,
                measurement_policy=measurement_policy,
                workload_sha256=workload_sha256,
                attempt_dir=attempt_dir,
            )
    if language == "c":
        if adapter != "c-gcov-json-v1":
            raise CoverageToolUnavailable(
                f"no trusted builder is installed for {language}/{adapter}"
            )
        from .resource_pool import GLOBAL_RESOURCE_POOL

        with GLOBAL_RESOURCE_POOL.attempt_slot():
            return _measure_c_sealed_harness(
                canonical_stage1_path=canonical_stage1_path,
                canonical_stage1_identity=canonical_stage1_identity,
                sealed_harness=sealed_harness,
                seal_metadata=seal_metadata,
                task_image_id=task_image_id,
                task_image_tag=task_image_tag,
                collector_plan=collector_plan,
                measurement_policy=measurement_policy,
                workload_sha256=workload_sha256,
                attempt_dir=attempt_dir,
            )
    if language == "rust":
        if adapter != "rust-llvm-cov-json-v1":
            raise CoverageToolUnavailable(
                f"no trusted builder is installed for {language}/{adapter}"
            )
        if not isinstance(tool_probe, Mapping):
            raise CoverageToolUnavailable(
                "Rust measurement requires its frozen tools probe"
            )
        from .resource_pool import GLOBAL_RESOURCE_POOL

        with GLOBAL_RESOURCE_POOL.attempt_slot():
            return _measure_rust_sealed_harness(
                canonical_stage1_path=canonical_stage1_path,
                canonical_stage1_identity=canonical_stage1_identity,
                sealed_harness=sealed_harness,
                seal_metadata=seal_metadata,
                task_image_id=task_image_id,
                task_image_tag=task_image_tag,
                collector_plan=collector_plan,
                tool_probe=tool_probe,
                measurement_policy=measurement_policy,
                workload_sha256=workload_sha256,
                attempt_dir=attempt_dir,
            )
    if language != "python" or adapter != "python-stdlib-trace-v1":
        raise CoverageToolUnavailable(
            f"no trusted builder is installed for {language}/{adapter}"
        )
    root = Path(attempt_dir).expanduser().resolve() / "coverage-runtime"
    if root.exists():
        raise CoverageCollectorFailure("coverage runtime directory already exists")
    root.mkdir(parents=True, mode=0o700)
    reference: Stage1Reference | None = None
    try:
        output = root / "output"
        output.mkdir(mode=0o777)
        output.chmod(0o777)
        reference = Stage1Reference(
            Path(canonical_stage1_path),
            executable_sha256_provider=lambda: docker_executable_sha256(
                Path(canonical_stage1_path), task_image_id
            ),
        )
        if reference.identity.to_dict() != dict(canonical_stage1_identity):
            raise CoverageCollectorFailure("Stage1 identity changed before coverage run")
        try:
            source_files = _python_source_manifest(
                reference.canonical_path,
                executable=reference.canonical_path / "executable",
                executable_sha256=str(
                    canonical_stage1_identity.get("executable_sha256", "")
                ),
                blocked_mount_paths=reference.blocked_mount_paths,
            )
            wrapper, support, source_manifest_sha256 = _python_trace_wrapper(
                root,
                source_files=source_files,
            )
        except (CoverageExecutionReceiptError, OSError, ValueError, shutil.Error) as exc:
            raise CoverageCollectorFailure(
                f"Python source manifest preparation failed: {type(exc).__name__}"
            ) from exc
        instrumented_artifact_sha256 = _sha256_file(wrapper)
        candidate_limit = int(
            measurement_policy["candidate_start_policy"]["limit"]
        )
        execution = execute_instrumented_harness(
            stage1_reference=reference,
            stage1_id=str(canonical_stage1_identity.get("tree_sha256", ""))[:64],
            task_image_id=task_image_id,
            sealed_harness=sealed_harness,
            seal_metadata=seal_metadata,
            runtime_root=root,
            instrumented_candidate=wrapper,
            instrumented_executable_sha256=instrumented_artifact_sha256,
            coverage_output_dir=output,
            coverage_support_dir=support,
            trusted_candidate_env={
                "PB_COVERAGE_OUTPUT_ROOT": "/pb_coverage",
            },
            candidate_limit=candidate_limit,
        )
        runtime_result = execution["runtime_result"]
        candidate_event_summary = execution["candidate_event_summary"]
        try:
            merged = _merge_python_trace_reports(
                output,
                max_reports=min(candidate_limit, MAX_TRACE_REPORT_COUNT),
                expected_manifest_sha256=source_manifest_sha256,
                expected_source_files=source_files,
            )
        except CoverageExecutionReceiptError as exc:
            detail = str(exc)
            if candidate_event_summary:
                detail += "; candidate events=" + ",".join(candidate_event_summary)
            if isinstance(runtime_result, Mapping):
                runtime_log = runtime_result.get("log")
                if (
                    isinstance(runtime_log, Mapping)
                    and runtime_log.get("encoding") == "utf-8"
                    and isinstance(runtime_log.get("data"), str)
                    and runtime_log["data"]
                ):
                    detail += "; harness log=" + runtime_log["data"][-2048:]
            raise CoverageCollectorFailure(detail) from exc
        try:
            artifact = parse_python_trace_json(merged)
            denominator_source_files = sorted(
                str(filename)
                for filename, entry in merged.get("files", {}).items()
                if isinstance(entry, Mapping)
                and isinstance(entry.get("eligible_lines"), list)
                and entry["eligible_lines"]
            )
            coverage_artifact = build_coverage_artifact(
                language=language,
                adapter=adapter,
                tool="python trace",
                dimensions=artifact,
                workload_sha256=workload_sha256,
                source_scope={
                    "kind": "instrumented_build_target_production_source",
                    "selection_rule": "python_workspace_source_manifest",
                    "trace_report_count": len(list(output.glob("raw/trace-*.json"))),
                    "source_manifest_sha256": source_manifest_sha256,
                    "eligible_source_files": list(source_files),
                    "denominator_source_files": denominator_source_files,
                },
                metadata={
                    "collector": "python_trace_executor_v1",
                    "instrumented_artifact_sha256": instrumented_artifact_sha256,
                    **_execution_metadata(
                        execution,
                        collector_plan=collector_plan,
                        task_image_id=task_image_id,
                        task_image_tag=task_image_tag,
                    ),
                },
            )
            reference.verify_identity(full_tree=True)
            return coverage_artifact
        except CoverageParseError as exc:
            raise CoverageCollectorFailure(
                f"Python coverage report is invalid: {exc}"
            ) from exc
    finally:
        if reference is not None:
            reference.close()
        _remove_coverage_runtime_tree(root)


__all__ = [
    "COVERAGE_EXECUTION_RECEIPT_SCHEMA",
    "CoverageAgentInvalid",
    "CoverageExecutionReceipt",
    "CoverageExecutionReceiptError",
    "CoverageLogDigest",
    "preflight_stage1_coverage",
    "parse_runtime_coverage_receipt",
    "measure_sealed_harness",
    "run_sealed_coverage_harness",
]
