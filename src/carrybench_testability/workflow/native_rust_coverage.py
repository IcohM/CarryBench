"""Fail-closed admission probe for native Rust source coverage.

Rust coverage can only be collected safely when ``llvm-profdata`` and
``llvm-cov`` belong to the active rustc sysroot and use the same LLVM major as
rustc.  This module verifies that condition inside an immutable task image
before Stage2 is started.  It neither copies nor writes a Stage1 workspace and
does not build an instrumented candidate.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from .coverage_errors import CoverageToolUnavailable


RUST_TOOLCHAIN_PROBE_SCHEMA = "pb-testability-rust-toolchain-probe-v1"
RUST_TOOLCHAIN_PAIR_SCHEMA = "pb-testability-rust-toolchain-pair-v1"
RUST_TOOL_REGISTRY_SCHEMA = "pb-testability-rust-tool-registry-v1"
RUST_COVERAGE_ADAPTER = "rust-llvm-cov-json-v1"
DEFAULT_RUST_TOOL_REGISTRY = (
    Path(__file__).resolve().parent
    / "runtime_assets"
    / "rust_toolchains.json"
)

_PINNED_IMAGE_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_RELEASE_RE = re.compile(r"(?m)^release:\s*(\S+)\s*$")
_HOST_RE = re.compile(r"(?m)^host:\s*(\S+)\s*$")
_RUSTC_LLVM_RE = re.compile(
    r"(?im)^LLVM version:\s*([0-9]+(?:\.[0-9]+){0,3})(?:\s.*)?$"
)
_LLVM_TOOL_RE = re.compile(
    r"(?i)\bLLVM\s+version\s*:?\s*([0-9]+(?:\.[0-9]+){0,3})\b"
)
_CARGO_RE = re.compile(r"(?m)^cargo\s+([0-9][^\s]*)")
_COMMIT_RE = re.compile(r"(?m)^commit-hash:\s*([0-9a-f]{40})\s*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_TOOL_OUTPUT_BYTES = 64 * 1024

RunCommand = Callable[
    [Sequence[str], float],
    subprocess.CompletedProcess[bytes],
]


class RustCoverageToolUnavailable(CoverageToolUnavailable):
    """A Rust admission failure with a stable machine-readable reason code."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.reason_code = reason_code


def _unavailable(reason_code: str, message: str) -> RustCoverageToolUnavailable:
    return RustCoverageToolUnavailable(reason_code, message)


def _default_run_command(
    argv: Sequence[str],
    timeout_seconds: float,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        list(argv),
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_seconds,
        check=False,
    )


def _decode_bounded_output(data: bytes, *, probe_name: str) -> str:
    if len(data) > _MAX_TOOL_OUTPUT_BYTES:
        raise _unavailable(
            "rust_probe_output_oversized",
            f"{probe_name} emitted more than {_MAX_TOOL_OUTPUT_BYTES} bytes",
        )
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _unavailable(
            "rust_probe_output_not_utf8",
            f"{probe_name} did not emit UTF-8 version information",
        ) from exc


def _parse_one_match(
    pattern: re.Pattern[str],
    text: str,
    *,
    reason_code: str,
    description: str,
) -> str:
    matches = {match.group(1) for match in pattern.finditer(text)}
    if len(matches) != 1:
        raise _unavailable(
            reason_code,
            f"could not determine one unambiguous {description}",
        )
    return next(iter(matches))


def parse_rustc_verbose_version(output: str) -> dict[str, Any]:
    """Parse ``rustc -vV`` without depending on line order."""

    release = _parse_one_match(
        _RELEASE_RE,
        output,
        reason_code="rust_probe_rustc_release_unparseable",
        description="rustc release",
    )
    host = _parse_one_match(
        _HOST_RE,
        output,
        reason_code="rust_probe_rustc_host_unparseable",
        description="rustc host",
    )
    llvm_version = _parse_one_match(
        _RUSTC_LLVM_RE,
        output,
        reason_code="rust_probe_rustc_llvm_unparseable",
        description="rustc LLVM version",
    )
    return {
        "release": release,
        "host": host,
        "llvm_version": llvm_version,
        "llvm_major": int(llvm_version.split(".", 1)[0]),
    }


def parse_rustc_fingerprint(output: str) -> dict[str, Any]:
    """Return the exact compiler identity used to select a tools image."""

    parsed = parse_rustc_verbose_version(output)
    commits = {match.group(1) for match in _COMMIT_RE.finditer(output)}
    if len(commits) != 1:
        raise _unavailable(
            "rust_probe_rustc_commit_unparseable",
            "could not determine one unambiguous rustc commit hash",
        )
    return {
        **parsed,
        "commit_hash": next(iter(commits)),
    }


def parse_llvm_tool_version(output: str, *, tool_name: str) -> dict[str, Any]:
    """Parse the stable LLVM version line emitted by either coverage tool."""

    version = _parse_one_match(
        _LLVM_TOOL_RE,
        output,
        reason_code=f"rust_probe_{tool_name.replace('-', '_')}_version_unparseable",
        description=f"{tool_name} LLVM version",
    )
    return {
        "version": version,
        "llvm_major": int(version.split(".", 1)[0]),
    }


def _parse_cargo_version(output: str) -> str:
    return _parse_one_match(
        _CARGO_RE,
        output,
        reason_code="rust_probe_cargo_version_unparseable",
        description="Cargo version",
    )


def _parse_absolute_path(output: str, *, name: str) -> PurePosixPath:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if len(lines) != 1 or len(lines[0].encode("utf-8")) > 4096:
        raise _unavailable(
            f"rust_probe_{name}_unparseable",
            f"rustc did not return one bounded {name} path",
        )
    value = lines[0]
    if "\x00" in value:
        raise _unavailable(
            f"rust_probe_{name}_unparseable",
            f"rustc returned an invalid {name} path",
        )
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts:
        raise _unavailable(
            f"rust_probe_{name}_unparseable",
            f"rustc returned a non-canonical {name} path",
        )
    return path


def _docker_probe_argv(
    *,
    docker_executable: str,
    task_image_id: str,
    command: Sequence[str],
) -> tuple[str, ...]:
    return (
        docker_executable,
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--pids-limit=32",
        "--memory=256m",
        "--cpus=0.25",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=16m",
        task_image_id,
        *command,
    )


def _run_probe(
    *,
    probe_name: str,
    command: Sequence[str],
    task_image_id: str,
    docker_executable: str,
    timeout_seconds: float,
    run_command: RunCommand,
) -> str:
    argv = _docker_probe_argv(
        docker_executable=docker_executable,
        task_image_id=task_image_id,
        command=command,
    )
    try:
        completed = run_command(argv, timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        raise _unavailable(
            "rust_probe_timeout",
            f"{probe_name} did not finish within the tool-probe deadline",
        ) from exc
    except FileNotFoundError as exc:
        raise _unavailable(
            "rust_probe_docker_unavailable",
            "the configured Docker executable is unavailable",
        ) from exc
    except OSError as exc:
        raise _unavailable(
            "rust_probe_container_start_failed",
            f"could not start the pinned task image while probing {probe_name}",
        ) from exc

    if completed.returncode != 0:
        if completed.returncode == 125:
            raise _unavailable(
                "rust_probe_container_start_failed",
                f"the pinned task image could not start while probing {probe_name}",
            )
        if probe_name in {"llvm-profdata", "llvm-cov"}:
            action = (
                f"install rustup component llvm-tools-preview for the active "
                f"rustc toolchain in the pinned task image ({probe_name} failed)"
            )
            code = "rust_probe_matched_llvm_tools_unavailable"
        else:
            action = f"provision a working {probe_name} in the pinned task image"
            code = f"rust_probe_{probe_name.replace('-', '_')}_unavailable"
        raise _unavailable(code, action)
    return _decode_bounded_output(completed.stdout, probe_name=probe_name)


def _inspect_image_id(
    image: str,
    *,
    docker_executable: str,
    timeout_seconds: float,
    run_command: RunCommand,
) -> str:
    try:
        completed = run_command(
            (
                docker_executable,
                "image",
                "inspect",
                "--format",
                "{{.Id}}",
                image,
            ),
            timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise _unavailable(
            "rust_probe_tools_image_unavailable",
            "the registered Rust tools image could not be inspected",
        ) from exc
    if completed.returncode != 0:
        raise _unavailable(
            "rust_probe_tools_image_unavailable",
            "the registered Rust tools image is unavailable",
        )
    value = _decode_bounded_output(
        completed.stdout,
        probe_name="rust-tools-image",
    ).strip().lower()
    if not _PINNED_IMAGE_RE.fullmatch(value):
        raise _unavailable(
            "rust_probe_tools_image_unpinned",
            "the Rust tools registry did not resolve to one immutable image ID",
        )
    return value


def _load_tool_registry(path: Path | str | None = None) -> dict[str, Any]:
    source = Path(path or DEFAULT_RUST_TOOL_REGISTRY).expanduser().resolve()
    try:
        value = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _unavailable(
            "rust_probe_tools_registry_invalid",
            "the Rust coverage tools registry is unavailable or malformed",
        ) from exc
    if (
        not isinstance(value, dict)
        or value.get("schema_version") != RUST_TOOL_REGISTRY_SCHEMA
        or not isinstance(value.get("toolchains"), list)
    ):
        raise _unavailable(
            "rust_probe_tools_registry_invalid",
            "the Rust coverage tools registry has an unsupported schema",
        )
    return value


def _task_compiler_probe(
    task_image_id: str,
    *,
    docker_executable: str,
    timeout_seconds: float,
    run_command: RunCommand,
) -> dict[str, Any]:
    output = _run_probe(
        probe_name="rustc",
        command=("rustc", "-vV"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=timeout_seconds,
        run_command=run_command,
    )
    path_output = _run_probe(
        probe_name="rustc-path",
        command=("/bin/sh", "-c", "command -v rustc"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=timeout_seconds,
        run_command=run_command,
    )
    rustc_path = _parse_absolute_path(path_output, name="rustc_path")
    return {
        **parse_rustc_fingerprint(output),
        "rustc_path": str(rustc_path),
    }


def resolve_rust_tools_image(
    task_image_id: str,
    *,
    docker_executable: str = "docker",
    timeout_seconds: float = 30.0,
    registry_path: Path | str | None = None,
    run_command: RunCommand | None = None,
) -> dict[str, Any]:
    """Resolve one pinned tools image from the task image's rustc identity."""

    if not _PINNED_IMAGE_RE.fullmatch(task_image_id):
        raise _unavailable(
            "rust_probe_unpinned_task_image",
            "Rust coverage requires an immutable sha256 task image ID",
        )
    runner = run_command or _default_run_command
    compiler = _task_compiler_probe(
        task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    registry = _load_tool_registry(registry_path)
    matches: list[dict[str, Any]] = []
    for raw in registry["toolchains"]:
        if not isinstance(raw, dict):
            continue
        required = {
            "release": compiler["release"],
            "commit_hash": compiler["commit_hash"],
            "host": compiler["host"],
            "llvm_version": compiler["llvm_version"],
        }
        if all(raw.get(key) == value for key, value in required.items()):
            matches.append(raw)
    if len(matches) != 1:
        raise _unavailable(
            "rust_probe_tools_registry_miss",
            "no unique pinned Rust coverage tools image matches the task rustc",
        )
    configured = matches[0].get("tools_image_id")
    if not isinstance(configured, str) or not _PINNED_IMAGE_RE.fullmatch(
        configured
    ):
        raise _unavailable(
            "rust_probe_tools_image_unpinned",
            "the matching Rust coverage tools entry lacks an immutable image ID",
        )
    image_id = _inspect_image_id(
        configured,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    if image_id != configured:
        raise _unavailable(
            "rust_probe_tools_image_identity_mismatch",
            "the Rust coverage tools image ID differs from its registry entry",
        )
    return {
        "task_compiler": compiler,
        "tools_image_id": image_id,
        "llvm_profdata_sha256": matches[0].get(
            "llvm_profdata_sha256"
        ),
        "llvm_cov_sha256": matches[0].get("llvm_cov_sha256"),
        "registry_sha256": hashlib.sha256(
            json.dumps(
                registry,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest(),
    }


def probe_rust_coverage_pair(
    task_image_id: str,
    *,
    docker_executable: str = "docker",
    timeout_seconds: float = 30.0,
    registry_path: Path | str | None = None,
    run_command: RunCommand | None = None,
) -> dict[str, Any]:
    """Validate a task compiler against its registered LLVM tools image."""

    runner = run_command or _default_run_command
    resolved = resolve_rust_tools_image(
        task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=timeout_seconds,
        registry_path=registry_path,
        run_command=runner,
    )
    tools = probe_rust_coverage_toolchain(
        str(resolved["tools_image_id"]),
        docker_executable=docker_executable,
        timeout_seconds=timeout_seconds,
        run_command=runner,
    )
    expected_profdata_hash = resolved.get("llvm_profdata_sha256")
    expected_cov_hash = resolved.get("llvm_cov_sha256")
    if (
        not isinstance(expected_profdata_hash, str)
        or not _SHA256_RE.fullmatch(expected_profdata_hash)
        or not isinstance(expected_cov_hash, str)
        or not _SHA256_RE.fullmatch(expected_cov_hash)
    ):
        raise _unavailable(
            "rust_probe_tools_registry_invalid",
            "the matching Rust tools entry lacks LLVM binary hashes",
        )
    hash_output = _run_probe(
        probe_name="llvm-tool-hashes",
        command=(
            "sha256sum",
            str(tools["llvm_profdata"]["path"]),
            str(tools["llvm_cov"]["path"]),
        ),
        task_image_id=str(resolved["tools_image_id"]),
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    observed: dict[str, str] = {}
    for line in hash_output.splitlines():
        parts = line.split()
        if len(parts) == 2 and _SHA256_RE.fullmatch(parts[0]):
            observed[parts[1]] = parts[0]
    profdata_path = str(tools["llvm_profdata"]["path"])
    cov_path = str(tools["llvm_cov"]["path"])
    if (
        observed.get(profdata_path) != expected_profdata_hash
        or observed.get(cov_path) != expected_cov_hash
    ):
        raise _unavailable(
            "rust_probe_tools_hash_mismatch",
            "Rust coverage LLVM tool hashes differ from the frozen registry",
        )
    tools = {
        **tools,
        "llvm_profdata": {
            **tools["llvm_profdata"],
            "sha256": expected_profdata_hash,
        },
        "llvm_cov": {
            **tools["llvm_cov"],
            "sha256": expected_cov_hash,
        },
    }
    task = resolved["task_compiler"]
    tool_rustc = tools["rustc"]
    for key in ("release", "host", "llvm_version", "llvm_major"):
        if task.get(key) != tool_rustc.get(key):
            raise _unavailable(
                "rust_probe_task_tools_mismatch",
                f"task rustc and Rust tools image differ in {key}",
            )
    return {
        "schema_version": RUST_TOOLCHAIN_PAIR_SCHEMA,
        "status": "available",
        "language": "rust",
        "adapter": RUST_COVERAGE_ADAPTER,
        "task_image_id": task_image_id,
        "tools_image_id": resolved["tools_image_id"],
        "task_compiler": task,
        "tools": tools,
        "registry_sha256": resolved["registry_sha256"],
        "compatibility": {
            "policy": "exact_release_host_llvm_and_registered_rustc_commit",
            "passed": True,
        },
    }


def probe_rust_coverage_toolchain(
    task_image_id: str,
    *,
    docker_executable: str = "docker",
    timeout_seconds: float = 30.0,
    run_command: RunCommand | None = None,
) -> dict[str, Any]:
    """Admit a rustc-matched LLVM coverage toolchain in a pinned image.

    The returned object is suitable for storing directly in a run manifest.
    Failures are non-scoreable infrastructure outcomes and are raised before
    any Stage2 model invocation.
    """

    if not isinstance(task_image_id, str) or not _PINNED_IMAGE_RE.fullmatch(
        task_image_id
    ):
        raise _unavailable(
            "rust_probe_unpinned_task_image",
            "Rust coverage requires an immutable sha256 task image ID",
        )
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or timeout_seconds <= 0
    ):
        raise ValueError("timeout_seconds must be positive")
    if not isinstance(docker_executable, str) or not docker_executable:
        raise ValueError("docker_executable must be non-empty")

    runner = run_command or _default_run_command
    rustc_output = _run_probe(
        probe_name="rustc",
        command=("rustc", "-vV"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    rustc = parse_rustc_verbose_version(rustc_output)

    cargo_output = _run_probe(
        probe_name="cargo",
        command=("cargo", "--version"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    cargo_version = _parse_cargo_version(cargo_output)

    sysroot_output = _run_probe(
        probe_name="rustc-sysroot",
        command=("rustc", "--print", "sysroot"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    sysroot = _parse_absolute_path(sysroot_output, name="sysroot")

    target_libdir_output = _run_probe(
        probe_name="rustc-target-libdir",
        command=("rustc", "--print", "target-libdir"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    target_libdir = _parse_absolute_path(
        target_libdir_output,
        name="target_libdir",
    )
    expected_target_libdir = (
        sysroot / "lib" / "rustlib" / str(rustc["host"]) / "lib"
    )
    if target_libdir != expected_target_libdir:
        raise _unavailable(
            "rust_probe_target_libdir_mismatch",
            "rustc target-libdir is not the active host directory under its sysroot",
        )

    tool_dir = target_libdir.parent / "bin"
    llvm_profdata_path = tool_dir / "llvm-profdata"
    llvm_cov_path = tool_dir / "llvm-cov"

    profdata_output = _run_probe(
        probe_name="llvm-profdata",
        command=(str(llvm_profdata_path), "--version"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    profdata = parse_llvm_tool_version(
        profdata_output,
        tool_name="llvm-profdata",
    )

    cov_output = _run_probe(
        probe_name="llvm-cov",
        command=(str(llvm_cov_path), "--version"),
        task_image_id=task_image_id,
        docker_executable=docker_executable,
        timeout_seconds=float(timeout_seconds),
        run_command=runner,
    )
    cov = parse_llvm_tool_version(cov_output, tool_name="llvm-cov")

    majors = {
        int(rustc["llvm_major"]),
        int(profdata["llvm_major"]),
        int(cov["llvm_major"]),
    }
    if len(majors) != 1:
        raise _unavailable(
            "rust_probe_llvm_major_mismatch",
            "rustc, llvm-profdata, and llvm-cov must use the same LLVM major",
        )

    llvm_major = next(iter(majors))
    return {
        "schema_version": RUST_TOOLCHAIN_PROBE_SCHEMA,
        "status": "available",
        "language": "rust",
        "adapter": RUST_COVERAGE_ADAPTER,
        "task_image_id": task_image_id,
        "rustc": rustc,
        "cargo": {
            "version": cargo_version,
        },
        "llvm_profdata": {
            "path": str(llvm_profdata_path),
            **profdata,
        },
        "llvm_cov": {
            "path": str(llvm_cov_path),
            **cov,
        },
        "compatibility": {
            "policy": "rustc_matched_sysroot_and_same_llvm_major",
            "llvm_major": llvm_major,
            "passed": True,
        },
    }


__all__ = [
    "DEFAULT_RUST_TOOL_REGISTRY",
    "RUST_COVERAGE_ADAPTER",
    "RUST_TOOLCHAIN_PAIR_SCHEMA",
    "RUST_TOOLCHAIN_PROBE_SCHEMA",
    "RUST_TOOL_REGISTRY_SCHEMA",
    "RustCoverageToolUnavailable",
    "parse_llvm_tool_version",
    "parse_rustc_fingerprint",
    "parse_rustc_verbose_version",
    "probe_rust_coverage_pair",
    "probe_rust_coverage_toolchain",
    "resolve_rust_tools_image",
]
