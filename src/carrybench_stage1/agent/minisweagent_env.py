# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the license found in the
# LICENSE file in the root directory of this source tree.

from __future__ import annotations

import logging
import os
import selectors
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Literal

from minisweagent.environments.docker import DockerEnvironment, DockerEnvironmentConfig

from carrybench_stage1.container import container_oom_killed
from carrybench_stage1.exceptions import EvalStepError


DEFAULT_MAX_STAGE2_ARTIFACT_MEMBERS = 8_192
DEFAULT_MAX_STAGE2_ARTIFACT_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_STAGE2_ARCHIVE_BYTES = 192 * 1024 * 1024
MAX_STAGE2_ARCHIVE_STDERR_BYTES = 64 * 1024


class Stage2ArtifactContractError(RuntimeError):
    """The agent-controlled Stage2 deliverables cannot be safely exported."""


class ProgramBenchDockerEnvironmentConfig(DockerEnvironmentConfig):
    artifact_mode: Literal["design_bundle", "workspace"] = "workspace"
    artifact_out: str
    preload_dir: str = ""
    container_workspace: str = "/workspace"
    export_on_cleanup: bool = True
    remove_executable: bool = False
    reset_workspace: bool = False
    readonly_preload: bool = False
    writable_paths: list[str] = []
    max_command_output_bytes: int = 0
    max_artifact_members: int = DEFAULT_MAX_STAGE2_ARTIFACT_MEMBERS
    max_artifact_bytes: int = DEFAULT_MAX_STAGE2_ARTIFACT_BYTES
    max_artifact_archive_bytes: int = DEFAULT_MAX_STAGE2_ARCHIVE_BYTES


class ProgramBenchDockerEnvironment(DockerEnvironment):
    def __init__(
        self,
        *,
        config_class: type = ProgramBenchDockerEnvironmentConfig,
        logger: logging.Logger | None = None,
        **kwargs,
    ):
        self._artifacts_exported = False
        super().__init__(config_class=config_class, logger=logger, **kwargs)

    @property
    def config(self) -> ProgramBenchDockerEnvironmentConfig:
        return self._config

    @config.setter
    def config(self, value: ProgramBenchDockerEnvironmentConfig) -> None:
        self._config = value

    def _start_container(self):
        if self.config.readonly_preload:
            preload_dir = Path(self.config.preload_dir)
            if not preload_dir.is_dir():
                raise FileNotFoundError(
                    f"Readonly preload directory does not exist: {preload_dir}"
                )
            if self.config.reset_workspace or self.config.remove_executable:
                raise ValueError(
                    "readonly preload cannot reset the workspace or remove its executable"
                )
            self._validated_writable_paths()
        super()._start_container()
        if self.config.readonly_preload:
            self._initialize_writable_paths()
            self._verify_archive_tool()
            return
        if self.config.reset_workspace:
            self._reset_workspace()
        elif self.config.remove_executable:
            self._remove_executable()
        if self.config.preload_dir:
            self._copy_preload_dir(Path(self.config.preload_dir))

    def _validated_writable_paths(self) -> list[str]:
        result: list[str] = []
        for value in self.config.writable_paths:
            path = PurePosixPath(value)
            if (
                not value
                or not path.parts
                or path.is_absolute()
                or ".." in path.parts
                or path.as_posix() != value
            ):
                raise ValueError(f"Unsafe writable workspace path: {value!r}")
            result.append(value)
        if len(result) != len(set(result)):
            raise ValueError("Writable workspace paths must be unique")
        return result

    def _initialize_writable_paths(self) -> None:
        assert self.container_id, "Container not started"
        for relative in self._validated_writable_paths():
            if relative == "stage2_tests":
                target = "/workspace/stage2_tests"
                script = 'mkdir -p -- "$1"'
            else:
                target = f"/stage2_output/{relative}"
                script = 'mkdir -p -- "$(dirname -- "$1")" && : > "$1"'
            subprocess.run(
                [
                    self.config.executable,
                    "exec",
                    self.container_id,
                    "sh",
                    "-c",
                    script,
                    "stage2-output-init",
                    target,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=self.config.timeout,
            )

    def _archive_command(self, output: str) -> list[str]:
        assert self.container_id, "Container not started"
        command = [self.config.executable, "exec", self.container_id, "tar", "-cf", output]
        for relative in self._validated_writable_paths():
            source_root = "/workspace" if relative == "stage2_tests" else "/stage2_output"
            command.extend(["-C", source_root, f"./{relative}"])
        return command

    def _verify_archive_tool(self) -> None:
        """Fail before model execution if the image cannot export this layout."""

        result = subprocess.run(
            self._archive_command("/dev/null"),
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(
                "Stage2 image cannot archive writable outputs: "
                + result.stderr.strip()
            )

    def _remove_executable(self) -> None:
        assert self.container_id, "Container not started"
        subprocess.run(
            [
                self.config.executable,
                "exec",
                self.container_id,
                "bash",
                "-lc",
                f"rm -f {self.config.container_workspace}/executable",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )

    def _reset_workspace(self) -> None:
        assert self.container_id, "Container not started"
        subprocess.run(
            [
                self.config.executable,
                "exec",
                self.container_id,
                "bash",
                "-lc",
                f"find {self.config.container_workspace} -mindepth 1 -maxdepth 1 -exec rm -rf -- {{}} +",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )

    def _copy_preload_dir(self, preload_dir: Path) -> None:
        if not preload_dir.exists():
            raise FileNotFoundError(f"Preload directory does not exist: {preload_dir}")
        assert self.container_id, "Container not started"

        subprocess.run(
            [
                self.config.executable,
                "exec",
                self.container_id,
                "mkdir",
                "-p",
                self.config.container_workspace,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )
        subprocess.run(
            [
                self.config.executable,
                "cp",
                f"{preload_dir}/.",
                f"{self.container_id}:{self.config.container_workspace}",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )

    def execute(self, action: dict, cwd: str = "", *, timeout: int | None = None) -> dict:
        if getattr(self.config, "readonly_preload", False) is True:
            output = self._execute_with_bounded_output(action, cwd, timeout=timeout)
        else:
            output = super().execute(action, cwd, timeout=timeout)
        if (
            output["returncode"] != 0
            and output.get("extra", {}).get("exception_type")
            != "CommandOutputLimitExceeded"
            and self.oom_killed()
        ):
            raise EvalStepError("container_oom", f"Docker OOMKilled container {self.container_id}")
        return output

    def _execute_with_bounded_output(
        self,
        action: dict,
        cwd: str,
        *,
        timeout: int | None,
    ) -> dict:
        """Run one hard-sandbox command without buffering unbounded output."""

        max_bytes = self.config.max_command_output_bytes
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or max_bytes <= 0
        ):
            raise ValueError("max_command_output_bytes must be a positive integer")

        command = action.get("command", "")
        working_dir = cwd or self.config.cwd
        assert self.container_id, "Container not started"
        cmd = [self.config.executable, "exec", "-w", working_dir]
        for key in self.config.forward_env:
            if (value := os.getenv(key)) is not None:
                cmd.extend(["-e", f"{key}={value}"])
        for key, value in self.config.env.items():
            cmd.extend(["-e", f"{key}={value}"])
        cmd.extend([self.container_id, *self.config.interpreter, command])

        output = self._run_bounded_process(
            cmd,
            timeout=timeout or self.config.timeout,
            max_output_bytes=max_bytes,
        )
        self._check_finished(output)
        return output

    @staticmethod
    def _run_bounded_process(
        cmd: list[str],
        *,
        timeout: int,
        max_output_bytes: int,
    ) -> dict:
        process: subprocess.Popen[bytes] | None = None
        captured = bytearray()
        deadline = time.monotonic() + timeout
        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
            )
            assert process.stdout is not None
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    remaining_time = deadline - time.monotonic()
                    if remaining_time <= 0:
                        ProgramBenchDockerEnvironment._terminate_process(process)
                        return ProgramBenchDockerEnvironment._command_failure(
                            captured,
                            max_output_bytes=max_output_bytes,
                            exception_type="TimeoutExpired",
                            message=f"Docker command timed out after {timeout} seconds",
                        )
                    events = selector.select(remaining_time)
                    if not events:
                        continue
                    for key, _mask in events:
                        read_size = min(
                            64 * 1024,
                            max_output_bytes + 1 - len(captured),
                        )
                        chunk = os.read(key.fd, read_size)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        remaining_bytes = max_output_bytes - len(captured)
                        captured.extend(chunk[:remaining_bytes])
                        if len(chunk) > remaining_bytes:
                            ProgramBenchDockerEnvironment._terminate_process(process)
                            return ProgramBenchDockerEnvironment._command_failure(
                                captured,
                                max_output_bytes=max_output_bytes,
                                exception_type="CommandOutputLimitExceeded",
                                message=(
                                    "Docker command output exceeded hard-sandbox limit "
                                    f"of {max_output_bytes} bytes; docker exec terminated"
                                ),
                            )
            returncode = process.wait()
            return {
                "output": captured.decode("utf-8", errors="replace"),
                "returncode": returncode,
                "exception_info": "",
            }
        except BaseException as exc:
            if process is not None:
                ProgramBenchDockerEnvironment._terminate_process(process)
            if not isinstance(exc, Exception):
                raise
            return ProgramBenchDockerEnvironment._command_failure(
                captured,
                max_output_bytes=max_output_bytes,
                exception_type=type(exc).__name__,
                message=f"An error occurred while executing the command: {exc}",
            )

    @staticmethod
    def _terminate_process(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    @staticmethod
    def _command_failure(
        captured: bytearray,
        *,
        max_output_bytes: int,
        exception_type: str,
        message: str,
    ) -> dict:
        marker = f"\n[programbench: {message}]\n".encode()
        prefix_length = max(0, max_output_bytes - len(marker))
        bounded_output = bytes(captured[:prefix_length]) + marker[:max_output_bytes]
        return {
            "output": bounded_output.decode("utf-8", errors="replace"),
            "returncode": -1,
            "exception_info": message,
            "extra": {
                "exception_type": exception_type,
                "exception": message,
                "max_command_output_bytes": max_output_bytes,
            },
        }

    def oom_killed(self) -> bool:
        assert self.container_id, "Container not started"
        return container_oom_killed(executable=self.config.executable, container_id=self.container_id)

    def _check_finished(self, output: dict):
        lines = output.get("output", "").lstrip().splitlines(keepends=True)
        if lines and lines[0].strip() == "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT" and output["returncode"] == 0:
            self._export_artifacts(strict=True)
        return super()._check_finished(output)

    def _export_artifacts(self, *, strict: bool) -> None:
        if self._artifacts_exported:
            return
        assert self.container_id, "Container not started"

        target = Path(self.config.artifact_out)
        if self.config.readonly_preload:
            try:
                self._export_readonly_workspace(target)
            except RuntimeError as exc:
                if strict:
                    raise
                self.logger.warning("Best-effort writable output export failed: %s", exc)
                return
            self._artifacts_exported = True
            return

        target.mkdir(parents=True, exist_ok=True)
        source_suffix = "design_bundle/." if self.config.artifact_mode == "design_bundle" else "."
        source = f"{self.container_id}:{self.config.container_workspace}/{source_suffix}"
        result = subprocess.run(
            [self.config.executable, "cp", source, str(target)],
            capture_output=True,
            text=True,
            timeout=self.config.timeout,
        )
        if result.returncode != 0:
            if strict:
                raise RuntimeError(
                    f"Failed to export {self.config.artifact_mode} from container: {result.stderr.strip()}"
                )
            self.logger.warning(
                "Best-effort export of %s failed: %s",
                self.config.artifact_mode,
                result.stderr.strip(),
            )
            return
        self._artifacts_exported = True

    @staticmethod
    def _remove_export_path(path: Path) -> None:
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)

    def _export_readonly_workspace(self, target: Path) -> None:
        """Atomically combine the frozen preload with tmpfs deliverables."""

        preload = Path(self.config.preload_dir)
        if not preload.is_dir():
            raise RuntimeError(f"Readonly preload directory disappeared: {preload}")
        if target.exists() or target.is_symlink():
            raise RuntimeError(f"Refusing to replace existing Stage2 export: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(
            tempfile.mkdtemp(prefix=f".{target.name}.export-", dir=target.parent)
        )
        try:
            shutil.copytree(preload, temporary, dirs_exist_ok=True, symlinks=True)
            self._materialize_writable_paths(temporary)
            temporary.replace(target)
        except BaseException as exc:
            self._remove_export_path(temporary)
            if isinstance(exc, RuntimeError):
                raise
            if not isinstance(exc, Exception):
                raise
            raise RuntimeError(f"Failed to export readonly workspace: {exc}") from exc

    @staticmethod
    def _archive_member_path(value: str) -> PurePosixPath:
        while value.startswith("./"):
            value = value[2:]
        path = PurePosixPath(value)
        if (
            not value
            or path == PurePosixPath(".")
            or path.is_absolute()
            or ".." in path.parts
            or path.as_posix() != value
            or "\\" in value
        ):
            raise Stage2ArtifactContractError(
                f"Unsafe Stage2 archive path: {value!r}"
            )
        if len(os.fsencode(value)) > 4096 or any(
            len(os.fsencode(component)) > 255 for component in path.parts
        ):
            raise Stage2ArtifactContractError(
                f"Stage2 archive path is too long: {value!r}"
            )
        return path

    @staticmethod
    def _member_is_declared(
        path: PurePosixPath,
        *,
        writable_paths: list[str],
        is_directory: bool,
    ) -> bool:
        rendered = path.as_posix()
        for relative in writable_paths:
            declared = PurePosixPath(relative)
            if relative == "stage2_tests":
                if path == declared or path.is_relative_to(declared):
                    return True
            elif path == declared:
                return True
            elif is_directory and declared.is_relative_to(path):
                # tar may include parent directories for a nested result file.
                return True
        return False

    @staticmethod
    def _safe_destination(root: Path, relative: PurePosixPath) -> Path:
        output = root.joinpath(*relative.parts)
        try:
            path_max = os.pathconf(root, "PC_PATH_MAX")
        except (OSError, ValueError):
            path_max = 4096
        if len(os.fsencode(output)) >= path_max:
            raise Stage2ArtifactContractError(
                f"Stage2 archive destination is too long: {relative.as_posix()!r}"
            )
        current = root
        for component in relative.parts[:-1]:
            current = current / component
            if current.is_symlink():
                raise Stage2ArtifactContractError(
                    f"Stage2 archive path traverses a symlink: {relative.as_posix()}"
                )
            if current.exists() and not current.is_dir():
                raise Stage2ArtifactContractError(
                    f"Stage2 archive parent is not a directory: {relative.as_posix()}"
                )
            current.mkdir(mode=0o700, exist_ok=True)
        return output

    def _validated_artifact_limits(self) -> tuple[int, int, int]:
        values = (
            getattr(
                self.config,
                "max_artifact_members",
                DEFAULT_MAX_STAGE2_ARTIFACT_MEMBERS,
            ),
            getattr(
                self.config,
                "max_artifact_bytes",
                DEFAULT_MAX_STAGE2_ARTIFACT_BYTES,
            ),
            getattr(
                self.config,
                "max_artifact_archive_bytes",
                DEFAULT_MAX_STAGE2_ARCHIVE_BYTES,
            ),
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
            for value in values
        ):
            raise ValueError("Stage2 artifact limits must be positive integers")
        max_members, max_bytes, max_archive_bytes = values
        if max_archive_bytes < max_bytes:
            raise ValueError("Stage2 archive limit must cover the artifact byte limit")
        return max_members, max_bytes, max_archive_bytes

    def _container_is_running(self) -> bool:
        assert self.container_id, "Container not started"
        try:
            result = subprocess.run(
                [
                    self.config.executable,
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    self.container_id,
                ],
                capture_output=True,
                text=True,
                timeout=self.config.timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return result.returncode == 0 and result.stdout.strip() == "true"

    def _capture_writable_archive(self, destination: Path) -> None:
        _, _, max_archive_bytes = self._validated_artifact_limits()
        command = self._archive_command("-")
        process: subprocess.Popen[bytes] | None = None
        stderr = bytearray()
        written = 0
        deadline = time.monotonic() + self.config.timeout
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            assert process.stdout is not None
            assert process.stderr is not None
            with destination.open("wb") as handle, selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "stdout")
                selector.register(process.stderr, selectors.EVENT_READ, "stderr")
                while selector.get_map():
                    remaining_time = deadline - time.monotonic()
                    if remaining_time <= 0:
                        self._terminate_process(process)
                        message = (
                            "Stage2 output archive capture timed out after "
                            f"{self.config.timeout} seconds"
                        )
                        if self._container_is_running():
                            raise Stage2ArtifactContractError(message)
                        raise RuntimeError(message)
                    events = selector.select(remaining_time)
                    if not events:
                        continue
                    for key, _mask in events:
                        chunk = os.read(key.fd, 64 * 1024)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        if key.data == "stderr":
                            remaining = MAX_STAGE2_ARCHIVE_STDERR_BYTES - len(stderr)
                            stderr.extend(chunk[: max(0, remaining)])
                            continue
                        if written + len(chunk) > max_archive_bytes:
                            allowed = max_archive_bytes - written
                            if allowed > 0:
                                handle.write(chunk[:allowed])
                            self._terminate_process(process)
                            raise Stage2ArtifactContractError(
                                "Stage2 output archive exceeds the limit of "
                                f"{max_archive_bytes} bytes"
                            )
                        handle.write(chunk)
                        written += len(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            returncode = process.wait()
        except BaseException as exc:
            if process is not None:
                self._terminate_process(process)
            if not isinstance(exc, Exception):
                raise
            if isinstance(exc, RuntimeError):
                raise
            raise RuntimeError(f"Failed to capture Stage2 tmpfs outputs: {exc}") from exc

        if returncode != 0:
            detail = stderr.decode("utf-8", errors="replace").strip()
            message = f"Failed to capture Stage2 tmpfs outputs: {detail}"
            if self._container_is_running():
                raise Stage2ArtifactContractError(message)
            raise RuntimeError(message)

    def _extract_writable_archive(self, archive: Path, destination: Path) -> None:
        writable_paths = self._validated_writable_paths()
        max_members, max_bytes, _ = self._validated_artifact_limits()
        seen: set[str] = set()
        member_count = 0
        total_bytes = 0
        directory_modes: list[tuple[Path, int]] = []
        try:
            with tarfile.open(archive, mode="r:") as bundle:
                for member in bundle:
                    member_count += 1
                    if member_count > max_members:
                        raise Stage2ArtifactContractError(
                            "Stage2 output archive has more than "
                            f"{max_members} members"
                        )
                    relative = self._archive_member_path(member.name)
                    rendered = relative.as_posix()
                    if rendered in seen:
                        raise Stage2ArtifactContractError(
                            f"Duplicate Stage2 archive path: {rendered!r}"
                        )
                    seen.add(rendered)
                    if not self._member_is_declared(
                        relative,
                        writable_paths=writable_paths,
                        is_directory=member.isdir(),
                    ):
                        raise Stage2ArtifactContractError(
                            f"Undeclared Stage2 archive path: {rendered!r}"
                        )
                    output = self._safe_destination(destination, relative)
                    mode = stat.S_IMODE(member.mode)
                    if member.isdir():
                        if output.exists() and not output.is_dir():
                            raise Stage2ArtifactContractError(
                                f"Stage2 archive type conflict: {rendered!r}"
                            )
                        output.mkdir(mode=0o700, exist_ok=True)
                        directory_modes.append((output, mode))
                        continue
                    if member.issym():
                        if output.exists() or output.is_symlink():
                            raise Stage2ArtifactContractError(
                                f"Duplicate Stage2 archive output: {rendered!r}"
                            )
                        if len(os.fsencode(member.linkname)) > 4096:
                            raise Stage2ArtifactContractError(
                                f"Stage2 symlink target is too long: {rendered!r}"
                            )
                        # Preserve the link text without following it.  The
                        # workflow audit can then classify a submitted link as
                        # an agent-side contract violation instead of losing
                        # the whole attempt as an infrastructure failure.
                        output.symlink_to(member.linkname)
                        continue
                    if not member.isreg():
                        raise Stage2ArtifactContractError(
                            f"Unsupported Stage2 archive member: {rendered!r}"
                        )
                    if member.size < 0:
                        raise Stage2ArtifactContractError(
                            f"Negative Stage2 archive file size: {rendered!r}"
                        )
                    total_bytes += member.size
                    if total_bytes > max_bytes:
                        raise Stage2ArtifactContractError(
                            "Stage2 output files exceed the aggregate limit of "
                            f"{max_bytes} bytes"
                        )
                    if output.exists() or output.is_symlink():
                        raise Stage2ArtifactContractError(
                            f"Duplicate Stage2 archive output: {rendered!r}"
                        )
                    source = bundle.extractfile(member)
                    if source is None:
                        raise Stage2ArtifactContractError(
                            f"Missing Stage2 archive file body: {rendered!r}"
                        )
                    with source, output.open("xb") as handle:
                        shutil.copyfileobj(source, handle)
                    if output.stat().st_size != member.size:
                        raise Stage2ArtifactContractError(
                            f"Stage2 archive file size changed: {rendered!r}"
                        )
                    output.chmod(mode)
        except (OSError, tarfile.TarError) as exc:
            raise RuntimeError(f"Failed to materialize Stage2 archive: {exc}") from exc

        for relative in writable_paths:
            if relative not in seen:
                raise Stage2ArtifactContractError(
                    f"Stage2 output is missing: {relative!r}"
                )
        for path, mode in reversed(directory_modes):
            path.chmod(mode)

    def _materialize_writable_paths(self, artifact_out: Path) -> None:
        artifact_out.parent.mkdir(parents=True, exist_ok=True)
        archive_descriptor, archive_name = tempfile.mkstemp(
            prefix=".stage2-output-", suffix=".tar", dir=artifact_out.parent
        )
        os.close(archive_descriptor)
        archive = Path(archive_name)
        overlay = Path(
            tempfile.mkdtemp(prefix=".stage2-overlay-", dir=artifact_out.parent)
        )
        try:
            self._capture_writable_archive(archive)
            self._extract_writable_archive(archive, overlay)
            for relative in self._validated_writable_paths():
                source = overlay / relative
                destination = artifact_out / relative
                self._remove_export_path(destination)
                destination.parent.mkdir(parents=True, exist_ok=True)
                source.replace(destination)
        finally:
            archive.unlink(missing_ok=True)
            self._remove_export_path(overlay)

    def cleanup(self):
        if getattr(self, "container_id", None) and self.config.export_on_cleanup and not self._artifacts_exported:
            self._export_artifacts(strict=False)
        super().cleanup()
