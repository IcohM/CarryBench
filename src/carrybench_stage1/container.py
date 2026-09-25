# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the license found in the
# LICENSE file in the root directory of this source tree.

import logging
import os
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from carrybench_stage1.constants import DOCKER_CP_TIMEOUT, DOCKER_EXECUTABLE, DOCKER_MEMORY, DOCKER_RUN_TIMEOUT

log = logging.getLogger(__name__)

PROGRAMBENCH_CONTAINER_NAME_PREFIX = "programbench-"
DOCKER_DAEMON_RETRY_INTERVAL = 5
DOCKER_DAEMON_MAX_RETRIES = int(os.environ.get("PROGRAMBENCH_DOCKER_DAEMON_MAX_RETRIES", "12"))
DOCKER_DAEMON_UNAVAILABLE_MESSAGES = (
    "cannot connect to the docker daemon",
    "is the docker daemon running",
    "error during connect",
)


def docker_memory_run_args(memory: str | None = None) -> list[str]:
    limit = memory if memory is not None else os.environ.get("PROGRAMBENCH_DOCKER_MEMORY", DOCKER_MEMORY)
    return ["--memory", limit, "--memory-swap", limit] if limit else []


def container_oom_killed(*, executable: str, container_id: str) -> bool:
    result = run_docker_command(
        [executable, "inspect", "-f", "{{.State.OOMKilled}}", container_id],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.returncode == 0 and result.stdout.strip().lower() == "true"


def docker_daemon_unavailable(output: str) -> bool:
    output = output.lower()
    return any(message in output for message in DOCKER_DAEMON_UNAVAILABLE_MESSAGES)


def _docker_output(result: subprocess.CompletedProcess) -> str:
    return f"{result.stdout or ''}{result.stderr or ''}"


def _docker_command_failed_for_daemon(result: subprocess.CompletedProcess) -> bool:
    return result.returncode != 0 and docker_daemon_unavailable(_docker_output(result))


def run_docker_command(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
    retries = 0
    while True:
        result = subprocess.run(cmd, **kwargs)
        if not _docker_command_failed_for_daemon(result):
            return result
        if retries >= DOCKER_DAEMON_MAX_RETRIES:
            return result
        retries += 1
        log.warning(
            "Docker daemon unavailable; retrying in %s seconds (%s/%s): %s",
            DOCKER_DAEMON_RETRY_INTERVAL,
            retries,
            DOCKER_DAEMON_MAX_RETRIES,
            _docker_output(result).strip(),
        )
        if stdin := kwargs.get("stdin"):
            if hasattr(stdin, "seek"):
                stdin.seek(0)
        time.sleep(DOCKER_DAEMON_RETRY_INTERVAL)


def active_docker_slots(*, executable: str = DOCKER_EXECUTABLE) -> int:
    """Sum CPU limits of running programbench eval containers on this host."""
    list_result = run_docker_command(
        [executable, "ps", "-q", "--filter", f"name={PROGRAMBENCH_CONTAINER_NAME_PREFIX}"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if list_result.returncode != 0:
        raise RuntimeError(f"docker ps failed: {list_result.stderr.strip()}")
    ids = [cid for cid in list_result.stdout.split() if cid]
    if not ids:
        return 0
    inspect_result = run_docker_command(
        [executable, "inspect", "-f", "{{.HostConfig.NanoCpus}}", *ids],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if inspect_result.returncode != 0:
        raise RuntimeError(f"docker inspect failed: {inspect_result.stderr.strip()}")
    slots = 0
    for line in inspect_result.stdout.splitlines():
        nanocpus = int(line.strip() or 0)
        if nanocpus:
            slots += round(nanocpus / 1_000_000_000)
    return slots


class ContainerEnvironment:
    """Manage a long-running container for command execution and file injection."""

    def __init__(
        self,
        *,
        image: str,
        cwd: str = "/",
        executable: str = "docker",
        timeout: int = 30,
        cpus: int = 10,
        memory: str | None = None,
        env: dict[str, str] | None = None,
        run_args: list[str] | None = None,
    ):
        self.cwd = cwd
        self.executable = executable
        self.default_timeout = timeout
        self.cpus = cpus
        self._name = f"{PROGRAMBENCH_CONTAINER_NAME_PREFIX}{uuid.uuid4().hex[:12]}"
        run_args = list(run_args or [])
        env_dict = {"PYTEST_XDIST_AUTO_NUM_WORKERS": str(cpus), **(env or {})}
        env_args: list[str] = []
        for key, value in env_dict.items():
            env_args.extend(["-e", f"{key}={value}"])
        memory_args = docker_memory_run_args(memory)
        cmd = [
            executable,
            "run",
            "-d",
            "--init",
            "--name",
            self._name,
            "-w",
            cwd,
            "--cpus",
            str(cpus),
            *memory_args,
            *env_args,
            *run_args,
            image,
            "sleep",
            "2h",
        ]
        log.debug("Starting container: %s", " ".join(cmd))
        result = run_docker_command(cmd, capture_output=True, text=True, timeout=DOCKER_RUN_TIMEOUT)
        if result.returncode != 0:
            raise RuntimeError(f"Failed to start container: {result.stderr.strip()}")
        self.container_id = result.stdout.strip()

    def execute(self, command: str, *, timeout: int | None = None) -> dict[str, Any]:
        """Run a shell command inside the container."""
        timeout = timeout or self.default_timeout
        cmd = [
            self.executable,
            "exec",
            "-w",
            self.cwd,
            self.container_id,
            "bash",
            "-lc",
            command,
        ]
        try:
            result = run_docker_command(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            output = result.stdout + result.stderr
            return {
                "output": output,
                "returncode": result.returncode,
                "exception_info": "",
            }
        except subprocess.TimeoutExpired:
            return {
                "output": "",
                "returncode": -1,
                "exception_info": f"Command timed out after {timeout}s",
            }

    def copy_in(self, local_path: Path, container_path: str) -> None:
        """Copy a local file or directory tree into the container.

        Directories are streamed via ``tar | docker exec -i tar -xf -`` so
        unusual entries survive: escape symlinks (skeema's
        cfgsymlinks/invalidrel/.skeema → ../../../etc/bashrc fixture),
        modes, hardlinks, sticky bits. The docker daemon validates symlinks
        in both ``docker cp <dir>`` and ``docker cp - <c>:<dest>`` (stream
        mode); routing through the container's own tar bypasses that check.
        """
        if local_path.is_dir():
            self._stream_tar_in(
                container_path,
                producer=["tar", "-C", str(local_path), "-cf", "-", "."],
            )
            return
        cmd = [self.executable, "cp", str(local_path), f"{self.container_id}:{container_path}"]
        result = run_docker_command(cmd, capture_output=True, text=True, timeout=DOCKER_CP_TIMEOUT)
        if result.returncode != 0:
            raise RuntimeError(f"docker cp failed: {result.stderr.strip()}")

    def copy_in_tar(self, tar_path: Path, container_path: str) -> None:
        """Stream an on-disk tar(.gz) into the container via the container's tar.

        Avoids host-side extract entirely. Same symlink/mode-preserving
        behaviour as ``copy_in`` for directories. Lets the container's tar
        decompress (passes ``-z`` for ``.tar.gz`` / ``.tgz``).
        """
        is_gz = tar_path.name.endswith((".tar.gz", ".tgz")) or tar_path.suffix == ".gz"
        with tar_path.open("rb") as f:
            self._stream_tar_in(container_path, stdin_stream=f, compressed=is_gz)

    def _stream_tar_in(
        self,
        container_path: str,
        *,
        producer: list[str] | None = None,
        stdin_stream=None,
        compressed: bool = False,
    ) -> None:
        """Pipe a tar stream into ``docker exec -i <c> tar -xf - -C <dest>``.

        Either ``producer`` (a command spawned with stdout=PIPE) or
        ``stdin_stream`` (an open file-like) provides the tar bytes. Bypasses
        ``docker cp``'s symlink validation by letting the container's tar
        unpack the stream itself. Set ``compressed=True`` for gzip input.
        """
        mk = run_docker_command(
            [self.executable, "exec", self.container_id, "mkdir", "-p", container_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if mk.returncode != 0:
            raise RuntimeError(f"mkdir -p {container_path} in container failed: {mk.stderr.strip()}")

        tar_flags = "-xzf" if compressed else "-xf"
        cmd = [self.executable, "exec", "-i", self.container_id, "tar", "-C", container_path, tar_flags, "-"]
        if producer is not None:
            retries = 0
            while True:
                tar = subprocess.Popen(producer, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    cp = subprocess.run(
                        cmd,
                        stdin=tar.stdout,
                        capture_output=True,
                        text=True,
                        timeout=DOCKER_CP_TIMEOUT,
                    )
                finally:
                    tar.stdout.close()
                    tar_rc = tar.wait()
                    tar_err = tar.stderr.read().decode(errors="replace") if tar.stderr else ""
                if not _docker_command_failed_for_daemon(cp):
                    break
                if retries >= DOCKER_DAEMON_MAX_RETRIES:
                    break
                retries += 1
                log.warning(
                    "Docker daemon unavailable; retrying in %s seconds (%s/%s): %s",
                    DOCKER_DAEMON_RETRY_INTERVAL,
                    retries,
                    DOCKER_DAEMON_MAX_RETRIES,
                    _docker_output(cp).strip(),
                )
                time.sleep(DOCKER_DAEMON_RETRY_INTERVAL)
            if tar_rc != 0 or cp.returncode != 0:
                raise RuntimeError(
                    f"tar stream into container failed (producer rc={tar_rc}, exec rc={cp.returncode}): "
                    f"producer stderr={tar_err.strip()!r}; exec stderr={cp.stderr.strip()!r}"
                )
        else:
            cp = run_docker_command(
                cmd,
                stdin=stdin_stream,
                capture_output=True,
                text=True,
                timeout=DOCKER_CP_TIMEOUT,
            )
            if cp.returncode != 0:
                raise RuntimeError(f"tar stream into container failed: {cp.stderr.strip()}")

    def commit(self, image_ref: str) -> str:
        """Commit the current container state to a new image and return its ref."""
        cmd = [self.executable, "commit", self.container_id, image_ref]
        log.debug("Committing container: %s", " ".join(cmd))
        result = run_docker_command(cmd, capture_output=True, text=True, timeout=DOCKER_RUN_TIMEOUT)
        if result.returncode != 0:
            raise RuntimeError(f"docker commit failed: {result.stderr.strip()}")
        return image_ref

    def oom_killed(self) -> bool:
        return container_oom_killed(executable=self.executable, container_id=self.container_id)

    def cleanup(self) -> None:
        """Stop and remove the container."""
        for action in ("stop", "rm -f"):
            try:
                run_docker_command(
                    [self.executable, *action.split(), self.container_id],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            except Exception:
                pass

    def __del__(self) -> None:
        self.cleanup()


def remove_image(image_ref: str, *, executable: str = "docker") -> None:
    """Best-effort image removal."""
    try:
        run_docker_command(
            [executable, "rmi", "-f", image_ref],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except Exception:
        pass
