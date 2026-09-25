"""Small, dependency-free safety helpers shared by trusted golden observers.

The observers intentionally treat candidate process failures as data.  This
module keeps that boundary total: stdout and stderr are drained concurrently,
captures are bounded, descendants are killed on timeout, and a failed spawn is
represented without raising into the scenario loop.
"""

from __future__ import annotations

import errno
import os
import selectors
import signal
import subprocess
import time
from dataclasses import dataclass
from typing import Mapping, Sequence


# Public fixtures are small; this bound leaves enough room for a malformed
# diagnostic while preventing one candidate process from monopolizing memory.
DEFAULT_MAX_CAPTURE_BYTES = 256 * 1024


@dataclass(frozen=True)
class BoundedCompleted:
    """Bounded equivalent of ``subprocess.CompletedProcess``.

    ``returncode`` is ``None`` when the process could not be started or was
    killed after a timeout.  ``output_limited`` means at least one stream had
    more than ``max_output_bytes``; callers should use their contract's
    observer-error/empty representation rather than pretending the truncated
    bytes are a complete observation.
    """

    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    output_limited: bool = False
    spawn_error: str | None = None


def _terminate_group(process: subprocess.Popen[bytes]) -> None:
    """Terminate a process and descendants without allowing cleanup to raise."""

    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            process.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _append_bounded(buffer: bytearray, chunk: bytes, limit: int) -> bool:
    if not chunk:
        return False
    remaining = limit - len(buffer)
    if remaining > 0:
        buffer.extend(chunk[:remaining])
    return len(chunk) > max(remaining, 0)


def bounded_run(
    command: Sequence[str | os.PathLike[str]],
    *,
    cwd: str | os.PathLike[str],
    env: Mapping[str, str] | None = None,
    input_bytes: bytes | None = None,
    stdin_is_tty: bool = False,
    timeout: float,
    max_output_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
) -> BoundedCompleted:
    """Run one candidate with bounded, concurrent stream capture.

    The function never raises for process-level failures.  Invalid arguments
    supplied by the trusted observer itself can still raise before process
    creation, which is intentionally a programming error rather than a
    candidate observation.
    """

    if stdin_is_tty and input_bytes is not None:
        raise ValueError("stdin_is_tty cannot be combined with input_bytes")

    limit = max(1, int(max_output_bytes))
    child_env = None if env is None else dict(env)
    master_fd: int | None = None
    slave_fd: int | None = None
    if stdin_is_tty:
        try:
            master_fd, slave_fd = os.openpty()
            # In canonical terminal mode, VEOF at an empty line makes a reader
            # observe EOF while descriptor 0 remains a real TTY.
            os.write(master_fd, b"\x04")
        except OSError as exc:
            for descriptor in (master_fd, slave_fd):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
            return BoundedCompleted(
                returncode=None,
                stdout=b"",
                stderr=b"",
                spawn_error=type(exc).__name__,
            )
    try:
        process = subprocess.Popen(
            [os.fspath(value) for value in command],
            cwd=os.fspath(cwd),
            env=child_env,
            stdin=(
                slave_fd
                if slave_fd is not None
                else subprocess.PIPE
                if input_bytes is not None
                else subprocess.DEVNULL
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        for descriptor in (master_fd, slave_fd):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        return BoundedCompleted(
            returncode=None,
            stdout=b"",
            stderr=b"",
            spawn_error=type(exc).__name__,
        )
    if slave_fd is not None:
        os.close(slave_fd)
        slave_fd = None

    stdout = bytearray()
    stderr = bytearray()
    output_limited = False
    timed_out = False
    selector = selectors.DefaultSelector()
    streams: dict[int, str] = {}

    def register_read(stream: object, name: str) -> None:
        nonlocal selector
        if stream is None:
            return
        fd = int(stream.fileno())  # type: ignore[union-attr]
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_READ, name)
        streams[fd] = name

    register_read(process.stdout, "stdout")
    register_read(process.stderr, "stderr")

    pending = memoryview(input_bytes) if input_bytes is not None else None
    if process.stdin is not None:
        if pending is None:
            try:
                process.stdin.close()
            except OSError:
                pass
        else:
            fd = process.stdin.fileno()
            os.set_blocking(fd, False)
            selector.register(fd, selectors.EVENT_WRITE, "stdin")
            streams[fd] = "stdin"

    deadline = time.monotonic() + max(0.001, float(timeout))
    try:
        while streams:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _terminate_group(process)
                break
            events = selector.select(remaining)
            if not events:
                timed_out = True
                _terminate_group(process)
                break
            for key, mask in events:
                fd = int(key.fd)
                name = str(key.data)
                if name == "stdin":
                    assert pending is not None
                    try:
                        written = os.write(fd, pending[:65536])
                    except (BlockingIOError, InterruptedError):
                        continue
                    except (BrokenPipeError, OSError):
                        written = len(pending)
                    pending = pending[written:]
                    if not pending:
                        try:
                            selector.unregister(fd)
                        except (KeyError, ValueError):
                            pass
                        streams.pop(fd, None)
                        try:
                            process.stdin.close()  # type: ignore[union-attr]
                        except OSError:
                            pass
                    continue
                target = stdout if name == "stdout" else stderr
                while True:
                    try:
                        chunk = os.read(fd, 65536)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError as exc:
                        if exc.errno in (errno.EBADF, errno.EIO):
                            chunk = b""
                        else:
                            break
                    if not chunk:
                        try:
                            selector.unregister(fd)
                        except (KeyError, ValueError):
                            pass
                        streams.pop(fd, None)
                        break
                    if _append_bounded(target, chunk, limit):
                        output_limited = True
                        # Stop a chatty candidate as soon as the safety bound
                        # is crossed.  Continuing to drain an unbounded stream
                        # would defeat the resource limit and can starve the
                        # sibling pipe.
                        _terminate_group(process)
                        break
                    # Continue reading until EAGAIN so a chatty process does
                    # not fill the pipe while the sibling stream is drained.
    finally:
        if timed_out:
            # Closing the descriptors after SIGKILL also handles descendants
            # that inherited a pipe and would otherwise keep EOF from arriving.
            for fd in list(streams):
                try:
                    selector.unregister(fd)
                except (KeyError, ValueError):
                    pass
                try:
                    os.close(fd)
                except OSError:
                    pass
            streams.clear()
        selector.close()
        try:
            process.wait(timeout=1.0 if timed_out else 0.2)
        except subprocess.TimeoutExpired:
            _terminate_group(process)
            try:
                process.wait(timeout=1.0)
            except (subprocess.TimeoutExpired, OSError):
                pass
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass

    return BoundedCompleted(
        returncode=None if timed_out else process.returncode,
        stdout=bytes(stdout),
        stderr=bytes(stderr),
        timed_out=timed_out,
        output_limited=output_limited,
    )


def failure_name(result: BoundedCompleted) -> str | None:
    """Return a stable synthetic exception name for observer-error schemas."""

    if result.spawn_error:
        return result.spawn_error
    if result.timed_out:
        return "TimeoutExpired"
    if result.output_limited:
        return "OutputLimitExceeded"
    return None


def synthetic_stderr(name: str) -> dict[str, object]:
    return {
        "present": True,
        "line_count": 1,
        "first_line": name,
        "has_error_word": "error" in name.lower(),
    }


__all__ = [
    "BoundedCompleted",
    "DEFAULT_MAX_CAPTURE_BYTES",
    "bounded_run",
    "failure_name",
    "synthetic_stderr",
]
