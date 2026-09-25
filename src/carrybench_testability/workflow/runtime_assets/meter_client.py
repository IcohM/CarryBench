#!/bin/sh
""":"
for interpreter in /usr/local/bin/python3 /usr/bin/python3; do
    if [ -x "$interpreter" ]; then
        exec "$interpreter" "$0" "$@"
    fi
done
exec python3 "$0" "$@"
":"""

# Forward one fixed-candidate invocation to the execution-meter broker. The
# caller supplies arguments only. The broker supplies the executable and
# public argv[0], so copying this client or changing its filename cannot select
# another program. Missing or malformed broker state fails closed.

from __future__ import annotations

import array
import json
import os
import signal
import socket
import sys
import uuid


# Transport is an implementation detail, not part of the candidate environment.
# Keeping it fixed also prevents an untrusted harness from redirecting metered
# calls by changing subprocess environment variables.
BROKER_SOCKET = "/pb_socket/candidate.sock"
ACTION_LABEL = "metered_probe"
REQUEST_TIMEOUT_SECONDS = 60.0
MAX_PACKET_BYTES = 1024 * 1024
UNAVAILABLE_EXIT = 126
FORWARDED_ENV_NAMES = frozenset(
    {
        "COLUMNS",
        "COLOR",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LINES",
        "LUA_CPATH",
        "LUA_CPATH_5_1",
        "LUA_INIT",
        "LUA_INIT_5_1",
        "LUA_PATH",
        "LUA_PATH_5_1",
        "MATRIX_FLAG",
        "NO_COLOR",
        "PATH",
        "PROFILE",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
    }
)


def _fail(message: str, code: int = UNAVAILABLE_EXIT) -> int:
    os.write(2, (message.rstrip() + "\n").encode("utf-8", errors="replace"))
    return code


def _request(socket_path: str) -> int:
    forwarded_env = {
        key: value
        for key, value in os.environ.items()
        if key in FORWARDED_ENV_NAMES
    }
    request = {
        "op": "run",
        "request_id": uuid.uuid4().hex,
        "action_label": ACTION_LABEL,
        # argv[0] is deliberately omitted.  It is fixed by the broker.
        "args": list(sys.argv[1:]),
        "cwd": os.getcwd(),
        "env": forwarded_env,
        "timeout_seconds": REQUEST_TIMEOUT_SECONDS,
    }
    payload = json.dumps(
        request,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(payload) > MAX_PACKET_BYTES:
        return _fail("PB_EXEC_METER_UNAVAILABLE: request is too large")

    descriptors = array.array("i", [0, 1, 2])
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        try:
            client.connect(socket_path)
        except (OSError, ValueError) as exc:
            return _fail(
                "PB_EXEC_METER_UNAVAILABLE: broker connect failed: "
                f"{type(exc).__name__}: {exc}"
            )
        try:
            client.sendmsg(
                [payload],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, descriptors.tobytes())],
            )
        except (OSError, ValueError) as exc:
            return _fail(
                "PB_EXEC_METER_UNAVAILABLE: descriptor transfer failed: "
                f"{type(exc).__name__}: {exc}"
            )
        try:
            response_bytes = client.recv(MAX_PACKET_BYTES)
        except OSError as exc:
            return _fail(
                "PB_EXEC_METER_UNAVAILABLE: broker response failed: "
                f"{type(exc).__name__}: {exc}"
            )
    finally:
        client.close()

    try:
        response = json.loads(response_bytes.decode("utf-8"))
        if not isinstance(response, dict):
            raise ValueError("response is not an object")
        returncode = int(response["returncode"])
        status = response.get("status")
        if status not in {
            "completed",
            "timed_out",
            "request_invalid",
            "launch_failed",
            "terminated_on_shutdown",
            "cleanup_failed",
            "rejected",
            "protocol_error",
            "internal_error",
        }:
            raise ValueError("unknown broker response status")
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _fail(
            f"PB_EXEC_METER_UNAVAILABLE: invalid broker response: {type(exc).__name__}"
        )

    if returncode < 0:
        signum = -returncode
        try:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)
        except (OSError, ValueError):
            return 128 + signum
    return returncode


def main() -> int:
    try:
        return _request(BROKER_SOCKET)
    except (OSError, RuntimeError) as exc:
        return _fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
