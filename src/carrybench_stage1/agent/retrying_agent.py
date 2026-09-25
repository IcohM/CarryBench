from __future__ import annotations

import os
import time
from typing import Any

from minisweagent.agents.default import DefaultAgent
from minisweagent.agents.interactive import InteractiveAgentConfig
from minisweagent.exceptions import LimitsExceeded


SYSTEMIC_ERROR_MARKERS = (
    "authentication failed",
    "billing",
    "http 401",
    "http 402",
    "http 403",
    "insufficient balance",
    "insufficient quota",
    "invalid api key",
    "model not found",
    "payment required",
    "quota exceeded",
)
TRANSIENT_ERROR_MARKERS = (
    "api connection",
    "bad gateway",
    "connection refused",
    "connection reset",
    "gateway timeout",
    "http 408",
    "http 409",
    "http 425",
    "http 429",
    "http 500",
    "http 502",
    "http 503",
    "http 504",
    "internal server error",
    "rate limit",
    "service unavailable",
    "temporarily unavailable",
    "timeout",
    "timed out",
    "upstream error",
)
TRANSIENT_STATUS_CODES = {408, 409, 425, 429, 500, 502, 503, 504}


def _positive_wait_seconds() -> int:
    raw = os.environ.get("PROGRAMBENCH_TRANSIENT_RETRY_WAIT_SECONDS", "300")
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(
            "PROGRAMBENCH_TRANSIENT_RETRY_WAIT_SECONDS must be an integer"
        ) from exc
    if not 1 <= value <= 3600:
        raise ValueError(
            "PROGRAMBENCH_TRANSIENT_RETRY_WAIT_SECONDS must be between 1 and 3600"
        )
    return value


def is_transient_model_error(exc: Exception) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    if any(marker in text for marker in SYSTEMIC_ERROR_MARKERS):
        return False
    status_code = getattr(exc, "status_code", None)
    if status_code in TRANSIENT_STATUS_CODES:
        return True
    return any(marker in text for marker in TRANSIENT_ERROR_MARKERS)


class TransientRetryAgent(DefaultAgent):
    """Keep the current environment alive while transient model errors clear."""

    def __init__(self, *args: Any, config_class=InteractiveAgentConfig, **kwargs: Any):
        super().__init__(*args, config_class=config_class, **kwargs)
        self.transient_retry_wait_seconds = _positive_wait_seconds()
        self.consecutive_transient_errors = 0

    def _raise_if_call_limit_reached(self) -> None:
        if 0 < self.config.step_limit <= self.n_calls:
            raise LimitsExceeded(
                {
                    "role": "exit",
                    "content": "LimitsExceeded",
                    "extra": {
                        "exit_status": "LimitsExceeded",
                        "submission": "",
                    },
                }
            )

    def _save_retry_state(self, exc: Exception) -> None:
        self.save(
            self.config.output_path,
            {
                "info": {
                    "transient_retry": {
                        "consecutive_errors": self.consecutive_transient_errors,
                        "exception_type": type(exc).__name__,
                        "wait_seconds": self.transient_retry_wait_seconds,
                    }
                }
            },
        )

    def query(self) -> dict:
        while True:
            try:
                message = super().query()
            except Exception as exc:
                if not is_transient_model_error(exc):
                    raise
                self.consecutive_transient_errors += 1
                self._save_retry_state(exc)
                self._raise_if_call_limit_reached()
                self.logger.warning(
                    "Transient model request failure; keeping the environment alive "
                    "and retrying in %d seconds (consecutive failures: %d, calls: %d)",
                    self.transient_retry_wait_seconds,
                    self.consecutive_transient_errors,
                    self.n_calls,
                )
                time.sleep(self.transient_retry_wait_seconds)
                continue
            self.consecutive_transient_errors = 0
            return message
