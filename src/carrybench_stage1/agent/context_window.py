from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import litellm


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ContextWindowPolicy:
    context_limit: int
    input_token_budget: int
    protected_tool_names: frozenset[str] = frozenset()
    unprotected_path_prefixes: tuple[str, ...] = ()


_TRUNCATION_NOTICE = (
    "Older interaction turns were removed to stay within the model context window. "
    "The current workspace is unchanged. Inspect files again if earlier details are needed."
)


class ContextWindowBudgetError(RuntimeError):
    """The fixed prompt alone is larger than the configured input budget."""


def _split_prefix_and_turns(
    messages: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[list[dict[str, Any]]]]:
    """Keep initial prompts separate and group each assistant turn with its observations."""
    prefix: list[dict[str, Any]] = []
    turns: list[list[dict[str, Any]]] = []
    current_turn: list[dict[str, Any]] | None = None

    for message in messages:
        if message.get("role") == "assistant":
            if current_turn is not None:
                turns.append(current_turn)
            current_turn = [message]
        elif current_turn is None:
            prefix.append(message)
        else:
            current_turn.append(message)

    if current_turn is not None:
        turns.append(current_turn)
    return prefix, turns


def _flatten(turns: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    return [message for turn in turns for message in turn]


def _prefix_with_notice(prefix: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach the notice to the first prompt without adding a late system message."""
    result = copy.deepcopy(prefix)
    for message in reversed(result):
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            message["content"] = f"{content}\n\n[Context notice: {_TRUNCATION_NOTICE}]"
            return result
        if isinstance(content, list):
            content.append({"type": "text", "text": f"Context notice: {_TRUNCATION_NOTICE}"})
            return result
    result.append({"role": "user", "content": f"Context notice: {_TRUNCATION_NOTICE}"})
    return result


def _turn_tool_calls(turn: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    if not turn:
        return []
    assistant = turn[0]
    calls: list[tuple[str, dict[str, Any]]] = []
    extra = assistant.get("extra")
    actions = extra.get("actions", []) if isinstance(extra, dict) else []
    for action in actions:
        if not isinstance(action, dict) or not action.get("tool"):
            continue
        args = action.get("args", {})
        calls.append((str(action["tool"]), args if isinstance(args, dict) else {}))
    for call in assistant.get("tool_calls", []) or []:
        if not isinstance(call, dict):
            continue
        function = call.get("function", {})
        if isinstance(function, dict) and function.get("name"):
            args = function.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            calls.append((str(function["name"]), args if isinstance(args, dict) else {}))
    return calls


def _turn_is_protected(turn: list[dict[str, Any]], policy: ContextWindowPolicy) -> bool:
    for name, args in _turn_tool_calls(turn):
        if name not in policy.protected_tool_names:
            continue
        path = str(args.get("path", ""))
        if path and any(
            path == prefix or path.startswith(f"{prefix}/")
            for prefix in policy.unprotected_path_prefixes
        ):
            continue
        return True
    return False


class ContextWindowModel:
    """Send bounded recent history while retaining the full agent trajectory."""

    def __init__(
        self,
        model: Any,
        *,
        model_name: str,
        policy: ContextWindowPolicy,
        token_counter: Callable[..., int] = litellm.token_counter,
    ) -> None:
        self._model = model
        self._model_name = model_name
        self._policy = policy
        self._token_counter = token_counter
        self._truncation_count = 0
        self._last_dropped_messages = 0
        self._last_dropped_protected_turns = 0
        self._last_input_tokens = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._model, name)

    def _prepare_for_counting(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        prepare = getattr(self._model, "_prepare_messages_for_api", None)
        if callable(prepare):
            return prepare(messages)
        return [{key: value for key, value in message.items() if key != "extra"} for message in messages]

    def _count_tokens(self, messages: list[dict[str, Any]]) -> int:
        return self._token_counter(
            model=self._model_name,
            messages=self._prepare_for_counting(messages),
        )

    def _truncate(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        full_tokens = self._count_tokens(messages)
        if full_tokens <= self._policy.input_token_budget:
            self._last_dropped_messages = 0
            self._last_dropped_protected_turns = 0
            self._last_input_tokens = full_tokens
            return messages

        prefix, turns = _split_prefix_and_turns(messages)
        if not turns:
            self._last_input_tokens = full_tokens
            raise ContextWindowBudgetError(
                f"{self._model_name} prompt is {full_tokens} estimated tokens, exceeds the "
                f"{self._policy.input_token_budget}-token input budget, and has no removable assistant turns"
            )

        noticed_prefix = _prefix_with_notice(prefix)
        protected_indices = {
            index
            for index, turn in enumerate(turns)
            if _turn_is_protected(turn, self._policy)
        }

        def candidate(start: int, *, protect: bool) -> tuple[list[dict[str, Any]], set[int]]:
            mandatory = {len(turns) - 1}
            if protect:
                mandatory.update(protected_indices)
            selected = {
                index
                for index in range(len(turns))
                if index >= start or index in mandatory
            }
            selected_turns = [turn for index, turn in enumerate(turns) if index in selected]
            return [*noticed_prefix, *_flatten(selected_turns)], selected

        def fit(*, protect: bool) -> tuple[list[dict[str, Any]], set[int]] | None:
            low, high = 0, len(turns)
            while low < high:
                mid = (low + high) // 2
                messages_at_mid, _selected = candidate(mid, protect=protect)
                if self._count_tokens(messages_at_mid) <= self._policy.input_token_budget:
                    high = mid
                else:
                    low = mid + 1
            result, selected = candidate(low, protect=protect)
            if self._count_tokens(result) > self._policy.input_token_budget:
                return None
            return result, selected

        fitted = fit(protect=bool(protected_indices))
        if fitted is None and protected_indices:
            logger.warning(
                "%s protected tool turns exceed the %s-token budget; falling back to the newest complete turns",
                self._model_name,
                self._policy.input_token_budget,
            )
            fitted = fit(protect=False)
        if fitted is None:
            prefix_tokens = self._count_tokens(noticed_prefix)
            self._last_input_tokens = prefix_tokens
            raise ContextWindowBudgetError(
                f"{self._model_name} fixed prompt is {prefix_tokens} estimated tokens and exceeds the "
                f"{self._policy.input_token_budget}-token input budget"
            )

        truncated, selected_indices = fitted
        truncated_tokens = self._count_tokens(truncated)
        dropped_messages = len(messages) - len(truncated)
        dropped_protected_turns = len(protected_indices - selected_indices)
        self._truncation_count += 1
        self._last_dropped_messages = dropped_messages
        self._last_dropped_protected_turns = dropped_protected_turns
        self._last_input_tokens = truncated_tokens
        logger.warning(
            "Truncated %s history from %s to %s estimated tokens; dropped %s old messages",
            self._model_name,
            full_tokens,
            truncated_tokens,
            dropped_messages,
        )
        return truncated

    def query(self, messages: list[dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
        return self._model.query(self._truncate(messages), **kwargs)

    def serialize(self) -> dict[str, Any]:
        data = copy.deepcopy(self._model.serialize())
        data.setdefault("info", {})["context_window"] = {
            "model_name": self._model_name,
            "context_limit": self._policy.context_limit,
            "input_token_budget": self._policy.input_token_budget,
            "truncation_count": self._truncation_count,
            "last_dropped_messages": self._last_dropped_messages,
            "last_dropped_protected_turns": self._last_dropped_protected_turns,
            "last_input_tokens": self._last_input_tokens,
        }
        return data
