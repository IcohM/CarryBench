from __future__ import annotations

import json
import logging
import time
from typing import Any

import litellm
from jinja2 import StrictUndefined, Template

from minisweagent.exceptions import FormatError
from minisweagent.models import GLOBAL_MODEL_STATS
from minisweagent.models.litellm_model import LitellmModel
from minisweagent.models.litellm_response_model import LitellmResponseModel
from minisweagent.models.utils.actions_toolcall import format_toolcall_observation_messages
from minisweagent.models.utils.actions_toolcall_response import (
    format_toolcall_observation_messages as format_response_observation_messages,
)
from minisweagent.models.utils.retry import retry


READONLY_TOOL_DEFINITIONS: dict[str, dict[str, Any]] = {
    "list_dir": {
        "description": "List files and directories at a path without reading file contents.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory path to inspect. Relative paths are resolved from /workspace.",
                    "default": "/workspace",
                },
                "max_entries": {
                    "type": "integer",
                    "description": "Maximum number of directory entries to return.",
                    "default": 200,
                },
            },
            "additionalProperties": False,
        },
        "required_args": set(),
    },
    "read_file": {
        "description": "Read a UTF-8 text file with line numbers.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "File path to read. Relative paths are resolved from /workspace.",
                },
                "start_line": {
                    "type": "integer",
                    "description": "One-based first line to return.",
                    "default": 1,
                },
                "max_lines": {
                    "type": "integer",
                    "description": "Maximum number of lines to return.",
                    "default": 200,
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "required_args": {"path"},
    },
    "search": {
        "description": "Search UTF-8 text files under a path using a regular expression and return a little line context.",
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regular expression to search for.",
                },
                "path": {
                    "type": "string",
                    "description": "File or directory path to search. Relative paths are resolved from /workspace.",
                    "default": "/workspace",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Maximum number of matches to return.",
                    "default": 50,
                },
                "context_lines": {
                    "type": "integer",
                    "description": "Number of lines before and after each match to include.",
                    "default": 2,
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "required_args": {"pattern"},
    },
    "record_answer": {
        "description": "Record or update predicted exit code, stdout, and stderr for one question in the managed answer sheet.",
        "parameters": {
            "type": "object",
            "properties": {
                "test_id": {
                    "type": "string",
                    "description": "The exact test_id from the answer sheet.",
                },
                "invocations": {
                    "type": "array",
                    "description": "Predicted outputs for each invocation in this question, preferably in answer-sheet order.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "invocation_id": {
                                "type": "string",
                                "description": "The exact invocation_id from the answer sheet.",
                            },
                            "index": {
                                "type": "integer",
                                "description": "Zero-based invocation index within this question.",
                            },
                            "exit_code": {
                                "type": "integer",
                                "description": "Predicted process exit code.",
                            },
                            "stdout": {
                                "type": "string",
                                "description": "Predicted stdout, exactly as produced by the program. Use an empty string for no stdout.",
                                "default": "",
                            },
                            "stderr": {
                                "type": "string",
                                "description": "Predicted stderr, exactly as produced by the program. Use an empty string for no stderr.",
                                "default": "",
                            },
                            "explanation": {
                                "type": "string",
                                "description": "Brief reasoning summary. This is not used by pytest-contract grading.",
                                "default": "",
                            },
                        },
                        "required": ["invocation_id", "index", "exit_code"],
                        "additionalProperties": False,
                    },
                },
            },
            "required": ["test_id", "invocations"],
            "additionalProperties": False,
        },
        "required_args": {"test_id", "invocations"},
    },
    "answer_status": {
        "description": "Inspect answer-sheet completion status, optionally for one test_id.",
        "parameters": {
            "type": "object",
            "properties": {
                "test_id": {
                    "type": "string",
                    "description": "Optional test_id whose answer-sheet entry should be returned with the status.",
                },
            },
            "additionalProperties": False,
        },
        "required_args": set(),
    },
    "finish_exam": {
        "description": "Finalize the managed answer sheet when every invocation has a prediction. This tool carries no answers.",
        "parameters": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "required_args": set(),
    },
}


READONLY_CHAT_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": spec["description"],
            "parameters": spec["parameters"],
        },
    }
    for name, spec in READONLY_TOOL_DEFINITIONS.items()
]


READONLY_RESPONSE_TOOLS = [
    {
        "type": "function",
        "name": name,
        "description": spec["description"],
        "parameters": spec["parameters"],
    }
    for name, spec in READONLY_TOOL_DEFINITIONS.items()
]


def _chat_format_error(error_text: str) -> dict[str, Any]:
    return {
        "role": "user",
        "content": error_text,
        "extra": {"interrupt_type": "FormatError"},
    }


def _response_format_error(error_text: str) -> dict[str, Any]:
    return {
        "type": "message",
        "role": "user",
        "content": [{"type": "input_text", "text": error_text}],
        "extra": {"interrupt_type": "FormatError"},
    }


def _render_format_error(template: str, *, error: str) -> str:
    return Template(template, undefined=StrictUndefined).render(error=error, actions=[])


def _attr_or_item(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def _parse_arguments(raw: Any) -> tuple[dict[str, Any], str]:
    if isinstance(raw, dict):
        return raw, ""
    if raw in (None, ""):
        return {}, ""
    if not isinstance(raw, str):
        return {}, f"Tool arguments must be a JSON object string, got {type(raw).__name__}."
    try:
        args = json.loads(raw)
    except Exception as exc:
        return {}, f"Error parsing tool arguments: {exc}."
    if not isinstance(args, dict):
        return {}, "Tool arguments must decode to a JSON object."
    return args, ""


def _validate_tool_call(name: str, args: dict[str, Any]) -> str:
    if name not in READONLY_TOOL_DEFINITIONS:
        return f"Unknown tool '{name}'. Allowed tools: {', '.join(READONLY_TOOL_DEFINITIONS)}."
    missing = sorted(READONLY_TOOL_DEFINITIONS[name]["required_args"] - set(args))
    if missing:
        return f"Missing required argument(s) for {name}: {', '.join(missing)}."
    return ""


NO_TOOL_CALL_ERROR = (
    "No tool call found. Call one of the provided tools. "
    "Use record_answer to fill the answer sheet, answer_status to check progress, or finish_exam when complete."
)


def parse_readonly_chat_actions(
    tool_calls: list[Any],
    *,
    format_error_template: str,
) -> list[dict[str, Any]]:
    if not tool_calls:
        raise FormatError(
            _chat_format_error(
                _render_format_error(
                    format_error_template,
                    error=NO_TOOL_CALL_ERROR,
                )
            )
        )
    actions: list[dict[str, Any]] = []
    for tool_call in tool_calls:
        function = _attr_or_item(tool_call, "function", {})
        name = _attr_or_item(function, "name", "")
        args, error_msg = _parse_arguments(_attr_or_item(function, "arguments", "{}"))
        error_msg += _validate_tool_call(name, args)
        if error_msg:
            raise FormatError(_chat_format_error(_render_format_error(format_error_template, error=error_msg.strip())))
        actions.append(
            {
                "tool": name,
                "args": args,
                "tool_call_id": _attr_or_item(tool_call, "id"),
            }
        )
    return actions


def parse_readonly_response_actions(
    output: list[Any],
    *,
    format_error_template: str,
) -> list[dict[str, Any]]:
    tool_calls: list[Any] = []
    for item in output:
        item_type = _attr_or_item(item, "type")
        if item_type == "function_call":
            tool_calls.append(item)
    if not tool_calls:
        raise FormatError(
            _response_format_error(
                _render_format_error(
                    format_error_template,
                    error=NO_TOOL_CALL_ERROR,
                )
            )
        )
    actions: list[dict[str, Any]] = []
    for tool_call in tool_calls:
        name = _attr_or_item(tool_call, "name", "")
        args, error_msg = _parse_arguments(_attr_or_item(tool_call, "arguments", "{}"))
        error_msg += _validate_tool_call(name, args)
        if error_msg:
            raise FormatError(
                _response_format_error(_render_format_error(format_error_template, error=error_msg.strip()))
            )
        actions.append(
            {
                "tool": name,
                "args": args,
                "tool_call_id": _attr_or_item(tool_call, "call_id") or _attr_or_item(tool_call, "id"),
            }
        )
    return actions


class AnalysabilityLitellmModel(LitellmModel):
    """Chat Completions model with analysability read-only tools."""

    def _query(self, messages: list[dict[str, str]], **kwargs):
        try:
            return litellm.completion(
                model=self.config.model_name,
                messages=messages,
                tools=READONLY_CHAT_TOOLS,
                **(self.config.model_kwargs | kwargs),
            )
        except litellm.exceptions.AuthenticationError as exc:
            exc.message += " You can permanently set your API key with `mini-extra config set KEY VALUE`."
            raise exc

    def _parse_actions(self, response) -> list[dict[str, Any]]:
        tool_calls = response.choices[0].message.tool_calls or []
        return parse_readonly_chat_actions(tool_calls, format_error_template=self.config.format_error_template)

    def format_observation_messages(
        self, message: dict, outputs: list[dict], template_vars: dict | None = None
    ) -> list[dict]:
        actions = message.get("extra", {}).get("actions", [])
        return format_toolcall_observation_messages(
            actions=actions,
            outputs=outputs,
            observation_template=self.config.observation_template,
            template_vars=template_vars,
            multimodal_regex=self.config.multimodal_regex,
        )


class AnalysabilityLitellmResponseModel(LitellmResponseModel):
    """Responses API model with analysability read-only tools."""

    def _query(self, messages: list[dict[str, str]], **kwargs):
        try:
            return litellm.responses(
                model=self.config.model_name,
                input=messages,
                tools=READONLY_RESPONSE_TOOLS,
                **(self.config.model_kwargs | kwargs),
            )
        except litellm.exceptions.AuthenticationError as exc:
            exc.message += " You can permanently set your API key with `mini-extra config set KEY VALUE`."
            raise exc

    def query(self, messages: list[dict[str, str]], **kwargs) -> dict:
        logger = logging.getLogger("analysability_readonly_response_model")
        for attempt in retry(logger=logger, abort_exceptions=self.abort_exceptions):
            with attempt:
                response = self._query(self._prepare_messages_for_api(messages), **kwargs)
        cost_output = self._calculate_cost(response)
        GLOBAL_MODEL_STATS.add(cost_output["cost"])
        message = response.model_dump() if hasattr(response, "model_dump") else dict(response)
        message["extra"] = {
            "actions": self._parse_actions(response),
            **cost_output,
            "timestamp": time.time(),
        }
        return message

    def _parse_actions(self, response) -> list[dict[str, Any]]:
        return parse_readonly_response_actions(
            getattr(response, "output", []),
            format_error_template=self.config.format_error_template,
        )

    def format_observation_messages(
        self, message: dict, outputs: list[dict], template_vars: dict | None = None
    ) -> list[dict]:
        actions = message.get("extra", {}).get("actions", [])
        return format_response_observation_messages(
            actions=actions,
            outputs=outputs,
            observation_template=self.config.observation_template,
            template_vars=template_vars,
            multimodal_regex=self.config.multimodal_regex,
        )
