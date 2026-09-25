"""Structured tool model adapters for the testability Stage2 agent.

The testability protocol deliberately does not expose mini-swe-agent's shell
tool.  This module is the model-side half of that boundary: it publishes the
seven protocol tools and turns provider responses into mini-swe action
dictionaries.  The environment/dispatcher is responsible for enforcing the
filesystem and execution semantics after an action has been parsed.

The parser is intentionally strict.  Provider SDKs sometimes hand us either a
JSON string or an already-decoded mapping, so both representations are
accepted, but the decoded value must still satisfy the complete tool schema.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from string import Template as StringTemplate
from typing import Any

import litellm
from jinja2 import StrictUndefined, Template

from .execution_meter import FORWARDED_ENV_NAMES

from minisweagent.exceptions import FormatError
from minisweagent.models.litellm_model import LitellmModel
from minisweagent.models.litellm_response_model import LitellmResponseModel
from minisweagent.models.utils.actions_toolcall import format_toolcall_observation_messages
from minisweagent.models.utils.actions_toolcall_response import (
    format_toolcall_observation_messages as format_response_observation_messages,
)


# Keep this list in one place.  The dispatcher and admission code can hash it
# without importing provider-specific model classes.
TESTABILITY_TOOL_NAMES = (
    "list_files",
    "read_file",
    "search_source",
    "edit_test_file",
    "run_candidate",
    "run_harness",
    "submit_tests",
)


def _string_schema(description: str, *, min_length: int = 0, max_length: int | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "string", "description": description}
    if min_length:
        schema["minLength"] = min_length
    if max_length is not None:
        schema["maxLength"] = max_length
    return schema


def _integer_schema(description: str, *, minimum: int | None = None, maximum: int | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "integer", "description": description}
    if minimum is not None:
        schema["minimum"] = minimum
    if maximum is not None:
        schema["maximum"] = maximum
    return schema


def _array_schema(
    description: str,
    items: dict[str, Any],
    *,
    min_items: int | None = None,
    max_items: int | None = None,
) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "array", "description": description, "items": items}
    if min_items is not None:
        schema["minItems"] = min_items
    if max_items is not None:
        schema["maxItems"] = max_items
    return schema


_PATH = _string_schema("A virtual path relative to the selected namespace.", min_length=1, max_length=1024)
_SHA256 = {
    "type": "string",
    "description": "Expected SHA-256 of the existing regular file, for compare-and-swap writes.",
    "pattern": r"^[0-9a-fA-F]{64}$",
}

_FIXTURE_FILE = {
    "type": "object",
    "properties": {
        "path": _PATH,
        "content": _string_schema("File contents, encoded according to encoding.", max_length=1_048_576),
        "encoding": {
            "type": "string",
            "enum": ["utf-8", "base64"],
            "default": "utf-8",
        },
    },
    "required": ["path", "content"],
    "additionalProperties": False,
}

_FIXTURE_SYMLINK = {
    "type": "object",
    "properties": {
        "path": _PATH,
        "target": _string_schema("Relative target inside the fixture root.", min_length=1, max_length=1024),
    },
    "required": ["path", "target"],
    "additionalProperties": False,
}

_FIXTURE = {
    "type": "object",
    "properties": {
        "directories": _array_schema(
            "Directories to create before the candidate starts.",
            _PATH,
            max_items=100,
        ),
        "files": _array_schema(
            "Regular files to create before the candidate starts.",
            _FIXTURE_FILE,
            max_items=100,
        ),
        "symlinks": _array_schema(
            "Relative symlinks to create inside the fixture root.",
            _FIXTURE_SYMLINK,
            max_items=100,
        ),
    },
    "additionalProperties": False,
}


# This is the public contract.  Keep descriptions useful to the model, but do
# not mention hidden paths, golden observations, or host-side implementation
# details.
TESTABILITY_TOOL_DEFINITIONS: dict[str, dict[str, Any]] = {
    "list_files": {
        "description": "List files and directories in the source or current test namespace.",
        "parameters": {
            "type": "object",
            "properties": {
                "namespace": {
                    "type": "string",
                    "enum": ["source", "tests"],
                    "description": "The read-only source tree or your current test submission.",
                },
                "path": _PATH,
                "max_entries": {
                    **_integer_schema("Maximum entries to return.", minimum=1, maximum=1000),
                    "default": 200,
                },
            },
            "required": ["namespace", "path"],
            "additionalProperties": False,
        },
    },
    "read_file": {
        "description": "Read a bounded UTF-8 text slice from the source or current test namespace.",
        "parameters": {
            "type": "object",
            "properties": {
                "namespace": {
                    "type": "string",
                    "enum": ["source", "tests"],
                    "description": "The read-only source tree or your current test submission.",
                },
                "path": _PATH,
                "start_line": {
                    **_integer_schema("One-based first line to return.", minimum=1, maximum=10_000_000),
                    "default": 1,
                },
                "max_lines": {
                    **_integer_schema("Maximum lines to return.", minimum=1, maximum=1000),
                    "default": 200,
                },
            },
            "required": ["namespace", "path"],
            "additionalProperties": False,
        },
    },
    "search_source": {
        "description": "Search source text and return bounded matching lines with context.",
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": _string_schema("A regular-expression pattern.", min_length=1, max_length=512),
                "path": _PATH,
                "max_results": {
                    **_integer_schema("Maximum matching lines to return.", minimum=1, maximum=500),
                    "default": 50,
                },
                "context_lines": {
                    **_integer_schema("Lines of context on either side of a match.", minimum=0, maximum=5),
                    "default": 2,
                },
            },
            "required": ["pattern", "path"],
            "additionalProperties": False,
        },
    },
    "edit_test_file": {
        "description": "Atomically write or delete a file in the test submission namespace.",
        "parameters": {
            "type": "object",
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": ["write", "delete"],
                    "description": "Whether to replace a regular test file or delete it.",
                },
                "path": _PATH,
                "content": _string_schema("New file content; required for write.", max_length=2_000_000),
                "encoding": {
                    "type": "string",
                    "enum": ["utf-8", "base64"],
                    "default": "utf-8",
                },
                "expected_sha256": _SHA256,
            },
            "required": ["operation", "path"],
            "additionalProperties": False,
        },
    },
    "run_candidate": {
        "description": "Run the fixed Stage1 candidate once with declared arguments, input, environment, and fixture.",
        "parameters": {
            "type": "object",
            "properties": {
                "args": _array_schema(
                    "Arguments after the fixed candidate argv[0]. Use an empty array to run without arguments.",
                    _string_schema("One argument.", max_length=4096),
                    min_items=0,
                    max_items=64,
                ),
                "stdin": {
                    **_string_schema("Standard input, encoded according to stdin_encoding.", max_length=1_048_576),
                    "default": "",
                },
                "stdin_encoding": {
                    "type": "string",
                    "enum": ["utf-8", "base64"],
                    "default": "utf-8",
                },
                "stdin_mode": {
                    "type": "string",
                    "description": (
                        "Use pipe for declared stdin bytes, null for /dev/null, "
                        "or tty_eof for a pseudoterminal that immediately yields EOF. "
                        "When omitted, stdin presence selects pipe and absence selects null."
                    ),
                    "enum": ["pipe", "null", "tty_eof"],
                },
                "cwd": {
                    **_string_schema(
                        "Working directory relative to the managed fixture root; use . for the root.",
                        min_length=1,
                        max_length=1024,
                    ),
                    "default": ".",
                },
                "env": {
                    "type": "object",
                    "description": (
                        "Optional variables from the fixed public allowlist. "
                        "HOME, XDG_CONFIG_HOME, PATH, and Lua paths must remain "
                        "inside the managed fixture workspace; startup hooks and "
                        "library injection are rejected."
                    ),
                    "properties": {
                        name: _string_schema(
                            f"Allowed value for {name}.", max_length=16_384
                        )
                        for name in sorted(FORWARDED_ENV_NAMES)
                    },
                    "additionalProperties": False,
                },
                "timeout": {
                    "type": "number",
                    "minimum": 0.05,
                    "maximum": 60.0,
                    "default": 10.0,
                },
                "fixture": _FIXTURE,
            },
            "required": ["args"],
            "additionalProperties": False,
        },
    },
    "run_harness": {
        "description": (
            "Run the fixed test harness for the current test revision. The response "
            "reports actual candidate starts and remaining candidate/harness capacity; "
            "check those fields before another execution."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "expected_revision": {
                    **_integer_schema("Optional revision compare-and-swap guard.", minimum=0, maximum=2_000_000_000),
                },
            },
            "additionalProperties": False,
        },
    },
    "submit_tests": {
        "description": "Validate and irreversibly submit the current test revision.",
        "parameters": {
            "type": "object",
            "properties": {
                "expected_revision": {
                    **_integer_schema("Optional revision compare-and-swap guard.", minimum=0, maximum=2_000_000_000),
                },
            },
            "additionalProperties": False,
        },
    },
}


def _as_chat_tool(name: str, spec: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": spec["description"],
            "parameters": spec["parameters"],
        },
    }


def _as_response_tool(name: str, spec: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "type": "function",
        "name": name,
        "description": spec["description"],
        "parameters": spec["parameters"],
    }


TESTABILITY_CHAT_TOOLS = [_as_chat_tool(name, TESTABILITY_TOOL_DEFINITIONS[name]) for name in TESTABILITY_TOOL_NAMES]
TESTABILITY_RESPONSE_TOOLS = [
    _as_response_tool(name, TESTABILITY_TOOL_DEFINITIONS[name]) for name in TESTABILITY_TOOL_NAMES
]

# Short aliases are useful to callers that treat all provider schemas as one
# protocol object.  The explicit names above remain the canonical API.
TOOL_DEFINITIONS = TESTABILITY_TOOL_DEFINITIONS
CHAT_TOOLS = TESTABILITY_CHAT_TOOLS
RESPONSE_TOOLS = TESTABILITY_RESPONSE_TOOLS


def _attr_or_item(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _validate_schema(value: Any, schema: Mapping[str, Any], *, path: str = "$", root: Any = None) -> list[str]:
    """Validate the small JSON-Schema subset used by our tool contract.

    Keeping this validator local makes model admission deterministic even when
    the optional jsonschema package is not installed in a worker image.
    """

    if root is None:
        root = value
    errors: list[str] = []
    if "oneOf" in schema:
        matches = [not _validate_schema(value, branch, path=path, root=root) for branch in schema["oneOf"]]
        if sum(matches) != 1:
            errors.append(f"{path} does not match exactly one allowed schema")
            return errors
        return errors
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path} must equal {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path} must be one of {schema['enum']!r}")

    expected = schema.get("type")
    type_ok = True
    if expected == "object":
        type_ok = isinstance(value, Mapping)
    elif expected == "array":
        type_ok = isinstance(value, list)
    elif expected == "string":
        type_ok = isinstance(value, str)
    elif expected == "integer":
        type_ok = type(value) is int
    elif expected == "number":
        type_ok = _is_number(value)
    elif expected == "boolean":
        type_ok = type(value) is bool
    elif expected == "null":
        type_ok = value is None
    if expected and not type_ok:
        return [f"{path} must be {expected}"]

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path} is shorter than {schema['minLength']} characters")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path} is longer than {schema['maxLength']} characters")
        if "pattern" in schema:
            try:
                matched = re.fullmatch(schema["pattern"], value) is not None
            except re.error:
                matched = False
            if not matched:
                errors.append(f"{path} has an invalid format")
    if expected in {"integer", "number"} and type_ok:
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path} is below the minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path} is above the maximum {schema['maximum']}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path} has fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path} has more than {schema['maxItems']} items")
        item_schema = schema.get("items")
        if item_schema:
            for index, item in enumerate(value):
                errors.extend(_validate_schema(item, item_schema, path=f"{path}[{index}]", root=root))
    if isinstance(value, Mapping):
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        for key in required:
            if key not in value:
                errors.append(f"{path}.{key} is required")
        additional = schema.get("additionalProperties", True)
        for key, item in value.items():
            if not isinstance(key, str):
                errors.append(f"{path} contains a non-string property name")
                continue
            if key in properties:
                errors.extend(_validate_schema(item, properties[key], path=f"{path}.{key}", root=root))
            elif additional is False:
                errors.append(f"{path} contains unexpected property {key!r}")
            elif isinstance(additional, Mapping):
                errors.extend(_validate_schema(item, additional, path=f"{path}.{key}", root=root))
    return errors


def _validate_tool_args(name: str, args: Mapping[str, Any]) -> str:
    spec = TESTABILITY_TOOL_DEFINITIONS.get(name)
    if spec is None:
        return f"Unknown tool {name!r}. Allowed tools: {', '.join(TESTABILITY_TOOL_NAMES)}."
    errors = _validate_schema(args, spec["parameters"])
    # Conditional requirements are kept explicit because they produce much
    # clearer provider-facing errors than a broad oneOf schema.
    if name == "edit_test_file":
        operation = args.get("operation")
        if operation == "write" and "content" not in args:
            errors.append("$.content is required when operation is 'write'")
        if operation == "delete" and "content" in args:
            errors.append("$.content is not allowed when operation is 'delete'")
        if operation == "delete" and "encoding" in args:
            errors.append("$.encoding is not allowed when operation is 'delete'")
    if errors:
        return "; ".join(errors)
    return ""


def _parse_arguments(raw: Any) -> tuple[dict[str, Any] | None, str]:
    if isinstance(raw, Mapping):
        # Convert provider-specific mapping classes into a plain JSON-like dict
        # before validation; nested values remain subject to the schema.
        args = dict(raw)
    elif isinstance(raw, str):
        if not raw.strip():
            return None, "Tool arguments must be a non-empty JSON object."
        try:
            def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                value: dict[str, Any] = {}
                for key, item in pairs:
                    if key in value:
                        raise ValueError(f"duplicate property {key!r}")
                    value[key] = item
                return value

            args = json.loads(
                raw,
                object_pairs_hook=strict_object,
                parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)),
            )
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            return None, f"Error parsing tool arguments as JSON: {exc}."
        if not isinstance(args, dict):
            return None, "Tool arguments must decode to a JSON object."
    else:
        return None, f"Tool arguments must be a JSON object string, got {type(raw).__name__}."
    return args, ""


def _render_format_error(template: str, *, error: str) -> str:
    try:
        return Template(template, undefined=StrictUndefined).render(error=error, actions=[])
    except Exception:
        # A malformed custom template must not hide the protocol error.
        try:
            return StringTemplate(template).safe_substitute(error=error, actions=[])
        except Exception:
            return error


def _chat_format_error(error_text: str) -> dict[str, Any]:
    return {"role": "user", "content": error_text, "extra": {"interrupt_type": "FormatError"}}


def _response_format_error(error_text: str) -> dict[str, Any]:
    return {
        "type": "message",
        "role": "user",
        "content": [{"type": "input_text", "text": error_text}],
        "extra": {"interrupt_type": "FormatError"},
    }


NO_TOOL_CALL_ERROR = (
    "No tool call found. Call one of the provided testability tools: "
    f"{', '.join(TESTABILITY_TOOL_NAMES)}."
)


def _raise_chat(error: str, format_error_template: str) -> None:
    raise FormatError(_chat_format_error(_render_format_error(format_error_template, error=error)))


def _raise_response(error: str, format_error_template: str) -> None:
    raise FormatError(_response_format_error(_render_format_error(format_error_template, error=error)))


def _parse_one_action(
    *,
    name: Any,
    raw_arguments: Any,
    call_id: Any,
    format_error_template: str,
    response_api: bool,
) -> dict[str, Any]:
    if not isinstance(name, str) or not name:
        error = "Tool call is missing a string function name."
        (_raise_response if response_api else _raise_chat)(error, format_error_template)
    if not isinstance(call_id, str) or not call_id:
        error = "Tool call is missing a non-empty string call id."
        (_raise_response if response_api else _raise_chat)(error, format_error_template)
    args, parse_error = _parse_arguments(raw_arguments)
    if parse_error:
        (_raise_response if response_api else _raise_chat)(parse_error, format_error_template)
    assert args is not None
    validation_error = _validate_tool_args(name, args)
    if validation_error:
        (_raise_response if response_api else _raise_chat)(validation_error, format_error_template)
    action: dict[str, Any] = {"tool": name, "args": args}
    action["tool_call_id"] = call_id
    return action


def _first_choice(response: Any) -> Any:
    choices = _attr_or_item(response, "choices")
    if not isinstance(choices, Sequence) or isinstance(choices, (str, bytes)) or not choices:
        return None
    return choices[0]


def parse_testability_chat_actions(
    tool_calls_or_response: Any,
    *,
    format_error_template: str = "{{ error }}",
) -> list[dict[str, Any]]:
    """Parse Chat Completions tool calls into mini-swe action dictionaries.

    Callers may pass the raw ``response.choices[0].message.tool_calls`` list
    (the form used by the analysability adapter) or a complete response object,
    which makes the helper convenient in unit tests and custom model wrappers.
    """

    tool_calls = tool_calls_or_response
    choice = _first_choice(tool_calls_or_response)
    if choice is not None:
        message = _attr_or_item(choice, "message")
        tool_calls = _attr_or_item(message, "tool_calls")
    if not isinstance(tool_calls, Sequence) or isinstance(tool_calls, (str, bytes)) or not tool_calls:
        _raise_chat(NO_TOOL_CALL_ERROR, format_error_template)
    actions: list[dict[str, Any]] = []
    for index, tool_call in enumerate(tool_calls):
        function = _attr_or_item(tool_call, "function")
        if function is None:
            _raise_chat(f"Tool call {index} is missing its function object.", format_error_template)
        name = _attr_or_item(function, "name")
        raw_args = _attr_or_item(function, "arguments")
        call_id = _attr_or_item(tool_call, "id")
        actions.append(
            _parse_one_action(
                name=name,
                raw_arguments=raw_args,
                call_id=call_id,
                format_error_template=format_error_template,
                response_api=False,
            )
        )
    return actions


def parse_testability_response_actions(
    output_or_response: Any,
    *,
    format_error_template: str = "{{ error }}",
) -> list[dict[str, Any]]:
    """Parse Responses API function-call output into mini-swe actions."""

    output = _attr_or_item(output_or_response, "output", output_or_response)
    if not isinstance(output, Sequence) or isinstance(output, (str, bytes)):
        _raise_response(NO_TOOL_CALL_ERROR, format_error_template)
    function_calls = [item for item in output if _attr_or_item(item, "type") == "function_call"]
    if not function_calls:
        _raise_response(NO_TOOL_CALL_ERROR, format_error_template)
    actions: list[dict[str, Any]] = []
    for index, tool_call in enumerate(function_calls):
        name = _attr_or_item(tool_call, "name")
        raw_args = _attr_or_item(tool_call, "arguments")
        call_id = _attr_or_item(tool_call, "call_id") or _attr_or_item(tool_call, "id")
        if name is None:
            _raise_response(f"Function call {index} is missing its name.", format_error_template)
        actions.append(
            _parse_one_action(
                name=name,
                raw_arguments=raw_args,
                call_id=call_id,
                format_error_template=format_error_template,
                response_api=True,
            )
        )
    return actions


# Backward-friendly names used by a few workflow call sites and by external
# smoke tests.  The explicit ``parse_testability_*`` names are canonical.
parse_chat_actions = parse_testability_chat_actions
parse_response_actions = parse_testability_response_actions


def _redact_serialized_model_config(payload: Any) -> dict[str, Any]:
    """Keep only non-secret model identity fields in persisted trajectories."""

    info = payload.get("info") if isinstance(payload, Mapping) else None
    config = info.get("config") if isinstance(info, Mapping) else None
    model = config.get("model") if isinstance(config, Mapping) else None
    model_type = config.get("model_type") if isinstance(config, Mapping) else None
    public_model: dict[str, Any] = {"model_kwargs_redacted": True}
    if isinstance(model, Mapping):
        for key in ("model_name", "cost_tracking", "set_cache_control"):
            value = model.get(key)
            if value is None or isinstance(value, (str, int, float, bool)):
                public_model[key] = value
    return {
        "info": {
            "config": {
                "model": public_model,
                "model_type": str(model_type or "carrybench_testability.structured_model"),
            }
        }
    }


class TestabilityLitellmModel(LitellmModel):
    """Chat Completions model with only testability protocol tools."""

    def _query(self, messages: list[dict[str, Any]], **kwargs: Any):
        params = dict(self.config.model_kwargs)
        params.update(kwargs)
        params["tools"] = TESTABILITY_CHAT_TOOLS
        try:
            return litellm.completion(model=self.config.model_name, messages=messages, **params)
        except litellm.exceptions.AuthenticationError as exc:
            exc.message += " You can permanently set your API key with `mini-extra config set KEY VALUE`."
            raise

    def _parse_actions(self, response: Any) -> list[dict[str, Any]]:
        choice = _first_choice(response)
        message = _attr_or_item(choice, "message") if choice is not None else None
        tool_calls = _attr_or_item(message, "tool_calls") if message is not None else None
        return parse_testability_chat_actions(
            tool_calls,
            format_error_template=self.config.format_error_template,
        )

    def format_observation_messages(
        self,
        message: dict[str, Any],
        outputs: list[dict[str, Any]],
        template_vars: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        actions = message.get("extra", {}).get("actions", [])
        return format_toolcall_observation_messages(
            actions=actions,
            outputs=outputs,
            observation_template=self.config.observation_template,
            template_vars=template_vars,
            multimodal_regex=self.config.multimodal_regex,
        )

    def serialize(self) -> dict[str, Any]:
        """Persist model identity without request kwargs or credentials."""

        payload = super().serialize()
        return _redact_serialized_model_config(payload)


class TestabilityLitellmResponseModel(LitellmResponseModel):
    """Responses API model with only testability protocol tools."""

    def _query(self, messages: list[dict[str, Any]], **kwargs: Any):
        params = dict(self.config.model_kwargs)
        params.update(kwargs)
        params["tools"] = TESTABILITY_RESPONSE_TOOLS
        try:
            return litellm.responses(model=self.config.model_name, input=messages, **params)
        except litellm.exceptions.AuthenticationError as exc:
            exc.message += " You can permanently set your API key with `mini-extra config set KEY VALUE`."
            raise

    def _parse_actions(self, response: Any) -> list[dict[str, Any]]:
        return parse_testability_response_actions(
            _attr_or_item(response, "output", []),
            format_error_template=self.config.format_error_template,
        )

    def format_observation_messages(
        self,
        message: dict[str, Any],
        outputs: list[dict[str, Any]],
        template_vars: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        actions = message.get("extra", {}).get("actions", [])
        return format_response_observation_messages(
            actions=actions,
            outputs=outputs,
            observation_template=self.config.observation_template,
            template_vars=template_vars,
            multimodal_regex=self.config.multimodal_regex,
        )

    def serialize(self) -> dict[str, Any]:
        """Persist model identity without request kwargs or credentials."""

        payload = super().serialize()
        return _redact_serialized_model_config(payload)


# Names that mirror the naming used in the analysability workflow.
TestabilityModel = TestabilityLitellmModel
TestabilityResponseModel = TestabilityLitellmResponseModel


__all__ = [
    "CHAT_TOOLS",
    "RESPONSE_TOOLS",
    "TESTABILITY_CHAT_TOOLS",
    "TESTABILITY_RESPONSE_TOOLS",
    "TESTABILITY_TOOL_DEFINITIONS",
    "TESTABILITY_TOOL_NAMES",
    "TOOL_DEFINITIONS",
    "TestabilityLitellmModel",
    "TestabilityLitellmResponseModel",
    "TestabilityModel",
    "TestabilityResponseModel",
    "parse_chat_actions",
    "parse_response_actions",
    "parse_testability_chat_actions",
    "parse_testability_response_actions",
]
