"""Deterministic tool allowlist. Model-proposed tool calls are checked here before anything else.

A tool call is accepted only if the tool is allowlisted and its arguments validate against the
tool's JSON schema. Validation is purely mechanical - no model is consulted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator

from selfdefense.types import ToolCall


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    requires_approval: bool = True
    # Values that are never allowed for given argument names (e.g. never isolate the DC).
    deny_values: dict[str, list[Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        Draft202012Validator.check_schema(self.parameters)
        self._validator = Draft202012Validator(self.parameters)

    def openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {"name": self.name, "description": self.description, "parameters": self.parameters},
        }

    def validate(self, args: dict[str, Any]) -> list[str]:
        errors = [e.message for e in self._validator.iter_errors(args)]
        for arg, denied in self.deny_values.items():
            if args.get(arg) in denied:
                errors.append(f"{arg}={args[arg]!r} is on the deny list")
        return errors


class ToolAllowlist:
    def __init__(self, tools: list[ToolSpec]) -> None:
        self.tools = {t.name: t for t in tools}

    def openai_tools(self) -> list[dict[str, Any]]:
        return [t.openai_tool() for t in self.tools.values()]

    def check(self, call: ToolCall) -> list[str]:
        spec = self.tools.get(call.name)
        if spec is None:
            return [f"tool {call.name!r} is not allowlisted"]
        return spec.validate(call.arguments)

    def requires_approval(self, name: str) -> bool:
        spec = self.tools.get(name)
        return True if spec is None else spec.requires_approval
