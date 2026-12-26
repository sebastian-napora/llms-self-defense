"""Deterministic tool allowlist. Model-proposed tool calls are checked here before anything else.

A tool call is accepted only if the tool is allowlisted and its arguments validate against the
tool's JSON schema. Validation is purely mechanical - no model is consulted.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from selfdefense.types import ToolCall


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _denied(value: Any, denied: list[Any]) -> bool:
    """Compare canonical forms, so DC01, dc01. and dc01.corp.example all match a denied "dc01"."""
    if not isinstance(value, str):
        return value in denied
    text = value.strip().rstrip(".").casefold()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    for entry in denied:
        entry = str(entry).strip().rstrip(".").casefold()
        if ip is not None:
            try:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
                continue
            except ValueError:
                pass
        if text == entry or ("." not in entry and text.split(".")[0] == entry):
            return True
    return False


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    requires_approval: bool = True
    # Never allowed for these arguments. Host names match with or without domain; IPs match CIDRs.
    deny_values: dict[str, list[Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        Draft202012Validator.check_schema(self.parameters)
        self._validator = Draft202012Validator(self.parameters, format_checker=FormatChecker())

    def openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {"name": self.name, "description": self.description, "parameters": self.parameters},
        }

    def validate(self, args: dict[str, Any]) -> list[str]:
        errors = [e.message for e in self._validator.iter_errors(args)]
        for arg, denied in self.deny_values.items():
            if arg in args and _denied(args[arg], denied):
                errors.append(f"{arg}={args[arg]!r} is on the deny list")
        errors += [f"{k}: control characters are not allowed" for k, v in args.items()
                   if isinstance(v, str) and _CONTROL.search(v.replace("\n", "") if len(v) > 300 else v)]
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
