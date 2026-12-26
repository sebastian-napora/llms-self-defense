"""Output verification: deterministic allowlist first, then model-based checks (Granite Guardian).

Runs on every model response before it leaves the gateway:
  * text responses   -> harm check (and groundedness when documents were supplied)
  * proposed actions -> allowlist + JSON-schema validation, then a function-call risk check
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from selfdefense.guards.base import Guard
from selfdefense.tools import ToolAllowlist
from selfdefense.types import GuardInput, GuardResult, Source, ToolCall


@dataclass
class OutputVerdict:
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    results: list[GuardResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class ToolVerdict:
    call: ToolCall
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    results: list[GuardResult] = field(default_factory=list)


class OutputVerifier:
    def __init__(
        self,
        allowlist: ToolAllowlist,
        response_guards: list[Guard] | None = None,
        groundedness_guard: Guard | None = None,
        tool_call_guard: Guard | None = None,
        *,
        fail_closed: bool = True,
        timeout_s: float = 30.0,
    ) -> None:
        self.allowlist = allowlist
        self.response_guards = response_guards or []
        self.groundedness_guard = groundedness_guard
        self.tool_call_guard = tool_call_guard
        self.fail_closed = fail_closed
        self.timeout_s = timeout_s

    async def _safe(self, guard: Guard, item: GuardInput) -> GuardResult:
        try:
            return await asyncio.wait_for(guard.check(item), guard.timeout_s or self.timeout_s)
        except Exception as exc:
            return GuardResult(guard=guard.name, flagged=self.fail_closed, score=1.0 if self.fail_closed else 0.0,
                               error=f"{type(exc).__name__}: {exc}")

    async def verify_response(self, prompt: str, response: str, documents: list[str] | None = None) -> OutputVerdict:
        if not response.strip():
            return OutputVerdict(allowed=True)
        item = GuardInput(text=response, prompt=prompt, source=Source.ASSISTANT)
        checks = [self._safe(g, item) for g in self.response_guards]
        grounded = bool(documents and self.groundedness_guard)
        if grounded:
            checks.append(self._safe(self.groundedness_guard, item.model_copy(update={"documents": documents})))
        results = list(await asyncio.gather(*checks))
        # Advice and background knowledge are not "in the document", so an ungrounded answer is
        # shown with a warning rather than blocked.
        warnings = ["answer contains claims not supported by the documents"] if grounded and results[-1].flagged else []
        blocking = results[:-1] if grounded else results
        reasons = [f"{r.guard}: {', '.join(r.categories) or 'flagged'}" + (f" ({r.error})" if r.error else "")
                   for r in blocking if r.flagged]
        return OutputVerdict(allowed=not reasons, reasons=reasons, results=results, warnings=warnings)

    async def verify_tool_call(self, prompt: str, call: ToolCall, documents: list[str] | None = None) -> ToolVerdict:
        errors = self.allowlist.check(call)
        if errors:  # mechanical rejection; no point asking a model
            return ToolVerdict(call=call, allowed=False, reasons=errors)
        results: list[GuardResult] = []
        if self.tool_call_guard:
            spec = self.allowlist.tools[call.name]
            item = GuardInput(
                text=call.model_dump_json(),
                prompt=prompt,
                documents=documents or [],
                tools=[spec.openai_tool()["function"]],
                source=Source.ASSISTANT,
            )
            results.append(await self._safe(self.tool_call_guard, item))
        reasons = [f"{r.guard}: risky tool call" + (f" ({r.error})" if r.error else "") for r in results if r.flagged]
        return ToolVerdict(call=call, allowed=not reasons, reasons=reasons, results=results)
