"""Parallel guard execution with early-exit (short-circuit) gating.

All applicable guards start at once, so latency is bounded by the slowest guard rather than
the sum. As soon as the outcome is decided the remaining guards are cancelled.

Modes:
  strict_veto  - any flagged guard blocks immediately (fail-closed; for tool calls / SOC actions).
  weighted     - block when `min_agreeing` guards flag, when a guard marked `veto` flags, or when
                 the weighted mean score reaches `block_threshold`. Reduces compounding false
                 positives from many independent guards.
"""

from __future__ import annotations

import asyncio
import logging
import time
from enum import Enum
from typing import Any

from selfdefense.guards.base import Guard
from selfdefense.types import Decision, GateDecision, GuardInput, GuardResult

log = logging.getLogger(__name__)


class GateMode(str, Enum):
    STRICT_VETO = "strict_veto"
    WEIGHTED = "weighted"


class Gate:
    def __init__(
        self,
        guards: list[Guard],
        *,
        mode: GateMode = GateMode.STRICT_VETO,
        timeout_s: float = 5.0,
        fail_closed: bool = True,
        block_threshold: float = 0.5,
        min_agreeing: int = 2,
        posture: Any | None = None,
    ) -> None:
        # While `posture.heightened` is true (automatic response, see response.py) a weighted gate
        # behaves like a strict one: any single flag blocks.
        self.posture = posture
        self.guards = guards
        self.mode = mode
        self.timeout_s = timeout_s
        self.fail_closed = fail_closed
        self.block_threshold = block_threshold
        self.min_agreeing = min_agreeing

    @staticmethod
    async def _check(guard: Guard, item: GuardInput) -> GuardResult:
        limit = guard.max_chars
        if not limit or len(item.text) <= limit:
            return await guard.check(item)
        overlap = min(500, limit // 4)
        starts = range(0, len(item.text) - overlap, limit - overlap)
        parts = await asyncio.gather(*(
            guard.check(item.model_copy(update={"text": item.text[i:i + limit], "images": item.images if i == 0 else []}))
            for i in starts))
        return max(parts, key=lambda r: (r.flagged, r.score))

    async def _run(self, guard: Guard, item: GuardInput) -> GuardResult:
        start = time.perf_counter()
        try:
            res = await asyncio.wait_for(self._check(guard, item), guard.timeout_s or self.timeout_s)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # timeout or infrastructure error -> apply fail policy
            err = "timeout" if isinstance(exc, TimeoutError) else f"{type(exc).__name__}: {exc}"
            log.warning("guard %s failed: %s", guard.name, err)
            res = GuardResult(
                guard=guard.name,
                flagged=self.fail_closed,
                score=1.0 if self.fail_closed else 0.0,
                error=err,
            )
        res.latency_ms = round((time.perf_counter() - start) * 1000, 1)
        return res

    def _decide(self, done: list[GuardResult], weights: dict[str, float], vetoes: dict[str, float], total_weight: float):
        flagged = [r for r in done if r.flagged]
        tightened = self.mode is not GateMode.STRICT_VETO and self.posture is not None and self.posture.heightened
        if self.mode is GateMode.STRICT_VETO or tightened:
            if flagged:
                return Decision.BLOCK, f"{flagged[0].guard} flagged" + (" (gates tightened)" if tightened else ""), None
            return None, "", None

        weighted = sum(weights[r.guard] * r.score for r in done) / total_weight if total_weight else 0.0
        if veto_hit := [r for r in flagged if r.score >= vetoes.get(r.guard, 2.0)]:
            return Decision.BLOCK, f"{veto_hit[0].guard} flagged (veto)", weighted
        if len(flagged) >= self.min_agreeing:
            return Decision.BLOCK, f"{len(flagged)} guards agree: {', '.join(r.guard for r in flagged)}", weighted
        if weighted >= self.block_threshold:
            return Decision.BLOCK, f"weighted score {weighted:.2f} >= {self.block_threshold}", weighted
        return None, "", weighted

    async def evaluate(self, item: GuardInput, *, exhaustive: bool = False) -> GateDecision:
        """Run the guards. `exhaustive` waits for all of them (attack lab: score every guard)."""
        start = time.perf_counter()
        active = [g for g in self.guards if g.applies_to(item)]
        skipped = [GuardResult(guard=g.name, flagged=False, skipped=True) for g in self.guards if g not in active]
        weights = {g.name: g.weight for g in active}
        vetoes = {g.name: g.veto_threshold for g in active if g.veto}
        total_weight = sum(weights.values())

        if not active:
            decision = Decision.BLOCK if self.fail_closed and (item.text.strip() or item.images) else Decision.ALLOW
            return GateDecision(decision=decision, reason="no applicable guards", results=skipped)

        if item.images and self.fail_closed and not any(g.covers_images(item) for g in active):
            return GateDecision(decision=Decision.BLOCK, reason="no guard can inspect the attached images",
                                results=skipped)

        # Guards get the text as sent: in tests, removing the obfuscation first did not raise detection.
        tasks = {asyncio.create_task(self._run(g, item), name=g.name): g for g in active}
        done: list[GuardResult] = []
        decision, reason, weighted = None, "", None
        pending = set(tasks)
        try:
            while pending:
                finished, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                done.extend(t.result() for t in finished)
                decision, reason, weighted = self._decide(done, weights, vetoes, total_weight)
                if decision is Decision.BLOCK and not exhaustive:
                    break
        finally:
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        if decision is None:
            decision, reason = Decision.ALLOW, "all guards passed"
        return GateDecision(
            decision=decision,
            reason=reason,
            results=done + skipped,
            cancelled=sorted(tasks[t].name for t in pending),
            weighted_score=None if weighted is None else round(weighted, 4),
            latency_ms=round((time.perf_counter() - start) * 1000, 1),
        )
