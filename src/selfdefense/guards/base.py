"""Guard interface. A guard inspects a GuardInput and returns a GuardResult."""

from __future__ import annotations

from abc import ABC, abstractmethod

from selfdefense.types import GuardInput, GuardResult, Source


class Guard(ABC):
    #: Inputs a guard can inspect; the gate skips guards that cannot see anything in the payload.
    handles_text: bool = True
    handles_images: bool = False

    def __init__(
        self,
        name: str,
        *,
        weight: float = 1.0,
        threshold: float = 0.5,
        veto: bool = True,
        veto_threshold: float | None = None,
        timeout_s: float | None = None,
        sources: list[Source] | None = None,
        max_chars: int | None = None,
        handles_images: bool | None = None,
    ) -> None:
        self.name = name
        self.weight = weight
        self.threshold = threshold
        # In weighted mode a veto guard still blocks on its own (use for high-precision guards).
        self.veto = veto
        # With a veto threshold the guard only decides alone when it is this sure.
        self.veto_threshold = veto_threshold if veto_threshold is not None else threshold
        self.timeout_s = timeout_s
        self.sources = set(sources) if sources else None
        # Longer texts are split by the gate into overlapping chunks (model context limits).
        self.max_chars = max_chars
        if handles_images is not None:
            self.handles_images = handles_images

    def applies_to(self, item: GuardInput) -> bool:
        if self.sources is not None and item.source not in self.sources:
            return False
        has_text = bool(item.text.strip())
        has_images = bool(item.images)
        return (self.handles_text and has_text) or (self.handles_images and has_images)

    def covers_images(self, item: GuardInput) -> bool:
        return self.handles_images and self.applies_to(item)

    @abstractmethod
    async def check(self, item: GuardInput) -> GuardResult:
        """Return a result; raise on infrastructure errors (the gate applies the fail policy)."""

    def result(self, score: float, categories: list[str] | None = None, detail: str | None = None) -> GuardResult:
        score = min(max(score, 0.0), 1.0)
        return GuardResult(
            guard=self.name,
            flagged=score >= self.threshold,
            score=score,
            categories=categories or [],
            detail=detail,
        )

    async def aclose(self) -> None:  # noqa: B027 - optional hook
        pass
