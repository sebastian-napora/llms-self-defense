"""Deterministic workload router: picks the backend model for a request.

Rules are evaluated in order; the first matching route wins. Routing is rule-based by design:
it must not be steerable by an LLM reading attacker-controlled text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Route:
    name: str
    backend: str
    keywords: list[str] = field(default_factory=list)
    min_keyword_hits: int = 1
    requires_images: bool = False
    min_chars: int | None = None

    def __post_init__(self) -> None:
        self._patterns = [re.compile(rf"(?<![A-Za-z0-9]){re.escape(k)}(?![A-Za-z0-9])", re.I) for k in self.keywords]

    def matches(self, text: str, has_images: bool) -> bool:
        if self.requires_images and not has_images:
            return False
        if self.min_chars is not None and len(text) < self.min_chars:
            return False
        if self._patterns:
            hits = sum(1 for p in self._patterns if p.search(text))
            return hits >= self.min_keyword_hits
        return self.requires_images or self.min_chars is not None


@dataclass
class RouteDecision:
    route: str
    backend: str


class Router:
    def __init__(self, routes: list[Route], default_backend: str) -> None:
        self.routes = routes
        self.default_backend = default_backend

    def route(self, text: str, has_images: bool = False) -> RouteDecision:
        for r in self.routes:
            if r.matches(text, has_images):
                return RouteDecision(r.name, r.backend)
        return RouteDecision("default", self.default_backend)
