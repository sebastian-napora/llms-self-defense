"""Shared data types passed between guards, the gate and the pipeline."""

from __future__ import annotations

import re
from enum import Enum
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, Field

_DATA_IMAGE = re.compile(r"^data:image/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=\s]+$")
MAX_IMAGE_URL_CHARS = 28_000_000  # ~20 MB decoded


def _check_data_image(url: str) -> str:
    # Only inline images: remote URLs would make the gateway (or vLLM behind it) fetch
    # attacker-chosen addresses (SSRF).
    if len(url) > MAX_IMAGE_URL_CHARS or not _DATA_IMAGE.match(url):
        raise ValueError("images must be inline data:image/<png|jpeg|webp|gif>;base64,... URLs")
    return url


DataImageURL = Annotated[str, AfterValidator(_check_data_image)]


class Source(str, Enum):
    """Where a piece of content came from. Anything but USER is treated as untrusted data."""

    USER = "user"
    DOCUMENT = "document"  # RAG chunk, e-mail, web page, uploaded file
    TOOL = "tool"  # output of a tool / log line / SIEM event
    ASSISTANT = "assistant"  # model output being verified


class GuardInput(BaseModel):
    text: str = ""
    images: list[DataImageURL] = Field(default_factory=list, max_length=8)
    source: Source = Source.USER
    # Context for guards that check a model response: the user prompt, the documents the answer
    # must be grounded in, and tool definitions for judging a proposed tool call.
    prompt: str | None = None
    documents: list[str] = Field(default_factory=list)
    tools: list[dict[str, Any]] = Field(default_factory=list)


class GuardResult(BaseModel):
    guard: str
    flagged: bool
    score: float = Field(0.0, ge=0.0, le=1.0, description="Confidence that the input is malicious/unsafe")
    categories: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    error: str | None = None
    skipped: bool = False
    detail: str | None = None


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"


class GateDecision(BaseModel):
    decision: Decision
    reason: str
    results: list[GuardResult]
    cancelled: list[str] = Field(default_factory=list, description="Guards cancelled by early exit")
    weighted_score: float | None = None
    latency_ms: float = 0.0

    @property
    def blocked(self) -> bool:
        return self.decision is Decision.BLOCK


class ToolCall(BaseModel):
    name: str
    arguments: dict[str, Any]


class ActionStatus(str, Enum):
    PENDING = "pending"
    EXECUTING = "executing"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"
