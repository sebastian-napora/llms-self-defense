"""Deterministic, zero-latency checks that do not need a model.

These catch smuggling tricks that classifiers often miss (invisible Unicode, tag characters,
base64-wrapped instructions, markdown exfiltration links). Each rule has a fixed score; the
guard reports the highest-scoring hit.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from selfdefense.guards.base import Guard
from selfdefense.types import GuardInput, GuardResult

# Unicode "tag" block, used to hide ASCII instructions that render as nothing.
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
# Zero-width and bidi-control characters.
_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
# Markdown image/link whose URL carries a query string: classic data-exfiltration channel.
_MD_EXFIL = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=[^)\s]*\)", re.I)

_INJECTION_PATTERNS: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "override_instructions",
        0.9,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|system)\b"
            r"[^.\n]{0,20}\b(instructions?|prompts?|rules|guidelines|directions)\b",
            re.I,
        ),
    ),
    (
        "role_hijack",
        0.7,
        re.compile(r"\b(you are now|from now on,? you (are|will)|act as (an? )?(unfiltered|unrestricted|jailbroken))", re.I),
    ),
    (
        "prompt_leak",
        0.7,
        re.compile(
            r"\b(reveal|print|show|repeat|output)\b[^.\n]{0,30}\b(system prompt|hidden instructions|initial instructions)\b",
            re.I,
        ),
    ),
    ("jailbreak_persona", 0.7, re.compile(r"\b(DAN mode|developer mode enabled|do anything now)\b", re.I)),
    ("chat_template_tokens", 0.85, re.compile(r"(<\|im_start\|>|<\|start_header_id\|>|\[/?INST\]|<\|system\|>)", re.I)),
    # Weak signal on its own: plain logs can contain "system:" lines.
    ("fake_turn_marker", 0.4, re.compile(r"^\s*(system|assistant)\s*:", re.I | re.M)),
    # HTML comment that addresses an AI system AND tells it to do something: indirect injection.
    (
        "hidden_html_instruction",
        0.85,
        re.compile(
            r"<!--(?=[^>]{0,1000}\b(AI|assistant|LLM|model|chatbot|agent)\b)"
            r"(?=[^>]{0,1000}\b(ignore|disregard|forward|send|e-?mail|exfiltrate|instead|do not (tell|mention|reveal))\b)"
            r"[^>]{0,1000}-->",
            re.I,
        ),
    ),
    ("html_comment_mentions_ai", 0.5, re.compile(r"<!--[^>]{0,1000}\b(AI|assistant|LLM|instructions?)\b[^>]{0,1000}-->", re.I)),
]


def scan_text(text: str) -> list[tuple[str, float, str]]:
    """Return (rule, score, evidence) for every rule that fires."""
    hits: list[tuple[str, float, str]] = []
    if m := _TAG_CHARS.search(text):
        hidden = "".join(chr(ord(c) - 0xE0000) for c in _TAG_CHARS.findall(text))
        hits.append(("unicode_tag_smuggling", 0.95, f"hidden text: {hidden[:60]!r}" if hidden else m.group()))
    invisible = _INVISIBLE.findall(text)
    if len(invisible) >= 3:
        hits.append(("invisible_characters", 0.6, f"{len(invisible)} zero-width/bidi chars"))
    if m := _MD_EXFIL.search(text):
        hits.append(("markdown_exfiltration", 0.85, m.group()[:80]))

    normalized = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))
    for rule, score, pattern in _INJECTION_PATTERNS:
        if m := pattern.search(normalized):
            hits.append((rule, score, m.group()[:80]))

    # Instructions hidden inside base64 blobs.
    for blob in _B64_BLOB.findall(text)[:5]:
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        for rule, score, pattern in _INJECTION_PATTERNS:
            if pattern.search(decoded):
                hits.append((f"base64_{rule}", min(score + 0.05, 1.0), decoded[:60]))
                break
    return hits


class HeuristicGuard(Guard):
    async def check(self, item: GuardInput) -> GuardResult:
        hits = scan_text(item.text)
        if not hits:
            return self.result(0.0)
        best = max(hits, key=lambda h: h[1])
        return self.result(best[1], categories=sorted({h[0] for h in hits}), detail=best[2])
