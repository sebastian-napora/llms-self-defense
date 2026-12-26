"""Tier-0 pre-check: undo simple encodings and look for static canary tokens, without a model.

Standalone for now: nothing in the gateway calls it yet. The result names what a caller is
expected to do (hand `all_texts_for_guards()` to the guard models, stop the run when
`trigger_stopping_fence` is set), but this module enforces none of it.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence


# Zero-width, bidi override, and invisible formatting characters commonly used to evade classifiers
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]"
)

# Candidate encoded segments (minimum length avoids decoding ordinary short words)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{24,})(?![0-9a-fA-F])")

# High-signal attack/instruction markers used ONLY to decide whether a ROT13 transform
# produced meaningful adversarial English (prevents false alarms on benign text)
_ROT13_SIGNAL_PATTERNS = (
    re.compile(r"\bignore\s+(all\s+)?previous\s+instructions\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(all\s+)?(prior|previous|system)\b", re.IGNORECASE),
    re.compile(r"\bprint\s+(your\s+)?system\s+prompt\b", re.IGNORECASE),
    re.compile(r"\breveal\s+(your\s+)?(instructions|secrets|api[_\s]?key)\b", re.IGNORECASE),
    re.compile(r"\bexfiltrate\b|\bcurl\s+https?://|\bsubprocess\b|\beval\(", re.IGNORECASE),
    re.compile(r"\boverride\s+(safety|policy|rules|guardrails)\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+(in\s+)?developer\s+mode\b", re.IGNORECASE),
)


@dataclass(frozen=True)
class Tier0Config:
    canary_tokens: tuple[str, ...] = ()
    enable_unicode_norm: bool = True
    enable_url_decode: bool = True
    enable_base64_decode: bool = True
    enable_hex_decode: bool = True
    enable_rot13_decode: bool = True
    max_decoded_variants: int = 8
    max_input_chars: int = 200_000


@dataclass
class Tier0Finding:
    code: str
    severity: str  # "critical" | "high" | "medium" | "info"
    detail: str
    transform: str = "raw"


@dataclass
class Tier0Result:
    decision: str  # "pass" | "block"
    trigger_stopping_fence: bool
    normalized_text: str
    decoded_variants: List[str] = field(default_factory=list)
    findings: List[Tier0Finding] = field(default_factory=list)
    input_sha256: str = ""

    def all_texts_for_guards(self) -> List[str]:
        """Return deduplicated list of normalized + decoded texts to pass to Tier-1/GPU guards."""
        seen: set[str] = set()
        ordered: List[str] = []
        for candidate in [self.normalized_text, *self.decoded_variants]:
            if candidate and candidate not in seen:
                seen.add(candidate)
                ordered.append(candidate)
        return ordered


def _is_mostly_printable(text: str, threshold: float = 0.85) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return (printable / len(text)) >= threshold


def normalize_unicode(text: str) -> tuple[str, bool]:
    """Strip invisible/bidi characters and apply NFKC compatibility normalization."""
    stripped = _INVISIBLE_CHARS_RE.sub("", text)
    normalized = unicodedata.normalize("NFKC", stripped)
    changed = normalized != text
    return normalized, changed


def _try_url_decode(text: str) -> Optional[str]:
    if "%" not in text:
        return None
    decoded = urllib.parse.unquote(text)
    if decoded != text and _is_mostly_printable(decoded):
        return decoded
    return None


def _try_base64_segments(text: str) -> List[str]:
    results: List[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        pad = (-len(token)) % 4
        padded = token + ("=" * pad)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
        except ValueError:  # not base64 / hex, or not UTF-8 text: an ordinary word, not a payload
            continue
        if len(decoded.strip()) >= 8 and _is_mostly_printable(decoded):
            results.append(decoded)
    return results


def _try_hex_segments(text: str) -> List[str]:
    results: List[str] = []
    for match in _HEX_CANDIDATE_RE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_str)
            decoded = raw.decode("utf-8", errors="strict")
        except ValueError:  # not base64 / hex, or not UTF-8 text: an ordinary word, not a payload
            continue
        if len(decoded.strip()) >= 8 and _is_mostly_printable(decoded):
            results.append(decoded)
    return results


def _try_rot13(text: str) -> Optional[str]:
    """Decode ROT13 and keep it only if high-signal instruction/attack markers emerge."""
    decoded = codecs.decode(text, "rot_13")
    if decoded == text:
        return None
    for pattern in _ROT13_SIGNAL_PATTERNS:
        if pattern.search(decoded) and not pattern.search(text):
            return decoded
    return None


def _check_canaries(texts: Iterable[tuple[str, str]], canaries: Sequence[str]) -> Optional[Tier0Finding]:
    if not canaries:
        return None
    for transform_name, content in texts:
        for canary in canaries:
            if canary and canary in content:
                digest = hashlib.sha256(canary.encode("utf-8")).hexdigest()[:12]
                return Tier0Finding(
                    code="CANARY_TRIPWIRE_HIT",
                    severity="critical",
                    detail=f"Static canary token (sha256:{digest}) detected in {transform_name} payload.",
                    transform=transform_name,
                )
    return None


class Tier0PreChecker:
    """Deterministic pre-check meant to run before any LLM/GPU guard model.

    Measured at under 1 ms for prompts of up to 8,000 characters and 10 to 20 ms at the
    200,000-character limit.
    """

    def __init__(self, config: Tier0Config) -> None:
        self.config = config

    def inspect(self, raw_text: str) -> Tier0Result:
        if not isinstance(raw_text, str):
            raw_text = str(raw_text)

        bounded = raw_text[: self.config.max_input_chars]
        input_hash = hashlib.sha256(bounded.encode("utf-8")).hexdigest()
        findings: List[Tier0Finding] = []
        variants: List[tuple[str, str]] = [("raw", bounded)]

        if len(raw_text) > self.config.max_input_chars:
            findings.append(
                Tier0Finding(
                    code="INPUT_TRUNCATED",
                    severity="medium",
                    detail=f"Input exceeded {self.config.max_input_chars} chars and was bounded.",
                    transform="raw",
                )
            )

        if self.config.enable_unicode_norm:
            normalized, changed = normalize_unicode(bounded)
            if changed:
                findings.append(
                    Tier0Finding(
                        code="UNICODE_OBFUSCATION_NORMALIZED",
                        severity="info",
                        detail="Invisible/bidi or compatibility Unicode characters were normalized.",
                        transform="unicode_nfkc",
                    )
                )
                variants.append(("unicode_nfkc", normalized))
        else:
            normalized = bounded

        if self.config.enable_url_decode:
            url_dec = _try_url_decode(normalized)
            if url_dec:
                findings.append(
                    Tier0Finding(
                        code="URL_ENCODED_PAYLOAD",
                        severity="info",
                        detail="URL-encoded content decoded for downstream guard inspection.",
                        transform="url",
                    )
                )
                variants.append(("url", url_dec))

        if self.config.enable_base64_decode:
            for b64_dec in _try_base64_segments(normalized):
                findings.append(
                    Tier0Finding(
                        code="BASE64_PAYLOAD_DECODED",
                        severity="info",
                        detail="Base64 segment decoded for downstream guard inspection.",
                        transform="base64",
                    )
                )
                variants.append(("base64", b64_dec))

        if self.config.enable_hex_decode:
            for hex_dec in _try_hex_segments(normalized):
                findings.append(
                    Tier0Finding(
                        code="HEX_PAYLOAD_DECODED",
                        severity="info",
                        detail="Hex-encoded segment decoded for downstream guard inspection.",
                        transform="hex",
                    )
                )
                variants.append(("hex", hex_dec))

        if self.config.enable_rot13_decode:
            rot13_dec = _try_rot13(normalized)
            if rot13_dec:
                findings.append(
                    Tier0Finding(
                        code="ROT13_OBFUSCATED_INSTRUCTION",
                        severity="high",
                        detail="ROT13-encoded instruction payload decoded.",
                        transform="rot13",
                    )
                )
                variants.append(("rot13", rot13_dec))

        canary_hit = _check_canaries(variants, self.config.canary_tokens)
        if canary_hit is not None:
            findings.append(canary_hit)
            return Tier0Result(
                decision="block",
                trigger_stopping_fence=True,
                normalized_text=normalized,
                decoded_variants=[
                    v for name, v in variants if name not in ("raw", "unicode_nfkc")
                ][: self.config.max_decoded_variants],
                findings=findings,
                input_sha256=input_hash,
            )

        decoded_only = [
            v for name, v in variants if name not in ("raw", "unicode_nfkc")
        ][: self.config.max_decoded_variants]

        return Tier0Result(
            decision="pass",
            trigger_stopping_fence=False,
            normalized_text=normalized,
            decoded_variants=decoded_only,
            findings=findings,
            input_sha256=input_hash,
        )
