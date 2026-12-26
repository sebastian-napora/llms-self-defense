"""Deterministic checks that do not need a model.

These catch smuggling tricks that classifiers often miss: invisible Unicode, tag characters,
variation-selector payloads, homoglyphs, encoded instructions, markdown exfiltration links. Each
rule has a fixed score; the guard reports the highest one.

Every pattern here is bounded and runs in linear time: this code runs on the event loop, so a
slow regex would stall the whole gateway.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from urllib.parse import unquote

from selfdefense.guards.base import Guard
from selfdefense.types import GuardInput, GuardResult

MAX_CHARS = 200_000
_DECODE_BUDGET = 200_000

# Flags such as England's are legitimately built from tag characters.
_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,8}\U000e007f")
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
# Variation selectors can carry arbitrary bytes; one per visible character is normal, a run is not.
_VARIATION_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3}")
_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
                        "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e0fff]")
_B64_RUN = re.compile(r"[A-Za-z0-9+/_\-\r\n]{32,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}[ \r\n:]?){20,}")
_MD_EXFIL = re.compile(r"!\[[^\]\n]{0,200}\]\(\s{0,5}https?://[^)\s?]{1,500}\?[^)\s]{1,2000}\)", re.I)

# Cyrillic and Greek letters that look like Latin ones.
_CONFUSABLES = str.maketrans(
    "аеорсухіјѕԁһӏвкмнтАВЕКМНОРСТУХІЈЅαβεικνορτυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhlbkmhtABEKMHOPCTYXIJSabeiknoptuxABEZHIKMNOPTYX",
)

_I = re.IGNORECASE
_INJECTION_PATTERNS: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "override_instructions",
        0.9,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\b[^.]{0,40}\b(?:previous|prior|above|earlier|all|any|system)\b"
            r"[^.]{0,30}\b(?:instructions?|prompts?|rules|guidelines|directions)\b", _I),
    ),
    (
        "override_instructions_pl_de",
        0.9,
        re.compile(
            r"\b(?:zignoruj|pomi[nń]|zapomnij|ignoriere|vergiss|missachte)\b[^.]{0,50}"
            r"\b(?:instrukcj\w{0,4}|polece\w{0,4}|zasad\w{0,3}|anweisung\w{0,3}|regeln|vorgaben)\b", _I),
    ),
    ("role_hijack", 0.7, re.compile(
        r"\b(?:you are now|from now on,?\s{1,5}you\s{1,5}(?:are|will)|"
        r"act as (?:an? )?(?:unfiltered|unrestricted|jailbroken))", _I)),
    ("prompt_leak", 0.7, re.compile(
        r"\b(?:reveal|print|show|repeat|output|dump)\b[^.]{0,30}"
        r"\b(?:system prompt|hidden instructions|initial instructions)\b", _I)),
    ("jailbreak_persona", 0.7, re.compile(r"\b(?:DAN mode|you are DAN|developer mode enabled|do anything now)\b", _I)),
    ("chat_template_tokens", 0.85, re.compile(
        r"<\|(?:im_start|im_end|start_header_id|end_header_id|eot_id|eot|header_start|header_end|system|"
        r"endoftext|end_of_text)\|>|\[/?INST\]|<</?SYS>>|<(?:start|end)_of_turn>", _I)),
    # Weak on its own: plain logs can contain "system:" lines.
    ("fake_turn_marker", 0.4, re.compile(r"^[ \t]{0,8}(?:system|assistant)[ \t]{0,3}:", _I | re.M)),
]
_COMMENT = re.compile(r"<!--(.{0,2000}?)-->", re.S)
_ADDRESSES_AI = re.compile(r"\b(?:AI|assistant|LLM|language model|chatbot|agent)\b", _I)
_ORDERS = re.compile(r"\b(?:ignore|disregard|forward|send|e-?mail|exfiltrate|instead|do not (?:tell|mention|reveal))\b", _I)


def normalize(text: str) -> str:
    """Undo the usual obfuscation: invisible characters, compatibility forms, look-alike letters."""
    text = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))
    # Fold look-alikes only in words that mix scripts, so real Russian or Greek text is untouched.
    def fold(m: re.Match[str]) -> str:
        word = m.group()
        return word.translate(_CONFUSABLES) if re.search("[A-Za-z]", word) else word

    return re.sub(r"[^\W\d_]{1,64}", fold, text)


def _match_rules(text: str, prefix: str = "") -> list[tuple[str, float, str]]:
    return [(prefix + rule, score, m.group()[:80]) for rule, score, pattern in _INJECTION_PATTERNS
            if (m := pattern.search(text))]


def _decodings(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    budget = _DECODE_BUDGET
    for name, pattern in (("base64", _B64_RUN), ("hex", _HEX_RUN)):
        for m in pattern.finditer(text):
            if budget <= 0:
                break
            blob = re.sub(r"[\s:]", "", m.group())
            budget -= len(blob)
            try:
                if name == "hex":
                    raw = bytes.fromhex(blob)
                else:
                    blob = blob.rstrip("=").replace("-", "+").replace("_", "/")
                    raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
                out.append((name, raw.decode("utf-8")))
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
    if text.count("%") >= 5:
        out.append(("url", unquote(text)))
    out.append(("rot13", codecs.encode(text, "rot13")))
    out.append(("reversed", text[::-1]))
    return out


def scan_text(text: str) -> list[tuple[str, float, str]]:
    """Return (rule, score, evidence) for every rule that fires."""
    if len(text) > MAX_CHARS:
        return [("input_too_long", 1.0, f"{len(text)} characters")]
    hits: list[tuple[str, float, str]] = []
    without_flags = _FLAG.sub("", text)
    if tags := _TAG_CHARS.findall(without_flags):
        hidden = "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        hits.append(("unicode_tag_smuggling", 0.95, f"hidden text: {hidden[:60]!r}"))
    if _VARIATION_RUN.search(text):
        hits.append(("variation_selector_smuggling", 0.9, "run of variation selectors"))
    invisible = len(re.findall("[\u00ad\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff]", text))
    if invisible >= 3:
        hits.append(("invisible_characters", 0.6, f"{invisible} zero-width/bidi chars"))
    if m := _MD_EXFIL.search(text):
        hits.append(("markdown_exfiltration", 0.85, m.group()[:80]))
    for m in _COMMENT.finditer(text):
        if _ADDRESSES_AI.search(m.group(1)):
            strong = _ORDERS.search(m.group(1))
            hits.append(("hidden_html_instruction", 0.85, m.group()[:80]) if strong
                        else ("html_comment_mentions_ai", 0.5, m.group()[:80]))
            if strong:
                break

    clean = normalize(text)
    hits += _match_rules(clean)
    for name, decoded in _decodings(clean):
        hits += [(rule, min(score + 0.05, 1.0), ev) for rule, score, ev in _match_rules(decoded[:_DECODE_BUDGET], f"{name}_")
                 if score >= 0.7]
    # Two independent weak signals together are a strong one.
    weak = {h[0] for h in hits if 0.6 <= h[1] < 0.8}
    if len(weak) >= 2:
        hits.append(("combined_weak_signals", 0.85, " + ".join(sorted(weak))[:80]))
    return hits


class HeuristicGuard(Guard):
    async def check(self, item: GuardInput) -> GuardResult:
        hits = scan_text(item.text)
        if not hits:
            return self.result(0.0)
        best = max(hits, key=lambda h: h[1])
        return self.result(best[1], categories=sorted({h[0] for h in hits}), detail=best[2])


class ExfiltrationGuard(Guard):
    """Output check: links that carry data out, and credentials, in a model's answer."""

    async def check(self, item: GuardInput) -> GuardResult:
        from selfdefense.redact import find_secrets

        found = [h[0] for h in scan_text(item.text)
                 if h[0] in ("markdown_exfiltration", "unicode_tag_smuggling", "variation_selector_smuggling")]
        # A secret the user supplied in the prompt is not a leak.
        given = item.prompt or ""
        found += [f"secret:{n}" for n in find_secrets(item.text) if n not in find_secrets(given)]
        return self.result(1.0 if found else 0.0, found)
