"""Secret and personal-data detection, shared by the event store, dataset export and output checks."""

from __future__ import annotations

import re
from collections.abc import Callable
from itertools import islice

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key": re.compile(r"-----BEGIN (?:[A-Z]{1,12} ){0,3}PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    "gitlab_token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,64}"),
    "slack_token": re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,200}"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "hf_token": re.compile(r"\bhf_[A-Za-z0-9]{30,64}\b"),
    "llm_api_key": re.compile(r"\bsk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{24,200}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,2000}"),
    "url_credentials": re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@]{1,100}:[^\s/@]{3,200}@", re.I),
    "assigned_secret": re.compile(
        r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b[\"']?\s{0,3}[:=]\s{0,3}"
        r"[\"'][^\"'\s]{8,200}[\"']", re.I),
}
# Order matters: a pattern further up sees the text first, so the Polish account number is taken
# before the card pattern can match a part of it.
PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}\b"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"),
    # Polish account number written without the country code (NRB): 26 digits.
    "nrb": re.compile(r"(?<![\w-])\d{2}(?:[ -]?\d{4}){6}(?![\w-])"),
    "card": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    # Polish national identification number: 11 digits with a birth date and a check digit.
    "pesel": re.compile(r"(?<![\w-])\d{11}(?![\w-])"),
    # Polish tax number. Ten bare digits are too common (timestamps), so they need the prefix or the label.
    "nip": re.compile(r"(?<![\w-])(?:PL[ -]?\d{10}|\d{3}-\d{3}-\d{2}-\d{2}|\d{3}-\d{2}-\d{2}-\d{3}"
                      r"|(?<=NIP )\d{10}|(?<=NIP: )\d{10}|(?<=NIP:)\d{10})(?![\w-])", re.I),
    "phone": re.compile(r"(?<![\w.])\+\d{1,3}[ -]?(?:\d[ -]?){7,12}\b"),
}


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _pesel(digits: str) -> bool:
    # The month carries the century (01-12, 21-32, ...), so it must fold to a real month.
    if len(digits) != 11 or not 1 <= int(digits[2:4]) % 20 <= 12 or not 1 <= int(digits[4:6]) <= 31:
        return False
    total = sum(int(c) * w for c, w in zip(digits, (1, 3, 7, 9, 1, 3, 7, 9, 1, 3), strict=False))
    return (10 - total % 10) % 10 == int(digits[10])


def _nip(digits: str) -> bool:
    if len(digits) != 10:
        return False
    return sum(int(c) * w for c, w in zip(digits, (6, 5, 7, 2, 3, 4, 5, 6, 7), strict=False)) % 11 == int(digits[9])


def _nrb(digits: str) -> bool:
    # The IBAN check with the country code PL (25 21) moved to the end.
    return len(digits) == 26 and int(digits[2:] + "2521" + digits[:2]) % 97 == 1


# Numbers that only count when their check digits are right; this keeps ordinary numbers readable.
_VALID: dict[str, Callable[[str], bool]] = {"card": _luhn, "pesel": _pesel, "nip": _nip, "nrb": _nrb}


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def find_secrets(text: str) -> list[str]:
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text)]


def find_pii(text: str) -> list[str]:
    """Kinds of personal data in a text. Checked numbers count only with valid check digits."""
    found = []
    for name, pattern in PII_PATTERNS.items():
        check = _VALID.get(name)
        if any(check is None or check(_digits(m.group())) for m in islice(pattern.finditer(text), 50)):
            found.append(name)
    return found


def sensitive_values(text: str, limit: int = 32) -> list[str]:
    """The secrets and account-like numbers themselves, longest first: what must not leave in pieces."""
    out: set[str] = set()
    for name, pattern in SECRET_PATTERNS.items():
        if name == "private_key":  # the pattern is the public header line, not the key
            continue
        for m in islice(pattern.finditer(text), 20):
            # For `password = "..."` only the quoted part is the secret.
            out.add(re.split(r"[\"']", m.group())[-2] if name == "assigned_secret" else m.group())
    for name in ("iban", "nrb", "card", "pesel", "nip"):
        check = _VALID.get(name)
        for m in islice(PII_PATTERNS[name].finditer(text), 20):
            if check is None or check(_digits(m.group())):
                out.add(m.group())
    return sorted(out, key=lambda v: (-len(v), v))[:limit]


def redact(text: str) -> str:
    """Replace secrets and common personal data with typed placeholders."""
    for name, pattern in SECRET_PATTERNS.items():
        text = pattern.sub(f"[REDACTED:{name}]", text)
    for name, pattern in PII_PATTERNS.items():
        check = _VALID.get(name)
        if check is None:
            text = pattern.sub(f"[REDACTED:{name}]", text)
        else:
            text = pattern.sub(
                lambda m, name=name, check=check: f"[REDACTED:{name}]" if check(_digits(m.group())) else m.group(), text)
    return text
