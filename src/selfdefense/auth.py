"""API keys, analyst sessions and rate limits.

Keys come from the environment. Several can be configured, each with a name, so decisions are
attributed to the key that made them rather than to a name typed into a form:

    SELFDEFENSE_CLIENTS=chat-app:<key>,ci:<key>     (or SELFDEFENSE_API_KEY=<key>)
    SELFDEFENSE_ANALYSTS=alice:<key>,bob:<key>      (or SELFDEFENSE_APPROVER_KEY=<key>)
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

SESSION_S = 8 * 3600


def _load(multi: str, single: str, default_name: str) -> dict[str, bytes]:
    """name -> SHA-256 of the key (the plain keys are not kept)."""
    out: dict[str, bytes] = {}
    for part in filter(None, (p.strip() for p in os.environ.get(multi, "").split(","))):
        name, sep, key = part.partition(":")
        if not sep or len(key) < 16:
            raise RuntimeError(f"{multi}: expected name:key with a key of at least 16 characters")
        out[name] = hashlib.sha256(key.encode()).digest()
    if key := os.environ.get(single):
        out.setdefault(default_name, hashlib.sha256(key.encode()).digest())
    return out


class Auth:
    def __init__(self, *, disabled: bool = False) -> None:
        self.disabled = disabled
        self.clients = _load("SELFDEFENSE_CLIENTS", "SELFDEFENSE_API_KEY", "client")
        self.analysts = _load("SELFDEFENSE_ANALYSTS", "SELFDEFENSE_APPROVER_KEY", "analyst")
        if not disabled:
            if not self.clients or not self.analysts:
                raise RuntimeError("set SELFDEFENSE_API_KEY and SELFDEFENSE_APPROVER_KEY "
                                   "(or SELFDEFENSE_CLIENTS / SELFDEFENSE_ANALYSTS)")
            if set(self.clients.values()) & set(self.analysts.values()):
                raise RuntimeError("client and analyst keys must be different: a client could approve its own actions")
        self._sessions: dict[str, tuple[str, float]] = {}

    @staticmethod
    def _match(key: str, table: dict[str, bytes]) -> str | None:
        digest, found = hashlib.sha256(key.encode()).digest(), None
        for name, expected in table.items():  # no early exit: constant time over all keys
            if hmac.compare_digest(digest, expected):
                found = name
        return found if key else None

    def client(self, key: str) -> str | None:
        return "local" if self.disabled else self._match(key, self.clients)

    def analyst(self, key: str) -> str | None:
        return "local-dev" if self.disabled else self._match(key, self.analysts)

    def open_session(self, analyst: str) -> str:
        now = time.time()
        self._sessions = {k: v for k, v in self._sessions.items() if v[1] > now}
        token = secrets.token_urlsafe(32)
        self._sessions[token] = (analyst, now + SESSION_S)
        return token

    def session(self, token: str) -> str | None:
        entry = self._sessions.get(token)
        return entry[0] if entry and entry[1] > time.time() else None

    def close_session(self, token: str) -> None:
        self._sessions.pop(token, None)


class RateLimiter:
    """Sliding one-minute window per key."""

    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._hits: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        if len(self._hits) > 10_000:
            self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] < 60}
        hits = [t for t in self._hits.get(key, []) if now - t < 60]
        allowed = len(hits) < self.per_minute
        if allowed:
            hits.append(now)
        self._hits[key] = hits
        return allowed
