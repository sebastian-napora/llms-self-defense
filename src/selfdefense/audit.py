"""Append-only JSONL audit log of every gateway decision.

By default only hashes and lengths of payloads are stored, not the content itself, so the audit
trail does not become a second copy of sensitive prompts or documents.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def fingerprint(text: str) -> dict[str, Any]:
    return {"sha256": hashlib.sha256(text.encode()).hexdigest(), "chars": len(text)}


class AuditLog:
    def __init__(self, path: str | Path | None, *, log_payloads: bool = False) -> None:
        self.path = Path(path) if path else None
        self.log_payloads = log_payloads
        self._lock = asyncio.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.touch(mode=0o600)

    def payload(self, text: str) -> dict[str, Any]:
        entry = fingerprint(text)
        if self.log_payloads:
            entry["text"] = text
        return entry

    async def write(self, event: str, **fields: Any) -> None:
        if not self.path:
            return
        record = {"ts": datetime.now(UTC).isoformat(timespec="milliseconds"), "event": event, **fields}
        line = json.dumps(record, default=str) + "\n"
        async with self._lock:
            await asyncio.to_thread(self._append, line)

    def _append(self, line: str) -> None:
        with self.path.open("a", encoding="utf-8") as f:  # type: ignore[union-attr]
            f.write(line)
