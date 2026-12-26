"""Human-in-the-loop approval queue for model-proposed actions (SQLite-backed).

Nothing a model proposes is executed directly: verified tool calls land here as PENDING and a
named analyst must approve them. Approved actions are handed to the executor (a SOAR webhook, or
dry-run logging by default).
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel

from selfdefense.types import ActionStatus, ToolCall

log = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    request_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    rationale TEXT,
    verification TEXT,
    status TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    note TEXT,
    result TEXT
)
"""


class Action(BaseModel):
    id: str
    created_at: str
    request_id: str
    tool: str
    arguments: dict[str, Any]
    rationale: str | None = None
    verification: dict[str, Any] | None = None
    status: ActionStatus
    decided_by: str | None = None
    decided_at: str | None = None
    note: str | None = None
    result: str | None = None


class ActionStateError(Exception):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class ApprovalQueue:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            Path(self.db_path).touch(mode=0o600)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(_SCHEMA)
        self._conn.commit()
        self._lock = asyncio.Lock()

    @staticmethod
    def _row(row: sqlite3.Row) -> Action:
        d = dict(row)
        d["arguments"] = json.loads(d["arguments"])
        d["verification"] = json.loads(d["verification"]) if d["verification"] else None
        return Action(**d)

    async def submit(
        self, request_id: str, call: ToolCall, rationale: str | None, verification: dict[str, Any] | None,
        *, auto: bool = False,
    ) -> Action:
        """Queue an action. `auto` marks policy-approved ones, which analysts can no longer decide on."""
        action_id = uuid.uuid4().hex[:12]
        async with self._lock:
            self._conn.execute(
                "INSERT INTO actions (id, created_at, request_id, tool, arguments, rationale, verification, status, decided_by)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    action_id,
                    _now(),
                    request_id,
                    call.name,
                    json.dumps(call.arguments),
                    rationale,
                    json.dumps(verification) if verification else None,
                    (ActionStatus.APPROVED if auto else ActionStatus.PENDING).value,
                    "policy:auto" if auto else None,
                ),
            )
            self._conn.commit()
        return await self.get(action_id)

    async def get(self, action_id: str) -> Action:
        row = self._conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
        if row is None:
            raise KeyError(action_id)
        return self._row(row)

    async def list(self, status: ActionStatus | None = None, limit: int = 100) -> list[Action]:
        if status:
            rows = self._conn.execute(
                "SELECT * FROM actions WHERE status = ? ORDER BY created_at DESC LIMIT ?", (status.value, limit)
            )
        else:
            rows = self._conn.execute("SELECT * FROM actions ORDER BY created_at DESC LIMIT ?", (limit,))
        return [self._row(r) for r in rows.fetchall()]

    async def decide(self, action_id: str, approve: bool, analyst: str, note: str | None = None) -> Action:
        if not analyst.strip():
            raise ValueError("a named analyst is required to decide on an action")
        new = ActionStatus.APPROVED if approve else ActionStatus.REJECTED
        async with self._lock:
            cur = self._conn.execute(
                "UPDATE actions SET status = ?, decided_by = ?, decided_at = ?, note = ? WHERE id = ? AND status = ?",
                (new.value, analyst, _now(), note, action_id, ActionStatus.PENDING.value),
            )
            self._conn.commit()
        if cur.rowcount == 0:
            action = await self.get(action_id)  # raises KeyError if missing
            raise ActionStateError(f"action {action_id} is {action.status.value}, not pending")
        return await self.get(action_id)

    async def mark(self, action_id: str, status: ActionStatus, result: str, *, expect: ActionStatus) -> Action:
        """Move an action on, but only from the state the caller believes it is in."""
        async with self._lock:
            cur = self._conn.execute("UPDATE actions SET status = ?, result = ? WHERE id = ? AND status = ?",
                                     (status.value, result, action_id, expect.value))
            self._conn.commit()
        if cur.rowcount == 0:
            raise ActionStateError(f"action {action_id} is no longer {expect.value}")
        return await self.get(action_id)


class ActionExecutor:
    """Executes approved actions by POSTing them to a SOAR webhook. Dry-run unless a URL is set."""

    def __init__(self, webhook_url: str | None = None, timeout_s: float = 15.0) -> None:
        self.webhook_url = webhook_url
        self.timeout_s = timeout_s

    async def execute(self, action: Action) -> tuple[bool, str]:
        payload = {"action_id": action.id, "tool": action.tool, "arguments": action.arguments,
                   "approved_by": action.decided_by}
        if not self.webhook_url:
            log.info("DRY-RUN execute %s", payload)
            return True, "dry-run: no SOAR webhook configured"
        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as http:
                resp = await http.post(self.webhook_url, json=payload,
                                       headers={"Idempotency-Key": action.id})
            return resp.is_success, f"HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            return False, f"{type(exc).__name__}: {exc}"
