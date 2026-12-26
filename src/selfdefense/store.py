"""SQLite store behind the SOC dashboard: events, alerts, incidents, attack runs, dataset samples.

One connection guarded by a lock; every call is short. WAL mode lets other tools read the file
while the gateway is running.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    epoch REAL NOT NULL,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    title TEXT NOT NULL,
    actor TEXT,
    session TEXT,
    request_id TEXT,
    origin TEXT NOT NULL DEFAULT 'live',
    techniques TEXT NOT NULL DEFAULT '[]',
    data TEXT NOT NULL DEFAULT '{}',
    chain TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_events_epoch ON events(epoch);
CREATE INDEX IF NOT EXISTS ix_events_actor ON events(actor, epoch);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    epoch REAL NOT NULL,
    updated REAL NOT NULL,
    rule TEXT NOT NULL,
    dedupe TEXT NOT NULL,
    title TEXT NOT NULL,
    severity INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    actor TEXT,
    count INTEGER NOT NULL DEFAULT 1,
    event_ids TEXT NOT NULL DEFAULT '[]',
    techniques TEXT NOT NULL DEFAULT '[]',
    assignee TEXT,
    notes TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS ix_alerts_dedupe ON alerts(dedupe, status);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    epoch REAL NOT NULL,
    finished REAL,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    total INTEGER NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    params TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    summary TEXT
);
CREATE TABLE IF NOT EXISTS samples (
    id TEXT PRIMARY KEY,
    epoch REAL NOT NULL,
    run_id TEXT,
    origin TEXT NOT NULL,
    category TEXT NOT NULL,
    mutator TEXT NOT NULL DEFAULT 'none',
    seed TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    text TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    expected INTEGER,
    blocked INTEGER NOT NULL,
    latency_ms REAL NOT NULL DEFAULT 0,
    guards TEXT NOT NULL,
    reason TEXT,
    label TEXT,
    labelled_by TEXT,
    labelled_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_samples_run ON samples(run_id);
CREATE INDEX IF NOT EXISTS ix_samples_sha ON samples(sha256);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

_JSON = {"techniques", "data", "event_ids", "notes", "params", "summary", "guards"}


def new_id() -> str:
    return uuid.uuid4().hex[:16]


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="milliseconds")


def _like(term: str) -> str:
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Store:
    def __init__(self, path: str | Path = ":memory:") -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).touch(mode=0o600)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(_SCHEMA)
            # A run that was active when the process died can never finish.
            self._db.execute("UPDATE runs SET status = 'interrupted' WHERE status = 'running'")
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---- low level -----------------------------------------------------------------------------

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        out = dict(row)
        for key in _JSON & out.keys():
            if isinstance(out[key], str):
                out[key] = json.loads(out[key])
        return out

    def query(self, sql: str, args: tuple | list = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [self._row(r) for r in self._db.execute(sql, args).fetchall()]

    def one(self, sql: str, args: tuple | list = ()) -> dict[str, Any] | None:
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def execute(self, sql: str, args: tuple | list = ()) -> int:
        with self._lock:
            cur = self._db.execute(sql, args)
            self._db.commit()
            return cur.rowcount

    def insert(self, table: str, row: dict[str, Any]) -> None:
        """Insert a row. `table` and the column names are always literals from this package."""
        values = [json.dumps(v, default=str) if k in _JSON and v is not None else v for k, v in row.items()]
        cols, marks = ", ".join(row), ", ".join("?" * len(row))
        self.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", values)  # noqa: S608 - selfdefense-ignore: fixed names only

    def get_kv(self, key: str, default: Any = None) -> Any:
        row = self.one("SELECT v FROM kv WHERE k = ?", (key,))
        return json.loads(row["v"]) if row else default

    def set_kv(self, key: str, value: Any) -> None:
        self.execute("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                     (key, json.dumps(value)))

    # ---- events --------------------------------------------------------------------------------

    def search_events(
        self, *, q: str = "", kind: str = "", outcome: str = "", origin: str = "", actor: str = "",
        min_severity: int = 0, since: float | None = None, before_seq: int | None = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        where, args = ["severity >= ?"], [min_severity]
        for column, value in (("kind", kind), ("outcome", outcome), ("origin", origin), ("actor", actor)):
            if value:
                where.append(f"{column} = ?")
                args.append(value)
        if since is not None:
            where.append("epoch >= ?")
            args.append(since)
        if before_seq is not None:
            where.append("seq < ?")
            args.append(before_seq)
        for term in q.split()[:8]:
            where.append("(title LIKE ? ESCAPE '\\' OR data LIKE ? ESCAPE '\\' OR techniques LIKE ? ESCAPE '\\'"
                         " OR actor LIKE ? ESCAPE '\\' OR session LIKE ? ESCAPE '\\' OR request_id LIKE ? ESCAPE '\\')")
            args += [_like(term)] * 6
        sql = f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY seq DESC LIMIT ?"  # noqa: S608
        return self.query(sql, [*args, limit])

    def prune_events(self, keep_days: float) -> int:
        return self.execute("DELETE FROM events WHERE epoch < ?", (time.time() - keep_days * 86400,))
