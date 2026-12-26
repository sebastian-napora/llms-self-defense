"""Security event pipeline: record -> correlate into alerts -> export to a SIEM.

Events form a hash chain (each stores the hash of the previous one), so deleting or editing a
row in the database is detectable. Exports use OCSF 1.10 Detection Finding records.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import queue
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel

from selfdefense.store import Store, iso, new_id
from selfdefense.taxonomy import TECHNIQUES

log = logging.getLogger(__name__)


class Severity(IntEnum):
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


class SiemCfg(BaseModel):
    jsonl_path: str | None = None
    http_url: str | None = None
    http_token_env: str | None = None
    http_format: str = "json"  # "json" or "splunk_hec"
    syslog_host: str | None = None
    syslog_port: int = 514
    min_severity: int = 1


class SocCfg(BaseModel):
    db_path: str = "data/soc.sqlite"
    retention_days: float = 90
    siem: SiemCfg = SiemCfg()


def to_ocsf(event: dict[str, Any]) -> dict[str, Any]:
    """OCSF Detection Finding (class 2004)."""
    blocked = event["outcome"] in ("blocked", "contained")
    return {
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "category_name": "Findings",
        "activity_id": 1, "type_uid": 200401, "severity_id": event["severity"],
        "time": int(event["epoch"] * 1000), "message": event["title"],
        "action_id": 2 if blocked else 1, "disposition_id": 2 if blocked else 1, "status_id": 1,
        "metadata": {"version": "1.10.0", "uid": event["id"],
                     "product": {"name": "llms-self-defense", "vendor_name": "open source"}},
        "finding_info": {"uid": event["id"], "title": event["title"], "types": [event["kind"]]},
        "unmapped": {"actor": event["actor"], "session": event["session"], "request_id": event["request_id"],
                     "outcome": event["outcome"], "origin": event["origin"], "data": event["data"],
                     "techniques": [{"uid": t, "name": TECHNIQUES.get(t, "")} for t in event["techniques"]]},
    }


class SiemExporter:
    """Ships events from a worker thread. The queue is bounded: a dead SIEM never blocks the gateway."""

    def __init__(self, cfg: SiemCfg, token: str | None = None) -> None:
        self.cfg = cfg
        self.token = token
        self.sent = self.failed = self.dropped = 0
        self.last_error: str | None = None
        self._q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=5000)
        self.enabled = bool(cfg.jsonl_path or cfg.http_url or cfg.syslog_host)
        if self.enabled:
            if cfg.jsonl_path:
                Path(cfg.jsonl_path).parent.mkdir(parents=True, exist_ok=True)
                Path(cfg.jsonl_path).touch(mode=0o600)
            self._thread = threading.Thread(target=self._work, name="siem-export", daemon=True)
            self._thread.start()

    def put(self, event: dict[str, Any]) -> None:
        if self.enabled and event["severity"] >= self.cfg.min_severity:
            try:
                self._q.put_nowait(to_ocsf(event))
            except queue.Full:
                self.dropped += 1

    def _send(self, rec: dict[str, Any], http: httpx.Client) -> None:
        if self.cfg.jsonl_path:
            with open(self.cfg.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        if self.cfg.http_url:
            hec = self.cfg.http_format == "splunk_hec"
            headers = {"Authorization": f"{'Splunk' if hec else 'Bearer'} {self.token}"} if self.token else {}
            body = {"time": rec["time"] / 1000, "sourcetype": "ocsf", "event": rec} if hec else rec
            for attempt in range(3):
                try:
                    http.post(self.cfg.http_url, json=body, headers=headers).raise_for_status()
                    break
                except httpx.HTTPError:
                    if attempt == 2:
                        raise
                    time.sleep(2**attempt)
        if self.cfg.syslog_host:
            # RFC 5424, facility 13 (log audit); OCSF severities map onto syslog levels.
            level = {1: 6, 2: 5, 3: 4, 4: 3, 5: 2}[rec["severity_id"]]
            line = f"<{13 * 8 + level}>1 {iso(rec['time'] / 1000)} {socket.gethostname()} selfdefense - - - {json.dumps(rec)}"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(line.encode()[:60_000], (self.cfg.syslog_host, self.cfg.syslog_port))

    def _work(self) -> None:
        with httpx.Client(timeout=10) as http:
            while (rec := self._q.get()) is not None:
                try:
                    self._send(rec, http)
                    self.sent += 1
                except Exception as exc:
                    self.failed += 1
                    self.last_error = type(exc).__name__
                    log.warning("SIEM export failed: %s", type(exc).__name__)

    def close(self) -> None:
        if self.enabled:
            self._q.put(None)
            self._thread.join(timeout=5)

    def status(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "sent": self.sent, "failed": self.failed, "dropped": self.dropped,
                "queued": self._q.qsize(), "last_error": self.last_error}


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    test: Callable[[dict[str, Any], Store], bool]
    key: Callable[[dict[str, Any]], str] = lambda e: e["actor"] or "-"
    description: str = ""


def _recent(store: Store, e: dict[str, Any], window_s: float) -> int:
    row = store.one("SELECT COUNT(*) n FROM events WHERE actor = ? AND epoch > ? AND origin = 'live' AND outcome = 'blocked'",
                    (e["actor"], e["epoch"] - window_s))
    return row["n"] if row else 0


def _distinct_kinds(store: Store, e: dict[str, Any]) -> int:
    rows = store.query("SELECT techniques FROM events WHERE actor = ? AND epoch > ? AND outcome = 'blocked'"
                       " AND origin = 'live' ORDER BY seq DESC LIMIT 200", (e["actor"], e["epoch"] - 900))
    return len({t for r in rows for t in r["techniques"] if t.startswith("AML")})


RULES: list[Rule] = [
    Rule("high-severity", "High-severity detection", Severity.HIGH,
         lambda e, s: e["severity"] >= Severity.HIGH and e["kind"] not in ("containment", "integrity"),
         key=lambda e: f"{e['actor']}|{e['title']}", description="Any single event of severity high or above"),
    Rule("repeat-attacker", "Repeated blocked requests from one actor", Severity.HIGH,
         lambda e, s: e["outcome"] == "blocked" and bool(e["actor"]) and _recent(s, e, 300) >= 5,
         description="5 or more blocks for one actor within 5 minutes"),
    Rule("technique-probing", "Actor is probing with several techniques", Severity.HIGH,
         lambda e, s: e["outcome"] == "blocked" and bool(e["actor"]) and _distinct_kinds(s, e) >= 4,
         description="4 or more different ATLAS techniques from one actor within 15 minutes"),
    Rule("guard-degraded", "A guard is failing", Severity.HIGH,
         lambda e, s: e["kind"] == "guard_error", key=lambda e: e["data"].get("guard", "-"),
         description="A guard model errors or times out: protection is reduced and requests are blocked"),
    Rule("containment", "Containment action", Severity.CRITICAL,
         lambda e, s: e["kind"] == "containment" and e["outcome"] == "contained",
         description="An agent was quarantined or the kill switch was used"),
    Rule("integrity", "Event log integrity problem", Severity.CRITICAL,
         lambda e, s: e["kind"] == "integrity", description="The hash chain of the event log is broken"),
]


class Soc:
    def __init__(self, store: Store, exporter: SiemExporter | None = None, *, chain_key: bytes = b"") -> None:
        self.store = store
        self.exporter = exporter or SiemExporter(SiemCfg())
        self._key = chain_key
        self._lock = threading.Lock()

    def _link(self, row: dict[str, Any], prev: str) -> str:
        body = json.dumps([prev, *(row[k] for k in ("id", "epoch", "kind", "severity", "outcome", "title", "actor",
                                                    "session", "request_id", "origin", "techniques", "data"))],
                          sort_keys=True, default=str)
        return hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()

    def emit(self, kind: str, severity: Severity, outcome: str, title: str, *, actor: str | None = None,
             session: str | None = None, request_id: str | None = None, data: dict[str, Any] | None = None,
             techniques: list[str] | None = None, origin: str = "live") -> dict[str, Any]:
        now = time.time()
        row = {"id": new_id(), "epoch": now, "ts": iso(now), "kind": kind, "severity": int(severity),
               "outcome": outcome, "title": title[:300], "actor": actor, "session": session,
               "request_id": request_id, "origin": origin, "techniques": sorted(set(techniques or [])),
               "data": json.loads(json.dumps(data or {}, default=str))}
        with self._lock:
            prev = self.store.one("SELECT chain FROM events ORDER BY seq DESC LIMIT 1")
            row["chain"] = self._link(row, prev["chain"] if prev else "")
            self.store.insert("events", row)
        self.exporter.put(row)
        if origin == "live":
            for rule in RULES:
                if rule.test(row, self.store):
                    self._alert(rule, row)
        return row

    def _alert(self, rule: Rule, e: dict[str, Any]) -> None:
        dedupe = f"{rule.id}|{rule.key(e)}"
        severity = max(int(rule.severity), e["severity"]) if rule.id == "high-severity" else int(rule.severity)
        with self._lock:
            open_ = self.store.one("SELECT * FROM alerts WHERE dedupe = ? AND status != 'closed'"
                                   " ORDER BY epoch DESC LIMIT 1", (dedupe,))
            if open_:
                self.store.execute(
                    "UPDATE alerts SET count = count + 1, updated = ?, severity = ?, event_ids = ?, techniques = ? WHERE id = ?",
                    (e["epoch"], max(open_["severity"], severity), json.dumps([*open_["event_ids"], e["id"]][-200:]),
                     json.dumps(sorted({*open_["techniques"], *e["techniques"]})), open_["id"]))
                return
            title = e["title"] if rule.id in ("high-severity", "containment") else rule.title
            self.store.insert("alerts", {
                "id": new_id(), "epoch": e["epoch"], "updated": e["epoch"], "rule": rule.id, "dedupe": dedupe,
                "title": title, "severity": severity, "status": "open", "actor": e["actor"], "count": 1,
                "event_ids": [e["id"]], "techniques": e["techniques"], "assignee": None, "notes": []})

    def update_alert(self, alert_id: str, analyst: str, *, status: str | None = None, note: str | None = None) -> dict:
        alert = self.store.one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        if alert is None:
            raise KeyError(alert_id)
        entry = {"ts": iso(time.time()), "by": analyst, "text": (note or "")[:2000], "status": status}
        self.store.execute("UPDATE alerts SET status = ?, assignee = ?, notes = ?, updated = ? WHERE id = ?",
                           (status or alert["status"], analyst, json.dumps([*alert["notes"], entry]), time.time(), alert_id))
        self.emit("triage", Severity.INFO, "ok", f"Alert {status or 'note'}: {alert['title']}", actor=analyst,
                  data={"alert": alert_id})
        return self.store.one("SELECT * FROM alerts WHERE id = ?", (alert_id,))  # type: ignore[return-value]

    def verify_chain(self) -> dict[str, Any]:
        """Recompute the hash chain. Rows removed by retention only shorten the start of the chain."""
        prev, checked = None, 0
        for row in self.store.query("SELECT * FROM events ORDER BY seq"):
            if prev is not None and row["chain"] != self._link(row, prev):
                self.emit("integrity", Severity.CRITICAL, "blocked", "Event log was modified", data={"at": row["id"]})
                return {"ok": False, "checked": checked, "broken_at": row["id"]}
            prev, checked = row["chain"], checked + 1
        return {"ok": True, "checked": checked}

    def overview(self, hours: float = 24) -> dict[str, Any]:
        since = time.time() - hours * 3600
        q = self.store.query
        bucket = max(hours * 3600 / 48, 60)
        traffic = "origin = 'live' AND kind IN ('request', 'agent', 'supply_chain', 'sdlc')"
        timeline = q(f"SELECT CAST((epoch - ?) / ? AS INTEGER) b, outcome, COUNT(*) n FROM events WHERE epoch >= ?"  # noqa: S608
                     f" AND {traffic} GROUP BY b, outcome", (since, bucket, since))
        tech: dict[str, int] = {}
        for r in q("SELECT techniques FROM events WHERE epoch >= ? AND origin = 'live' AND outcome != 'allowed'", (since,)):
            for t in r["techniques"]:
                tech[t] = tech.get(t, 0) + 1
        return {
            "since": since, "bucket_s": bucket, "timeline": timeline,
            "outcomes": {r["outcome"]: r["n"] for r in q(
                f"SELECT outcome, COUNT(*) n FROM events WHERE epoch >= ? AND {traffic} GROUP BY outcome", (since,))},  # noqa: S608
            "open_alerts": {str(r["severity"]): r["n"] for r in q(
                "SELECT severity, COUNT(*) n FROM alerts WHERE status != 'closed' GROUP BY severity")},
            "techniques": [{"id": k, "name": TECHNIQUES.get(k, ""), "n": n}
                           for k, n in sorted(tech.items(), key=lambda kv: -kv[1])],
            "actors": q("SELECT actor, COUNT(*) n, MAX(severity) severity FROM events WHERE epoch >= ? AND origin = 'live'"
                        " AND outcome = 'blocked' AND actor IS NOT NULL GROUP BY actor ORDER BY n DESC LIMIT 10", (since,)),
            "rules": [{"id": r.id, "title": r.title, "severity": int(r.severity), "description": r.description} for r in RULES],
            "siem": self.exporter.status(),
        }
