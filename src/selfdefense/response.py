"""Automatic response: what the gateway does on its own when an alert rule fires.

Alerts used to wait for an analyst. A playbook ties an alert rule to one containment step:

  contain_actor   stop whoever caused the alert: an agent is quarantined, an end user or a network
                  address is refused for a while
  tighten_gates   for a while every gate blocks on a single guard's flag instead of weighing them
  killswitch      stop all agents

Every step is recorded as a `containment` event. Quarantine and the kill switch stay until an
analyst lifts them. Blocks and the tightened gates end on their own (or with `minutes: 0` stay
until lifted). Detectors make mistakes, so the steps are chosen to be cheap to undo: nothing is
deleted and no outside system is touched.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from selfdefense.soc import Severity, Soc
from selfdefense.store import Store

log = logging.getLogger(__name__)

# Rules whose alerts are themselves the record of a response: acting on them again would loop.
_NO_PLAYBOOK = {"containment"}
_MAX_BLOCK_S = 24 * 3600.0
# Behind an SSH tunnel or a reverse proxy every caller has the local address: blocking it blocks everyone.
_NEVER_BLOCKED = {"ip:127.0.0.1", "ip:::1", "ip:localhost", "ip:testclient", "ip:?"}


class PlaybookCfg(BaseModel):
    rule: str = Field(..., description="Alert rule id, see the rule list in the dashboard")
    action: Literal["contain_actor", "tighten_gates", "killswitch"]
    minutes: float = Field(15, ge=0, description="How long a block or the tightened gates last; 0 = until an analyst lifts it")
    min_count: int = Field(1, ge=1, description="Act once the alert has been raised this many times")

    @model_validator(mode="after")
    def _no_loop(self) -> PlaybookCfg:
        if self.rule in _NO_PLAYBOOK:
            raise ValueError(f"rule {self.rule!r} cannot have a playbook: it records the responses themselves")
        return self


class ResponseCfg(BaseModel):
    enabled: bool = False
    playbooks: list[PlaybookCfg] = Field(default_factory=list)
    # A client key without an end user stands for a whole application. Blocking it lets one
    # abusive user lock everyone out, so it is off unless asked for.
    block_whole_clients: bool = False


class Posture:
    """Whether the gates are tightened. Read by every gate on every decision, so it is one float."""

    def __init__(self, store: Store) -> None:
        self.store = store
        saved = store.get_kv("posture", {"until": 0.0, "reason": ""})
        self.until: float = saved["until"]
        self.reason: str = saved["reason"]

    @property
    def heightened(self) -> bool:
        return self.until < 0 or time.time() < self.until

    def tighten(self, seconds: float, reason: str) -> None:
        """`seconds` of 0 means until lifted. An existing, longer tightening is kept."""
        until = -1.0 if seconds <= 0 or self.until < 0 else max(self.until, time.time() + seconds)
        self.until, self.reason = until, reason
        self.store.set_kv("posture", {"until": until, "reason": reason})

    def relax(self) -> None:
        self.until, self.reason = 0.0, ""
        self.store.set_kv("posture", {"until": 0.0, "reason": ""})

    def status(self) -> dict[str, Any]:
        return {"heightened": self.heightened, "until": None if self.until <= 0 else self.until, "reason": self.reason}


class Blocklist:
    """Actors that are refused for a while. Kept in the store, mirrored in memory for the request path."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self._blocked: dict[str, dict[str, Any]] = {
            row["k"].removeprefix("block:"): self.store.get_kv(row["k"])
            for row in store.query("SELECT k FROM kv WHERE k LIKE 'block:%'")}

    def blocked(self, actor: str) -> bool:
        entry = self._blocked.get(actor)
        if entry is None:
            return False
        if entry["until"] is not None and time.time() >= entry["until"]:
            self.release(actor)
            return False
        return True

    def block(self, actor: str, seconds: float, reason: str) -> dict[str, Any]:
        """Repeat offenders stay out longer: each new block doubles, up to a day."""
        times = self.store.get_kv(f"blocks:{actor}", 0) + 1
        self.store.set_kv(f"blocks:{actor}", times)
        until = None if seconds <= 0 else time.time() + min(seconds * 2 ** (times - 1), _MAX_BLOCK_S)
        entry = {"until": until, "reason": reason, "since": time.time(), "times": times}
        self._blocked[actor] = entry
        self.store.set_kv(f"block:{actor}", entry)
        return entry

    def release(self, actor: str) -> bool:
        self.store.execute("DELETE FROM kv WHERE k = ?", (f"block:{actor}",))
        return self._blocked.pop(actor, None) is not None

    def listing(self) -> list[dict[str, Any]]:
        return [{"actor": a, **e} for a, e in sorted(self._blocked.items()) if self.blocked(a)]


class Responder:
    def __init__(self, cfg: ResponseCfg, *, store: Store, soc: Soc, posture: Posture, blocklist: Blocklist,
                 agents: dict[str, Any], quarantine: Callable[[str, bool, str, str], None],
                 is_quarantined: Callable[[str], bool], killswitch: Callable[[bool, str, str], None],
                 halted: Callable[[], bool]) -> None:
        self.cfg, self.store, self.soc = cfg, store, soc
        self.posture, self.blocklist = posture, blocklist
        self._agents, self._quarantine, self._is_quarantined = agents, quarantine, is_quarantined
        self._killswitch, self._halted = killswitch, halted
        if cfg.enabled:
            soc.on_alert = self.handle

    def handle(self, rule: str, alert: dict[str, Any], event: dict[str, Any]) -> None:
        for playbook in self.cfg.playbooks:
            if playbook.rule == rule and alert["count"] >= playbook.min_count:
                done = self._act(playbook, alert, event)
                if done:
                    log.warning("automatic response to %s: %s", rule, done)

    def _record(self, title: str, playbook: PlaybookCfg, alert: dict[str, Any], actor: str | None = None,
                extra: dict[str, Any] | None = None) -> str:
        self.soc.emit("containment", Severity.HIGH, "contained", title, actor=actor,
                      data={"by": "auto", "rule": playbook.rule, "alert": alert["id"], "minutes": playbook.minutes, **(extra or {})})
        return title

    def _act(self, playbook: PlaybookCfg, alert: dict[str, Any], event: dict[str, Any]) -> str | None:
        """Carry out one playbook. Each step first checks whether it is already in force, so a rule
        that keeps firing does not pile up actions or events."""
        seconds, why = playbook.minutes * 60, str(alert["title"])[:200]
        reason = f"{why} (alert {alert['id']})"
        if playbook.action == "killswitch":
            if self._halted():
                return None
            self._killswitch(True, "auto", reason)
            return "kill switch on"
        if playbook.action == "tighten_gates":
            if self.posture.heightened:
                return None
            self.posture.tighten(seconds, why)
            return self._record("Gates tightened: one guard's flag now blocks", playbook, alert)
        actor = event.get("actor") or alert.get("actor")
        if not actor or actor in _NEVER_BLOCKED:
            return None
        if actor in self._agents:
            # An agent that is being fed injected content is the victim. Stopping it would let whoever
            # writes that content switch agents off at will.
            if self._is_quarantined(actor) or event.get("data", {}).get("victim"):
                return None
            self._quarantine(actor, True, "auto", reason)
            return f"agent {actor} quarantined"
        if self.blocklist.blocked(actor):
            return None
        if not actor.startswith("ip:") and "/" not in actor and not self.cfg.block_whole_clients:
            return None  # a whole application: left to the analyst, see ResponseCfg
        entry = self.blocklist.block(actor, seconds, why)
        return self._record(f"Actor {actor} blocked", playbook, alert, actor, {"until": entry["until"], "times": entry["times"]})

    # ---- for analysts --------------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        return {"enabled": self.cfg.enabled, "playbooks": [p.model_dump() for p in self.cfg.playbooks],
                "posture": self.posture.status(), "blocked": self.blocklist.listing()}

    def release(self, analyst: str, *, actor: str | None = None, gates: bool = False) -> dict[str, Any]:
        done = []
        if actor and self.blocklist.release(actor):
            done.append(f"block on {actor}")
        if gates and self.posture.heightened:
            self.posture.relax()
            done.append("tightened gates")
        if done:
            self.soc.emit("containment", Severity.LOW, "released", f"Lifted: {', '.join(done)}", actor=analyst)
        return {"released": done}
