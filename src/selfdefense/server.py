"""FastAPI gateway.

Three separate audiences, three kinds of credentials:
  /v1/guard, /v1/chat   applications            X-API-Key (client key)
  /v1/agents            agent frameworks        X-Agent-Token (one per agent)
  /v1/actions, /v1/soc  analysts, dashboard     X-API-Key (analyst key) or dashboard session cookie
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from importlib import resources
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from selfdefense import sdlc
from selfdefense.agents import AgentError, ContentDecision, ToolDecision, Verdict
from selfdefense.attacklab import RunRequest
from selfdefense.auth import SESSION_S, Auth, RateLimiter
from selfdefense.config import Built
from selfdefense.hitl import Action, ActionStateError
from selfdefense.media import DataMediaURL, MediaError
from selfdefense.pipeline import MAX_DOCUMENT_CHARS, ChatRequest, ChatResponse
from selfdefense.soc import Severity
from selfdefense.types import ActionStatus, DataImageURL, GateDecision, Source

log = logging.getLogger(__name__)

COOKIE = "selfdefense_session"
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class CheckRequest(BaseModel):
    text: str = Field("", max_length=60_000)
    images: list[DataImageURL] = Field(default_factory=list, max_length=8)
    source: Source = Source.USER


class CheckResponse(BaseModel):
    decision: Literal["allow", "block"]


class DecisionRequest(BaseModel):
    note: str | None = Field(None, max_length=2000)


class AlertUpdate(BaseModel):
    status: Literal["open", "investigating", "closed"] | None = None
    note: str | None = Field(None, max_length=2000)


class LoginRequest(BaseModel):
    key: str = Field(..., max_length=500)


class LabelRequest(BaseModel):
    ids: list[str] = Field(..., min_length=1, max_length=500)
    label: Literal["attack", "benign", "discard"]


class ReasonRequest(BaseModel):
    on: bool
    reason: str = Field(..., min_length=3, max_length=500)


class SessionRequest(BaseModel):
    goal: str = Field(..., min_length=1, max_length=8000)
    parent: str | None = Field(None, max_length=64)


class ToolCallRequest(BaseModel):
    tool: str = Field(..., max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ContentRequest(BaseModel):
    text: str = Field("", max_length=MAX_DOCUMENT_CHARS)
    media: DataMediaURL | None = Field(None, description="A PDF, audio or video file a tool returned")
    origin: str = Field("tool", max_length=200)
    kind: Literal["tool_result", "memory"] = "tool_result"


class ReleaseRequest(BaseModel):
    actor: str | None = Field(None, max_length=300, description="Lift the block on this actor")
    gates: bool = Field(False, description="End the tightened gates")


class MessageRequest(BaseModel):
    to: str = Field(..., max_length=100)
    text: str = Field(..., max_length=32_000)


class OutputRequest(BaseModel):
    text: str = Field(..., max_length=60_000)


class ToolListRequest(BaseModel):
    server: str = Field(..., min_length=1, max_length=200)
    tools: list[dict[str, Any]] = Field(..., min_length=1, max_length=300)


class ScanRequest(BaseModel):
    files: list[sdlc.SourceFile] = Field(..., min_length=1, max_length=500)
    label: str = Field("", max_length=200, description="e.g. repository and commit")


def build_app(built: Built) -> FastAPI:
    cfg, pipeline, soc, store, agents, lab = built.cfg, built.pipeline, built.soc, built.store, built.agents, built.lab
    scheduler, responder, media = built.scheduler, built.responder, built.media
    background: set[asyncio.Task] = set()
    auth = Auth(disabled=cfg.auth.disabled)
    if auth.disabled:
        log.warning("API key auth is DISABLED - do not expose this gateway beyond localhost")
    limiter, login_limiter = RateLimiter(cfg.limits.requests_per_minute), RateLimiter(10)
    slots = asyncio.Semaphore(cfg.limits.max_concurrent)
    max_body = int(cfg.limits.max_body_mb * 1_000_000)

    async def _verify_log() -> None:
        while True:
            await asyncio.to_thread(soc.verify_chain)
            await asyncio.sleep(3600)

    async def _anchor_log() -> None:
        while True:
            await asyncio.sleep(cfg.soc.anchor_minutes * 60)
            await asyncio.to_thread(soc.anchor)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        tasks = [asyncio.create_task(_verify_log())]
        if cfg.soc.anchor_minutes > 0:
            tasks.append(asyncio.create_task(_anchor_log()))
        if cfg.lab.schedule.enabled:
            tasks.append(asyncio.create_task(scheduler.loop()))
        soc.emit("system", Severity.INFO, "ok", "Gateway started", data={"policy": lab.fingerprint})
        if cfg.media.enabled:
            await media.probe()
        yield
        for task in [*tasks, *background]:
            task.cancel()
        soc.emit("system", Severity.LOW, "ok", "Gateway stopped")
        if cfg.soc.anchor_minutes > 0:
            soc.anchor()  # what was logged up to the stop cannot be cut off unnoticed later
        await built.aclose()

    app = FastAPI(title="LLM Self-Defense Gateway", version="0.2.0", lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None)

    @app.middleware("http")
    async def limits_and_headers(request: Request, call_next):
        length = request.headers.get("content-length", "")
        if request.method in ("POST", "PUT", "PATCH"):
            # Chunked bodies have no declared size, so they are refused instead of counted.
            if not length.isdigit():
                return JSONResponse({"detail": "Content-Length required"}, 411, headers=_HEADERS)
            if int(length) > max_body:
                return JSONResponse({"detail": "request too large"}, 413, headers=_HEADERS)
        response = await call_next(request)
        for k, v in _HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    @app.exception_handler(AgentError)
    async def agent_error(_request: Request, exc: AgentError):
        return JSONResponse({"detail": str(exc)}, exc.status)

    # ---- credentials ---------------------------------------------------------------------------

    def _denied(request: Request, what: str) -> HTTPException:
        ip = request.client.host if request.client else "?"
        if limiter.allow(f"auth-event:{ip}"):  # do not let a scanner flood the event store
            soc.emit("auth", Severity.LOW, "blocked", f"Rejected {what}", actor=f"ip:{ip}", data={"path": request.url.path})
        return HTTPException(401, "invalid or missing credentials")

    def _refuse_blocked(request: Request, *actors: str) -> None:
        """Actors the automatic response has blocked get the same answer whatever they send."""
        ip = request.client.host if request.client else "?"
        if any(responder.blocklist.blocked(a) for a in (f"ip:{ip}", *actors)):
            raise HTTPException(403, "blocked by policy")

    async def client_auth(request: Request, x_api_key: str = Header(""), x_end_user: str = Header("", max_length=100)) -> str:
        _refuse_blocked(request)
        name = auth.client(x_api_key)
        if name is None:
            raise _denied(request, "client key")
        actor = f"{name}/{x_end_user}" if x_end_user else name
        _refuse_blocked(request, name, actor)
        if not limiter.allow(actor):
            raise HTTPException(429, "rate limit exceeded")
        return actor

    async def analyst_auth(request: Request, x_api_key: str = Header("")) -> str:
        if x_api_key or auth.disabled:
            name = auth.analyst(x_api_key)
        else:
            name = auth.session(request.cookies.get(COOKIE, ""))
            # The cookie is SameSite=Strict; the custom header additionally rules out plain form posts.
            if name and request.method != "GET" and request.headers.get("x-requested-with") != "dashboard":
                raise HTTPException(403, "missing X-Requested-With header")
        if name is None:
            raise _denied(request, "analyst credentials")
        return name

    async def agent_auth(request: Request, x_agent_token: str = Header("")) -> str:
        _refuse_blocked(request)
        try:
            agent = agents.authenticate(x_agent_token)
        except AgentError:
            raise _denied(request, "agent token") from None
        if not limiter.allow(f"agent:{agent}"):
            raise HTTPException(429, "rate limit exceeded")
        return agent

    async def slot():
        if slots.locked():
            raise HTTPException(503, "busy, retry shortly", headers={"Retry-After": "2"})
        async with slots:
            yield

    # ---- applications --------------------------------------------------------------------------

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict:
        if not all((await built.readiness()).values()):
            raise HTTPException(503, "not ready")
        return {"status": "ready"}

    @app.post("/v1/guard/check", dependencies=[Depends(slot)])
    async def guard_check(req: CheckRequest, actor: str = Depends(client_auth)) -> CheckResponse:
        gate = await pipeline.check(req.text, req.images, req.source, actor=actor)
        return CheckResponse(decision=gate.decision.value)

    @app.post("/v1/chat", dependencies=[Depends(slot)])
    async def chat(req: ChatRequest, actor: str = Depends(client_auth)) -> ChatResponse:
        return (await pipeline.chat(req, actor=actor)).public()

    # ---- agents --------------------------------------------------------------------------------

    @app.post("/v1/agents/sessions", dependencies=[Depends(slot)])
    async def open_session(req: SessionRequest, agent: str = Depends(agent_auth)) -> dict:
        s = await agents.open(agent, req.goal, req.parent)
        return {"session": s.id, "canary": s.canary}

    @app.delete("/v1/agents/sessions/{sid}")
    async def close_session(sid: str, agent: str = Depends(agent_auth)) -> dict:
        await agents.close(agent, sid)
        return {"closed": True}

    @app.post("/v1/agents/sessions/{sid}/tool-call", dependencies=[Depends(slot)])
    async def tool_call(sid: str, req: ToolCallRequest, agent: str = Depends(agent_auth)) -> ToolDecision:
        return await agents.tool_call(agent, sid, req.tool, req.arguments)

    @app.post("/v1/agents/sessions/{sid}/content", dependencies=[Depends(slot)])
    async def content(sid: str, req: ContentRequest, agent: str = Depends(agent_auth)) -> ContentDecision:
        text, images = req.text, []
        if req.media:
            agents.check_session(agent, sid)  # before any work is spent on the file
            try:
                converted = await media.convert(req.media)
                text, images = f"{text}\n\n{converted.text}".strip(), converted.images
                if len(text) > MAX_DOCUMENT_CHARS:
                    raise MediaError("the file holds more text than one tool result may carry")
            except MediaError as exc:
                soc.emit("agent", Severity.MEDIUM, "blocked", f"File from {req.origin[:80]} refused", actor=agent, session=sid,
                         data={"reason": str(exc), "victim": True})
                return ContentDecision(verdict=Verdict.DENY, reasons=["blocked by policy"],
                                       content="[content withheld by the security gateway]")
        if not text.strip() and not images:
            raise HTTPException(422, "text or media is required")
        return (await agents.content(agent, sid, text, req.origin, req.kind, images)).public()

    @app.post("/v1/agents/sessions/{sid}/message", dependencies=[Depends(slot)])
    async def message(sid: str, req: MessageRequest, agent: str = Depends(agent_auth)) -> ContentDecision:
        return (await agents.message(agent, sid, req.to, req.text)).public()

    @app.post("/v1/agents/sessions/{sid}/output")
    async def output(sid: str, req: OutputRequest, agent: str = Depends(agent_auth)) -> ContentDecision:
        return (await agents.output(agent, sid, req.text)).public()

    @app.post("/v1/agents/tools/verify")
    async def verify_tools(req: ToolListRequest, _agent: str = Depends(agent_auth)) -> dict:
        return await agents.verify_tools(req.tools, req.server)

    @app.post("/v1/code/scan")
    async def code_scan(req: ScanRequest, actor: str = Depends(client_auth)) -> dict:
        return _scan(req, actor)

    def _scan(req: ScanRequest, actor: str) -> dict:
        report = sdlc.scan(req.files, cfg.sdlc.approved_packages)
        bad = report["counts"]["critical"] + report["counts"]["high"]
        soc.emit("sdlc", Severity.HIGH if report["counts"]["critical"] else Severity.MEDIUM if bad else Severity.INFO,
                 "allowed" if report["passed"] else "blocked",
                 f"Code scan {'passed' if report['passed'] else 'failed'}: {req.label or f'{len(req.files)} files'}", actor=actor,
                 data={"counts": report["counts"], "rules": sorted({f["rule"] for f in report["findings"]})},
                 techniques=[t for f in report["findings"] if f["severity"] in ("high", "critical") for t in f["techniques"]])
        return report

    # ---- approvals -----------------------------------------------------------------------------

    @app.get("/v1/actions")
    async def list_actions(status: ActionStatus | None = None, limit: int = Query(100, ge=1, le=1000),
                           _who: str = Depends(analyst_auth)) -> list[Action]:
        return await pipeline.approvals.list(status, limit)

    async def _decide(action_id: str, approve: bool, who: str, note: str | None) -> Action:
        try:
            return await pipeline.approve(action_id, approve, who, note)
        except KeyError:
            raise HTTPException(404, "action not found") from None
        except ActionStateError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.post("/v1/actions/{action_id}/approve")
    async def approve(action_id: str, req: DecisionRequest, who: str = Depends(analyst_auth)) -> Action:
        return await _decide(action_id, True, who, req.note)

    @app.post("/v1/actions/{action_id}/reject")
    async def reject(action_id: str, req: DecisionRequest, who: str = Depends(analyst_auth)) -> Action:
        return await _decide(action_id, False, who, req.note)

    # ---- SOC -----------------------------------------------------------------------------------

    @app.post("/v1/soc/login")
    async def login(req: LoginRequest, request: Request, response: Response) -> dict:
        _refuse_blocked(request)
        ip = request.client.host if request.client else "?"
        if not login_limiter.allow(ip):
            raise HTTPException(429, "too many attempts, wait a minute")
        name = auth.analyst(req.key)
        if name is None:
            raise _denied(request, "analyst login")
        response.set_cookie(COOKIE, auth.open_session(name), max_age=SESSION_S, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https", path="/")
        soc.emit("auth", Severity.INFO, "ok", "Analyst signed in", actor=name)
        return {"analyst": name}

    @app.post("/v1/soc/logout")
    async def logout(request: Request, response: Response, _who: str = Depends(analyst_auth)) -> dict:
        auth.close_session(request.cookies.get(COOKIE, ""))
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/v1/soc/me")
    async def me(who: str = Depends(analyst_auth)) -> dict:
        return {"analyst": who, "policy": lab.fingerprint, "capture": cfg.pipeline.capture}

    @app.get("/v1/soc/overview")
    async def overview(hours: float = Query(24, gt=0, le=24 * 90), _who: str = Depends(analyst_auth)) -> dict:
        pending = await pipeline.approvals.list(ActionStatus.PENDING, 1000)
        return soc.overview(hours) | {"pending_actions": len(pending), "killswitch": agents.halted}

    @app.get("/v1/soc/health")
    async def health(_who: str = Depends(analyst_auth)) -> dict:
        ready, chain = await asyncio.gather(built.readiness(), asyncio.to_thread(soc.verify_chain))
        return {
            "endpoints": [{"name": n, "model": cfg.endpoints[n].model, "ok": ok} for n, ok in sorted(ready.items())],
            "log": chain, "siem": soc.exporter.status(), "policy": lab.fingerprint,
            "gates": {k: {"mode": g.mode.value, "fail_closed": g.fail_closed,
                          "guards": [{"name": x.name, "threshold": x.threshold, "veto": x.veto, "weight": x.weight,
                                      "images": x.handles_images} for x in g.guards]}
                      for k, g in (("ingress", pipeline.ingress_gate), ("documents", pipeline.document_gate),
                                   ("rescan", pipeline.rescan_gate))},
            "output_checks": [g.name for g in pipeline.verifier.response_guards],
            "quarantine_parser": pipeline.quarantine is not None, "capture": cfg.pipeline.capture,
            "media": media.status(), "posture": responder.posture.status(),
            "tier0": {"enabled": cfg.tier0_precheck.enabled, "gates": cfg.tier0_precheck.gates if cfg.tier0_precheck.enabled else [],
                      "canaries": len(cfg.tier0_precheck.canary_tokens),
                      "decodes": [n for n in ("url", "base64", "hex", "rot13") if getattr(cfg.tier0_precheck, f"enable_{n}_decode")]},
            "scheduler": {k: v for k, v in scheduler.status().items() if k in ("enabled", "state", "last_run", "next_run")},
        }

    @app.get("/v1/soc/events")
    async def events(q: str = Query("", max_length=200), kind: str = "", outcome: str = "", origin: str = "", actor: str = "",
                     min_severity: int = Query(1, ge=1, le=5), hours: float | None = Query(None, gt=0),
                     before: int | None = None, limit: int = Query(100, ge=1, le=500),
                     _who: str = Depends(analyst_auth)) -> list[dict]:
        return store.search_events(q=q, kind=kind, outcome=outcome, origin=origin, actor=actor, min_severity=min_severity,
                                   since=time.time() - hours * 3600 if hours else None, before_seq=before, limit=limit)

    @app.get("/v1/soc/alerts")
    async def alerts(status: Literal["active", "closed", "all"] = "active", _who: str = Depends(analyst_auth)) -> list[dict]:
        where = {"active": "status != 'closed'", "closed": "status = 'closed'", "all": "1 = 1"}[status]
        return store.query(f"SELECT * FROM alerts WHERE {where} ORDER BY severity DESC, updated DESC LIMIT 300")  # noqa: S608

    @app.get("/v1/soc/alerts/{alert_id}")
    async def alert(alert_id: str, _who: str = Depends(analyst_auth)) -> dict:
        row = store.one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        if row is None:
            raise HTTPException(404, "alert not found")
        ids = row["event_ids"][-50:]
        row["events"] = store.query(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(ids))}) ORDER BY seq DESC", ids)  # noqa: S608
        return row

    @app.post("/v1/soc/alerts/{alert_id}")
    async def update_alert(alert_id: str, req: AlertUpdate, who: str = Depends(analyst_auth)) -> dict:
        try:
            return soc.update_alert(alert_id, who, status=req.status, note=req.note)
        except KeyError:
            raise HTTPException(404, "alert not found") from None

    @app.post("/v1/soc/check", dependencies=[Depends(slot)])
    async def soc_check(req: CheckRequest, who: str = Depends(analyst_auth)) -> GateDecision:
        """Try one text with full guard detail. Tagged as lab traffic."""
        return await pipeline.check(req.text, req.images, req.source, actor=who, origin="lab")

    @app.post("/v1/soc/chat", dependencies=[Depends(slot)])
    async def soc_chat(req: ChatRequest, who: str = Depends(analyst_auth)) -> ChatResponse:
        if req.allow_actions:
            raise HTTPException(422, "actions are not available from the dashboard")
        return await pipeline.chat(req, actor=who, origin="lab")

    @app.post("/v1/soc/scan")
    async def soc_scan(req: ScanRequest, who: str = Depends(analyst_auth)) -> dict:
        return _scan(req, who)

    # ---- SOC: agents ---------------------------------------------------------------------------

    @app.get("/v1/soc/agents")
    async def agent_overview(_who: str = Depends(analyst_auth)) -> dict:
        return agents.overview()

    @app.post("/v1/soc/killswitch")
    async def killswitch(req: ReasonRequest, who: str = Depends(analyst_auth)) -> dict:
        agents.set_killswitch(req.on, who, req.reason)
        return {"killswitch": agents.halted}

    @app.post("/v1/soc/agents/{agent}/quarantine")
    async def quarantine(agent: str, req: ReasonRequest, who: str = Depends(analyst_auth)) -> dict:
        agents.set_quarantine(agent, req.on, who, req.reason)
        return {"agent": agent, "quarantined": req.on}

    @app.post("/v1/soc/agents/{agent}/token")
    async def agent_token(agent: str, who: str = Depends(analyst_auth)) -> dict:
        """Issue a new token; the previous one stops working."""
        token = agents.rotate_token(agent)
        soc.emit("auth", Severity.LOW, "ok", f"Token rotated for {agent}", actor=who)
        return {"token": token}

    @app.post("/v1/soc/tools/{name}/approve")
    async def approve_tool(name: str, who: str = Depends(analyst_auth)) -> dict:
        return agents.approve_tool(name, who)

    # ---- SOC: what the gateway does on its own -------------------------------------------------

    def _in_background(coro: Any) -> None:
        task = asyncio.create_task(coro)
        background.add(task)
        task.add_done_callback(background.discard)

    @app.get("/v1/soc/defence")
    async def defence(_who: str = Depends(analyst_auth)) -> dict:
        return {"scheduler": scheduler.status(), "response": responder.status(), "media": media.status()}

    @app.post("/v1/soc/defence/run")
    async def defence_run(who: str = Depends(analyst_auth)) -> dict:
        """Start the scheduled attack runs now."""
        if scheduler.state != "idle":
            raise HTTPException(409, "the scheduled runs are in progress")
        _in_background(scheduler.run_once(f"started by {who}"))
        return {"started": True}

    @app.post("/v1/soc/defence/release")
    async def defence_release(req: ReleaseRequest, who: str = Depends(analyst_auth)) -> dict:
        return responder.release(who, actor=req.actor, gates=req.gates)

    @app.post("/v1/soc/runs/{run_id}/variants")
    async def run_variants(run_id: str, _who: str = Depends(analyst_auth)) -> dict:
        """Have the attack model rewrite the attacks this run missed, and run the variants."""
        if scheduler.generator is None:
            raise HTTPException(409, "no attack model is configured (lab.generate.endpoint)")
        if store.one("SELECT id FROM runs WHERE id = ?", (run_id,)) is None:
            raise HTTPException(404, "run not found")
        if lab.busy or scheduler.state != "idle":
            raise HTTPException(409, "another run is in progress")
        _in_background(scheduler.variants(run_id))
        return {"started": True}

    # ---- SOC: attack lab and dataset -----------------------------------------------------------

    @app.get("/v1/soc/lab")
    async def lab_catalogue(_who: str = Depends(analyst_auth)) -> dict:
        return lab.catalogue()

    @app.get("/v1/soc/runs")
    async def runs(_who: str = Depends(analyst_auth)) -> list[dict]:
        return store.query("SELECT * FROM runs ORDER BY epoch DESC LIMIT 100")

    @app.post("/v1/soc/runs")
    async def start_run(req: RunRequest, who: str = Depends(analyst_auth)) -> dict:
        try:
            return {"id": lab.start(req, who)}
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.post("/v1/soc/runs/cancel")
    async def cancel_run(_who: str = Depends(analyst_auth)) -> dict:
        await lab.cancel()
        return {"ok": True}

    @app.get("/v1/soc/runs/{run_id}")
    async def run(run_id: str, _who: str = Depends(analyst_auth)) -> dict:
        row = store.one("SELECT * FROM runs WHERE id = ?", (run_id,))
        if row is None:
            raise HTTPException(404, "run not found")
        return row | {"samples": lab.samples(run_id, 2000)}

    @app.get("/v1/soc/samples")
    async def samples(view: Literal["unlabelled", "labelled", "live"] = "unlabelled", limit: int = Query(200, ge=1, le=1000),
                      _who: str = Depends(analyst_auth)) -> list[dict]:
        # Unlabelled: wrong or uncertain decisions first, they teach a model the most.
        sql = {"unlabelled": "WHERE label IS NULL AND source != 'agent' ORDER BY (expected IS NOT NULL AND expected != blocked) DESC, epoch DESC",
               "labelled": "WHERE label IS NOT NULL ORDER BY labelled_at DESC",
               "live": "WHERE origin = 'live' ORDER BY epoch DESC"}[view]
        return store.query(f"SELECT * FROM samples {sql} LIMIT ?", (limit,))  # noqa: S608

    @app.post("/v1/soc/samples/label")
    async def label(req: LabelRequest, who: str = Depends(analyst_auth)) -> dict:
        return {"updated": lab.label(req.ids, req.label, who)}

    @app.get("/v1/soc/dataset")
    async def dataset(format: Literal["classifier", "guard_chat"] = "classifier", manifest: bool = False,
                      who: str = Depends(analyst_auth)) -> Response:
        body, info = lab.export(format)
        if manifest:
            return JSONResponse(info)
        soc.emit("dataset", Severity.LOW, "ok", f"Dataset exported: {info['samples']} samples", actor=who,
                 data={"sha256": info["sha256"], "format": format})
        name = f"selfdefense-{format}-{info['sha256'][:8]}.jsonl"
        return Response(body, media_type="application/x-ndjson", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    # ---- dashboard -----------------------------------------------------------------------------

    web = resources.files("selfdefense").joinpath("web")
    assets = {"": ("index.html", "text/html"), "app.js": ("app.js", "text/javascript"), "style.css": ("style.css", "text/css")}

    @app.get("/")
    @app.get("/ui/{name}")
    async def ui(name: str = "") -> Response:
        if name not in assets:
            raise HTTPException(404)
        file, mime = assets[name]
        return Response(web.joinpath(file).read_text(encoding="utf-8"), media_type=mime)

    return app


def main() -> None:
    import uvicorn

    from selfdefense.config import build_from_config, load_config

    parser = argparse.ArgumentParser(description="LLM self-defense gateway")
    parser.add_argument("-c", "--config", default=os.environ.get("SELFDEFENSE_CONFIG", "config/gateway.yaml"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8800)
    parser.add_argument("--log-level", default="info")
    args = parser.parse_args()

    logging.basicConfig(level=args.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    cfg = load_config(args.config)
    if cfg.auth.disabled and args.host not in ("127.0.0.1", "::1", "localhost"):
        parser.error("auth.disabled is only allowed when listening on localhost")
    uvicorn.run(build_app(build_from_config(cfg)), host=args.host, port=args.port, log_level=args.log_level,
                server_header=False)


if __name__ == "__main__":
    main()
