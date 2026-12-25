"""FastAPI gateway.

Endpoints
  POST /v1/guard/check            run the ingress gate only (for apps that call their own LLM)
  POST /v1/chat                   full guarded pipeline
  GET  /v1/actions                list queued / decided actions
  POST /v1/actions/{id}/approve   named analyst approves -> executor runs it
  POST /v1/actions/{id}/reject
  GET  /healthz, /readyz
"""

from __future__ import annotations

import argparse
import hmac
import logging
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from selfdefense.hitl import Action, ActionStateError
from selfdefense.pipeline import ChatRequest, ChatResponse, Pipeline
from selfdefense.types import ActionStatus, DataImageURL, GateDecision, Source

log = logging.getLogger(__name__)


class CheckRequest(BaseModel):
    text: str = Field("", max_length=200_000)
    images: list[DataImageURL] = Field(default_factory=list, max_length=8)
    source: Source = Source.USER


class DecisionRequest(BaseModel):
    analyst: str = Field(..., min_length=1, max_length=120)
    note: str | None = Field(None, max_length=2000)


def _key_checker(env_var: str, *, disabled: bool):
    expected = os.environ.get(env_var, "")

    async def check(x_api_key: str = Header("", alias="X-API-Key")) -> None:
        if disabled:
            return
        if not expected or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
            raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

    return check


def build_app(pipeline: Pipeline, *, auth_disabled: bool = False, readiness=None, on_shutdown=None) -> FastAPI:
    if auth_disabled:
        log.warning("API key auth is DISABLED - do not expose this gateway beyond localhost")
    elif not os.environ.get("SELFDEFENSE_API_KEY") or not os.environ.get("SELFDEFENSE_APPROVER_KEY"):
        raise RuntimeError("set SELFDEFENSE_API_KEY and SELFDEFENSE_APPROVER_KEY (or auth.disabled: true for local dev)")

    client_auth = _key_checker("SELFDEFENSE_API_KEY", disabled=auth_disabled)
    approver_auth = _key_checker("SELFDEFENSE_APPROVER_KEY", disabled=auth_disabled)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if on_shutdown:
            await on_shutdown()

    app = FastAPI(title="LLM Self-Defense Gateway", version="0.1.0", lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict:
        backends = await readiness() if readiness else {}
        ready = all(backends.values())
        if not ready:
            raise HTTPException(status_code=503, detail={"backends": backends})
        return {"status": "ready", "backends": backends}

    @app.post("/v1/guard/check", response_model=GateDecision, dependencies=[Depends(client_auth)])
    async def guard_check(req: CheckRequest) -> GateDecision:
        return await pipeline.check(req.text, req.images, req.source)

    @app.post("/v1/chat", response_model=ChatResponse, dependencies=[Depends(client_auth)])
    async def chat(req: ChatRequest) -> ChatResponse:
        return await pipeline.chat(req)

    @app.get("/v1/actions", response_model=list[Action], dependencies=[Depends(approver_auth)])
    async def list_actions(status: ActionStatus | None = None, limit: int = Query(100, ge=1, le=1000)):
        return await pipeline.approvals.list(status, limit)

    async def _decide(action_id: str, approve: bool, req: DecisionRequest) -> Action:
        try:
            return await pipeline.approve(action_id, approve, req.analyst, req.note)
        except KeyError:
            raise HTTPException(status_code=404, detail="action not found") from None
        except ActionStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @app.post("/v1/actions/{action_id}/approve", response_model=Action, dependencies=[Depends(approver_auth)])
    async def approve(action_id: str, req: DecisionRequest) -> Action:
        return await _decide(action_id, True, req)

    @app.post("/v1/actions/{action_id}/reject", response_model=Action, dependencies=[Depends(approver_auth)])
    async def reject(action_id: str, req: DecisionRequest) -> Action:
        return await _decide(action_id, False, req)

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
    cfg = load_config(args.config)
    built = build_from_config(cfg)
    app = build_app(built.pipeline, auth_disabled=cfg.auth.disabled, readiness=built.readiness,
                    on_shutdown=built.aclose)
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)


if __name__ == "__main__":
    main()
