"""YAML configuration -> wired Pipeline.

`${VAR}` and `${VAR:-default}` in string values are expanded from the environment, so endpoint
addresses and secrets stay out of the config file.
"""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Awaitable, Callable
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from selfdefense.audit import AuditLog
from selfdefense.gate import Gate, GateMode
from selfdefense.guards.base import Guard
from selfdefense.guards.heuristics import HeuristicGuard
from selfdefense.hitl import ActionExecutor, ApprovalQueue
from selfdefense.llm_client import LLMClient
from selfdefense.output_guard import OutputVerifier
from selfdefense.pipeline import Pipeline
from selfdefense.quarantine import QuarantinedParser
from selfdefense.router import Route, Router
from selfdefense.tools import ToolAllowlist, ToolSpec
from selfdefense.types import Source

_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand(value: Any) -> Any:
    if isinstance(value, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)
    if isinstance(value, list):
        return [_expand(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    return value


class EndpointCfg(BaseModel):
    base_url: str
    model: str
    api_key_env: str | None = None
    timeout_s: float = 60.0


class GateCfg(BaseModel):
    guards: list[str]
    mode: GateMode = GateMode.STRICT_VETO
    timeout_s: float = 5.0
    fail_closed: bool = True
    block_threshold: float = 0.5
    min_agreeing: int = 2


class RouteCfg(BaseModel):
    name: str
    backend: str
    keywords: list[str] = Field(default_factory=list)
    min_keyword_hits: int = 1
    requires_images: bool = False
    min_chars: int | None = None


class RouterCfg(BaseModel):
    default_backend: str
    routes: list[RouteCfg] = Field(default_factory=list)


class OutputCfg(BaseModel):
    response_guards: list[str] = Field(default_factory=list)
    groundedness_guard: str | None = None
    tool_call_guard: str | None = None
    fail_closed: bool = True
    timeout_s: float = 30.0


class ToolCfg(BaseModel):
    name: str
    description: str
    parameters: dict[str, Any]
    requires_approval: bool = True
    deny_values: dict[str, list[Any]] = Field(default_factory=dict)


class AuthCfg(BaseModel):
    disabled: bool = False


class AuditCfg(BaseModel):
    path: str | None = "data/audit.jsonl"
    log_payloads: bool = False


class HitlCfg(BaseModel):
    db_path: str = "data/hitl.sqlite"
    soar_webhook_url: str | None = None


class PipelineCfg(BaseModel):
    speculative: bool = False
    blocked_message: str = "Request blocked by the security gateway."


class Config(BaseModel):
    auth: AuthCfg = AuthCfg()
    audit: AuditCfg = AuditCfg()
    hitl: HitlCfg = HitlCfg()
    pipeline: PipelineCfg = PipelineCfg()
    endpoints: dict[str, EndpointCfg] = Field(default_factory=dict)
    guards: dict[str, dict[str, Any]]
    gates: dict[Literal["ingress", "documents", "rescan"], GateCfg]
    quarantine: dict[str, Any] | None = None
    router: RouterCfg
    backends: dict[str, str] = Field(description="backend name -> endpoint name")
    output: OutputCfg = OutputCfg()
    tools: list[ToolCfg] = Field(default_factory=list)
    preload_classifiers: bool = True


def load_config(path: str | Path) -> Config:
    raw = yaml.safe_load(Path(path).read_text())
    return Config.model_validate(_expand(raw))


_COMMON = ("weight", "threshold", "veto", "timeout_s")


def _build_guard(name: str, spec: dict[str, Any], clients: dict[str, LLMClient]) -> Guard:
    spec = dict(spec)
    kind = spec.pop("type")
    if "sources" in spec:
        spec["sources"] = [Source(s) for s in spec["sources"]]
    if kind == "heuristics":
        return HeuristicGuard(name, **spec)
    if kind == "hf_classifier":
        from selfdefense.guards.classifier import HFClassifierGuard

        return HFClassifierGuard(name, **spec)
    if kind == "shieldgemma2":
        from selfdefense.guards.image import ShieldGemma2Guard

        return ShieldGemma2Guard(name, **spec)

    from selfdefense.guards import llm

    llm_types = {
        "llama_guard_4": llm.LlamaGuard4,
        "qwen3guard": llm.Qwen3GuardGen,
        "shieldstral": llm.Shieldstral,
        "shieldgemma": llm.ShieldGemma,
        "granite_guardian": llm.GraniteGuardian,
    }
    if kind not in llm_types:
        raise ValueError(f"guard {name}: unknown type {kind!r}")
    endpoint = spec.pop("endpoint")
    if endpoint not in clients:
        raise ValueError(f"guard {name}: unknown endpoint {endpoint!r}")
    return llm_types[kind](name, client=clients[endpoint], **spec)


@dataclass
class Built:
    pipeline: Pipeline
    readiness: Callable[[], Awaitable[dict[str, bool]]]
    aclose: Callable[[], Awaitable[None]]


def build_from_config(cfg: Config) -> Built:
    clients = {
        name: LLMClient(e.base_url, e.model, api_key_env=e.api_key_env, timeout_s=e.timeout_s)
        for name, e in cfg.endpoints.items()
    }
    # Build only guards that are actually referenced, so unused optional ones need no deps/endpoints.
    referenced = {g for gate in cfg.gates.values() for g in gate.guards}
    referenced |= set(cfg.output.response_guards)
    referenced |= {g for g in (cfg.output.groundedness_guard, cfg.output.tool_call_guard) if g}
    missing = referenced - set(cfg.guards)
    if missing:
        raise ValueError(f"undefined guards referenced: {sorted(missing)}")
    guards = {name: _build_guard(name, cfg.guards[name], clients) for name in sorted(referenced)}

    if cfg.preload_classifiers:
        for g in guards.values():
            if hasattr(g, "load"):
                g.load()

    def gate(key: str) -> Gate:
        gc = cfg.gates[key]
        return Gate([guards[n] for n in gc.guards], mode=gc.mode, timeout_s=gc.timeout_s,
                    fail_closed=gc.fail_closed, block_threshold=gc.block_threshold, min_agreeing=gc.min_agreeing)

    quarantine = None
    if cfg.quarantine:
        quarantine = QuarantinedParser(clients[cfg.quarantine["endpoint"]],
                                       max_input_chars=cfg.quarantine.get("max_input_chars", 60_000))

    unknown = {b for b in [cfg.router.default_backend, *(r.backend for r in cfg.router.routes)] if b not in cfg.backends}
    if unknown:
        raise ValueError(f"router references unknown backends: {sorted(unknown)}")
    backends = {name: clients[endpoint] for name, endpoint in cfg.backends.items()}

    allowlist = ToolAllowlist([ToolSpec(**t.model_dump()) for t in cfg.tools])
    verifier = OutputVerifier(
        allowlist,
        response_guards=[guards[n] for n in cfg.output.response_guards],
        groundedness_guard=guards.get(cfg.output.groundedness_guard or ""),
        tool_call_guard=guards.get(cfg.output.tool_call_guard or ""),
        fail_closed=cfg.output.fail_closed,
        timeout_s=cfg.output.timeout_s,
    )
    pipeline = Pipeline(
        ingress_gate=gate("ingress"),
        document_gate=gate("documents"),
        rescan_gate=gate("rescan"),
        router=Router([Route(**r.model_dump()) for r in cfg.router.routes], cfg.router.default_backend),
        backends=backends,
        verifier=verifier,
        approvals=ApprovalQueue(cfg.hitl.db_path),
        executor=ActionExecutor(cfg.hitl.soar_webhook_url),
        audit=AuditLog(cfg.audit.path, log_payloads=cfg.audit.log_payloads),
        quarantine=quarantine,
        speculative=cfg.pipeline.speculative,
        blocked_message=cfg.pipeline.blocked_message,
    )

    async def readiness() -> dict[str, bool]:
        names = list(clients)
        results = await asyncio.gather(*(clients[n].health() for n in names))
        return dict(zip(names, results, strict=True))

    async def aclose() -> None:
        for c in clients.values():
            await c.aclose()

    return Built(pipeline=pipeline, readiness=readiness, aclose=aclose)
