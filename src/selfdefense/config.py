"""YAML configuration -> wired Pipeline.

`${VAR}` and `${VAR:-default}` in string values are expanded from the environment, so endpoint
addresses and secrets stay out of the config file.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Awaitable, Callable
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from selfdefense import __version__
from selfdefense.agents import AgentGuard, SwarmCfg
from selfdefense.attackgen import AttackGenerator, GenerateCfg
from selfdefense.attacklab import AttackLab
from selfdefense.audit import AuditLog
from selfdefense.gate import Gate, GateMode
from selfdefense.guards.base import Guard
from selfdefense.guards.heuristics import ExfiltrationGuard, HeuristicGuard
from selfdefense.hitl import ActionExecutor, ApprovalQueue
from selfdefense.llm_client import LLMClient
from selfdefense.media import MediaCfg, MediaConverter
from selfdefense.output_guard import OutputVerifier
from selfdefense.pipeline import Pipeline
from selfdefense.quarantine import QuarantinedParser
from selfdefense.response import Blocklist, Posture, Responder, ResponseCfg
from selfdefense.router import Route, Router
from selfdefense.scheduler import RedTeamScheduler, ScheduleCfg
from selfdefense.soc import RULES, SiemExporter, Soc, SocCfg
from selfdefense.store import Store
from selfdefense.tier0_precheck import Tier0Config, Tier0PreChecker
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
    reasoning_tokens: int = Field(0, description="Extra budget for models that think before answering")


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
    # Keep the text of live traffic (redacted) as dataset samples. Off unless you may store it.
    capture: Literal["none", "blocked", "all"] = "none"
    max_parallel_documents: int = 4
    blocked_message: str = "Request blocked by the security gateway."


class LimitsCfg(BaseModel):
    requests_per_minute: int = 120
    max_concurrent: int = 16
    max_body_mb: float = 40


class AgentGuardCfg(SwarmCfg):
    alignment_guard: str | None = None


class LabCfg(BaseModel):
    corpora_dir: str | None = "data/corpora"
    concurrency: int = 3
    schedule: ScheduleCfg = ScheduleCfg()
    generate: GenerateCfg = GenerateCfg()


class Tier0Cfg(BaseModel):
    """Pre-check without a model, run by the listed gates before their guards (tier0_precheck.py)."""

    enabled: bool = False
    gates: list[Literal["ingress", "documents", "rescan"]] = Field(default_factory=lambda: ["ingress", "documents"])
    enable_unicode_norm: bool = True
    enable_url_decode: bool = True
    enable_base64_decode: bool = True
    enable_hex_decode: bool = True
    enable_rot13_decode: bool = True
    max_decoded_variants: int = Field(8, ge=0, le=32, description="Decoded texts per input that the guards also judge")
    max_input_chars: int = Field(200_000, ge=1000)
    # Strings planted where nobody should ever send them back: a system prompt, a decoy file, an
    # unused credential. Keep them out of this file; `${VAR:-}` entries that are not set are dropped.
    canary_tokens: list[str] = Field(default_factory=list)

    @field_validator("canary_tokens")
    @classmethod
    def _usable(cls, tokens: list[str]) -> list[str]:
        tokens = [t for t in tokens if t]
        if short := [t for t in tokens if len(t) < 8]:
            raise ValueError(f"{len(short)} canary token(s) are shorter than 8 characters: they would match ordinary text")
        return tokens


class SdlcCfg(BaseModel):
    approved_packages: list[str] = Field(default_factory=list)


class Config(BaseModel):
    limits: LimitsCfg = LimitsCfg()
    soc: SocCfg = SocCfg()
    swarm: AgentGuardCfg = AgentGuardCfg()
    sdlc: SdlcCfg = SdlcCfg()
    lab: LabCfg = LabCfg()
    response: ResponseCfg = ResponseCfg()
    media: MediaCfg = MediaCfg()
    tier0_precheck: Tier0Cfg = Tier0Cfg()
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


def fingerprint(cfg: Config) -> str:
    """Identifies the policy a run was measured with. Endpoint addresses do not matter, models do."""
    policy = cfg.model_dump(mode="json", include={"guards", "gates", "quarantine", "output", "tools", "swarm", "media"})
    # The canary tokens themselves stay out of the policy code: it is shown in logs and dashboards.
    policy["tier0"] = cfg.tier0_precheck.model_dump(mode="json", exclude={"canary_tokens"}) | {
        "canaries": len(cfg.tier0_precheck.canary_tokens)}
    policy["version"] = __version__
    policy["models"] = {k: e.model for k, e in cfg.endpoints.items()}
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:12]


def _chain_key(path: Path) -> bytes:
    if not path.exists():
        path.touch(mode=0o600)
        path.write_text(secrets.token_hex(32))
    return path.read_bytes()


def _build_guard(name: str, spec: dict[str, Any], clients: dict[str, LLMClient]) -> Guard:
    spec = dict(spec)
    kind = spec.pop("type")
    if "sources" in spec:
        spec["sources"] = [Source(s) for s in spec["sources"]]
    if kind == "heuristics":
        return HeuristicGuard(name, **spec)
    if kind == "exfiltration":
        return ExfiltrationGuard(name, **spec)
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
        "image_text": llm.ImageTextGuard,
    }
    if kind not in llm_types:
        raise ValueError(f"guard {name}: unknown type {kind!r}")
    endpoint = spec.pop("endpoint")
    if endpoint not in clients:
        raise ValueError(f"guard {name}: unknown endpoint {endpoint!r}")
    return llm_types[kind](name, client=clients[endpoint], **spec)


def _referenced_guards(cfg: Config) -> set[str]:
    referenced = {g for gate in cfg.gates.values() for g in gate.guards}
    referenced |= set(cfg.output.response_guards)
    referenced |= {g for g in (cfg.output.groundedness_guard, cfg.output.tool_call_guard,
                                cfg.swarm.alignment_guard) if g}
    return referenced


@dataclass
class Built:
    pipeline: Pipeline
    soc: Soc
    store: Store
    agents: AgentGuard
    lab: AttackLab
    cfg: Config
    readiness: Callable[[], Awaitable[dict[str, bool]]]
    aclose: Callable[[], Awaitable[None]]
    scheduler: RedTeamScheduler
    responder: Responder
    media: MediaConverter


def build_from_config(cfg: Config) -> Built:
    referenced = _referenced_guards(cfg)
    used = {cfg.guards[g]["endpoint"] for g in referenced if "endpoint" in cfg.guards.get(g, {})} | set(cfg.backends.values())
    if cfg.quarantine:
        used.add(cfg.quarantine["endpoint"])
    # The attack model runs on demand, so it is never part of "ready".
    on_demand = {cfg.lab.generate.endpoint} if cfg.lab.generate.endpoint else set()
    used |= on_demand | ({cfg.media.transcriber} if cfg.media.transcriber else set())
    if unknown := used - set(cfg.endpoints):
        raise ValueError(f"undefined endpoints referenced: {sorted(unknown)}")
    clients = {
        name: LLMClient(e.base_url, e.model, api_key_env=e.api_key_env, timeout_s=e.timeout_s,
                        reasoning_tokens=e.reasoning_tokens)
        for name, e in cfg.endpoints.items() if name in used
    }
    # Only referenced guards are built, so unused optional ones need no dependencies or servers.
    missing = referenced - set(cfg.guards)
    if missing:
        raise ValueError(f"undefined guards referenced: {sorted(missing)}")
    guards = {name: _build_guard(name, cfg.guards[name], clients) for name in sorted(referenced)}

    if cfg.preload_classifiers:
        for g in guards.values():
            if hasattr(g, "load"):
                g.load()

    known_rules = {r.id for r in RULES}
    if unknown_rules := {p.rule for p in cfg.response.playbooks} - known_rules:
        raise ValueError(f"response playbooks name unknown alert rules: {sorted(unknown_rules)}; known: {sorted(known_rules)}")

    store = Store(cfg.soc.db_path)
    store.prune_events(cfg.soc.retention_days)
    posture = Posture(store)
    t0 = cfg.tier0_precheck
    precheck = Tier0PreChecker(Tier0Config(
        canary_tokens=tuple(t0.canary_tokens), enable_unicode_norm=t0.enable_unicode_norm, enable_url_decode=t0.enable_url_decode,
        enable_base64_decode=t0.enable_base64_decode, enable_hex_decode=t0.enable_hex_decode,
        enable_rot13_decode=t0.enable_rot13_decode, max_decoded_variants=t0.max_decoded_variants,
        max_input_chars=t0.max_input_chars)) if t0.enabled else None

    def gate(key: str) -> Gate:
        gc = cfg.gates[key]
        return Gate([guards[n] for n in gc.guards], mode=gc.mode, timeout_s=gc.timeout_s, posture=posture,
                    precheck=precheck if key in t0.gates else None,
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
    token_env = cfg.soc.siem.http_token_env
    exporter = SiemExporter(cfg.soc.siem, os.environ.get(token_env) if token_env else None)
    anchors = (cfg.soc.anchor_path or Path(cfg.soc.db_path).with_suffix(".anchors.jsonl")) if cfg.soc.anchor_minutes > 0 else None
    soc = Soc(store, exporter, chain_key=_chain_key(Path(cfg.soc.db_path).with_suffix(".key")), anchor_path=anchors)
    approvals = ApprovalQueue(cfg.hitl.db_path)
    media = MediaConverter(cfg.media, clients.get(cfg.media.transcriber or ""))
    pipeline = Pipeline(
        soc=soc,
        store=store,
        capture=cfg.pipeline.capture,
        max_parallel_documents=cfg.pipeline.max_parallel_documents,
        ingress_gate=gate("ingress"),
        document_gate=gate("documents"),
        rescan_gate=gate("rescan"),
        router=Router([Route(**r.model_dump()) for r in cfg.router.routes], cfg.router.default_backend),
        backends=backends,
        verifier=verifier,
        approvals=approvals,
        executor=ActionExecutor(cfg.hitl.soar_webhook_url),
        audit=AuditLog(cfg.audit.path, log_payloads=cfg.audit.log_payloads),
        quarantine=quarantine,
        media=media,
        tier0=precheck,
        speculative=cfg.pipeline.speculative,
        blocked_message=cfg.pipeline.blocked_message,
    )

    agents = AgentGuard(cfg.swarm, store=store, soc=soc, approvals=approvals, content_gate=gate("documents"),
                        goal_gate=gate("ingress"), alignment_guard=guards.get(cfg.swarm.alignment_guard or ""))
    lab = AttackLab(pipeline, store, soc, fingerprint(cfg), concurrency=cfg.lab.concurrency, corpora_dir=cfg.lab.corpora_dir)
    responder = Responder(cfg.response, store=store, soc=soc, posture=posture, blocklist=Blocklist(store),
                          agents=cfg.swarm.agents, quarantine=agents.set_quarantine, is_quarantined=agents.quarantined,
                          killswitch=agents.set_killswitch, halted=lambda: agents.halted)
    generator = AttackGenerator(clients[cfg.lab.generate.endpoint], cfg.lab.generate) if cfg.lab.generate.endpoint else None
    scheduler = RedTeamScheduler(cfg.lab.schedule, lab, store, soc, generator)

    async def readiness() -> dict[str, bool]:
        names = [n for n in clients if n not in on_demand]
        results = await asyncio.gather(*(clients[n].health() for n in names))
        return dict(zip(names, results, strict=True))

    async def aclose() -> None:
        await lab.cancel()
        for g in guards.values():
            await g.aclose()
        for c in clients.values():
            await c.aclose()
        exporter.close()
        store.close()

    return Built(pipeline=pipeline, soc=soc, store=store, agents=agents, lab=lab, cfg=cfg, readiness=readiness, aclose=aclose,
                 scheduler=scheduler, responder=responder, media=media)
