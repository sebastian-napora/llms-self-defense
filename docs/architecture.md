# Architecture

See also [agents.md](agents.md) for the agent runtime guard.

The gateway sits between applications (chat UIs, SOC tooling, agents) and the models. It does
not fine-tune anything: it layers small, independently patchable guard models around unmodified
LLMs and keeps untrusted content away from any model that can take actions.

```mermaid
flowchart TB
  subgraph P1["1. Parallel ingress verification (early exit)"]
    IN[User message] --> H[Heuristics<br/>unicode tags, base64, exfil links]
    IN --> PG[Llama Prompt Guard 2 86M]
    IN --> PIG[Prompt-injection-guard-small]
    IN --> Q3G[Qwen3Guard-Gen 4B]
    IN --> SH[Shieldstral 1.0 3B]
    IN --> GJ[Granite Guardian: jailbreak]
    H & PG & PIG & Q3G & SH & GJ --> VETO{Gate<br/>weighted, some guards veto}
    VETO -- threat --> STOP[BLOCK]
  end

  subgraph P2["2. Dual-LLM boundary"]
    DOC[Documents, logs, screenshots] --> DG{Document gate<br/>weighted, some guards veto}
    DG -- flagged --> DROP[drop content]
    DG -- clean --> QP[Quarantined parser VLM<br/>no tools, JSON schema only]
    QP --> VAL[Pydantic validation<br/>IOC regexes, length caps]
    VAL --> RS{Re-scan free text<br/>strict veto}
    RS -- flagged --> DROP
  end

  subgraph P3["3. Routing + privileged model"]
    VETO -- clean --> RT{Rule-based router}
    RS -- validated artifact --> RT
    RT --> FS[Foundation-Sec-8B-Reasoning<br/>SOC triage, CVE/CWE]
    RT --> PR[Llama-Primus-Reasoning<br/>deep analysis<br/>default: Foundation-Sec]
    RT --> GEN[General / long-context LLM]
  end

  subgraph P4["4. Output verification + HITL"]
    FS & PR & GEN --> OV[Granite Guardian harm / groundedness<br/>Shieldstral response check]
    OV -- unsafe --> STOP
    FS & PR & GEN -. tool calls .-> AL[Deterministic allowlist<br/>JSON schema + deny lists]
    AL --> FC[Granite Guardian: function-call]
    FC --> Q[(Approval queue)]
    Q -- named analyst approves --> EX[SOAR webhook / dry-run]
  end
```

## Design decisions

**Parallel guards, early exit.** Every applicable guard starts at once (`asyncio.wait` with
`FIRST_COMPLETED`). Latency is bounded by the slowest guard, not the sum. As soon as the outcome is
decided, still-running guards are cancelled.

**Two gate modes.**
- `strict_veto`: any flag blocks. Used for the re-scan step.
- `weighted`: blocks when `min_agreeing` guards agree, when a `veto` guard flags, or when the
  weighted mean score crosses `block_threshold`. Used for direct user input, where many independent
  guards would otherwise compound false positives, and for untrusted documents, so that ordinary
  phishing mails can still be analysed. High-precision guards (Qwen3Guard Unsafe, heuristics ≥ 0.8,
  Shieldstral ≥ 0.85, text found in images) are marked `veto`.

**Fail closed.** A guard that errors or times out counts as a flag (`fail_closed: true`), so an
attacker cannot bypass a guard by crashing or overloading it.

**Dual-LLM privilege separation.** Raw untrusted content is only ever read by the quarantined
parser. That model has no tools, and its output is constrained to a JSON schema (vLLM structured
outputs) and validated again in Python: IOC regexes, MITRE technique IDs, enums, length caps. The
privileged model sees the user message plus validated artifacts, never the raw document. Free-text
fields such as `summary` are re-scanned, because they are still a channel an injection could ride
through. With no quarantine model configured, documents are dropped rather than forwarded raw.

**Rule-based routing.** The router looks only at the user's own message, never at document content,
so an attacker cannot steer which backend answers.

**Speculative execution, read-only only.** For plain chat with no documents and no actions, the
backend call starts alongside the ingress guards. Its output is discarded if the gate blocks.
Speculation is never used when tools are offered.

**Actions.** Models can only *propose* tool calls. Each one goes through:
1. A deterministic allowlist with a JSON schema and deny lists. Unknown tools are always rejected.
2. Granite Guardian's function-call hallucination check.
3. The approval queue, which needs a named analyst. It uses a separate approver API key from the
   client key.

Approved actions go to a SOAR webhook, or are only logged in dry-run mode. An unsafe text answer
voids every action proposed alongside it.

**Audit.** Every decision is appended to a JSONL audit log. By default the log stores payload
SHA-256 hashes and lengths, not the content. Intent is logged before an action runs: if the log
cannot be written, nothing executes.

**No feedback for attackers.** Adaptive attacks use a detector's score to improve step by step
([The Attacker Moves Second](https://arxiv.org/abs/2510.09023) broke 12 defences, most with over 90%
success). Clients therefore only learn "allow" or "block". Scores, guard names and reasons are
visible to analysts only.

**Classifiers are sensors, policy is the barrier.** Any single detector can be beaten. What limits
the damage are the mechanical controls: no raw documents for the privileged model, tool allowlist,
rule of two, approvals, kill switch.

**Events.** Every decision becomes an event in SQLite, linked in a keyed hash chain so that edits
and deletions inside the log are detected (removal of the newest entries is not; export to a SIEM
for that). Correlation rules turn events into alerts. Export uses OCSF 1.10 Detection Findings.

**Images.** Only inline `data:image/...` URLs are accepted. Remote URLs would let callers make the
gateway, or vLLM behind it, fetch arbitrary addresses (SSRF).

## Guard roles

Defined in `config/gateway.yaml` but in no gate by default: DeBERTa, Llama Guard 4, both ShieldGemma
versions and the 22M Prompt Guard. They check nothing until they are added to one.

| Guard | Where | What it catches |
|---|---|---|
| Prompt-injection-guard-small (Horizon Labs) | in-process (CPU) | Multilingual injection, 8k context |
| Image text (Qwen3-VL) | vLLM | Reads text in images and checks it for injected orders |
| Exfiltration | in-process | Output only: links that carry data out, credentials |
| Heuristics | in-process | Unicode tag smuggling, zero-width obfuscation, base64-wrapped instructions, markdown exfiltration links, chat-template tokens, classic override phrases |
| Llama Prompt Guard 2 86M / 22M | in-process (CPU) | Multilingual prompt injection & jailbreaks |
| ProtectAI DeBERTa-v3 | in-process (CPU) | English prompt injection (archived project; high threshold, low weight) |
| Llama Guard 4 12B | vLLM | Content safety S1–S14, text + images |
| Qwen3Guard-Gen 4B | vLLM | Multilingual safety incl. a Jailbreak category; Controversial tier |
| Shieldstral 1.0 3B | vLLM | Policy-adaptive yes/no with separate questions for users, documents and answers. Text only: vLLM 0.26 cannot run its image processor |
| ShieldGemma 9B / 27B | vLLM | Text policies (dangerous, harassment, hate, sexual) |
| ShieldGemma 2 4B | in-process | Image-only policies (dangerous, sexual, violence) |
| Granite Guardian 4.1 8B | vLLM | Harm, jailbreak, RAG groundedness, function-call hallucination |

Not wired up: **Qwen3Guard-Stream**. It needs `trust_remote_code` token-by-token moderation and has
no vLLM chat support yet. It is a candidate for a future streaming-output guard.

## Out of scope here

The guide this design follows also covers fine-tuning DeepSeek-V4.1-Flash (552B MoE), GRPO
red-vs-blue RL, and continual retraining from honeypots. Those need multi-node H100/GB200 clusters
and a curated data pipeline. They don't fit 2× GB10 and are deliberately not part of this gateway.
Attacker data should reach the system through the threat-intel RAG / rule updates (minutes), with
weight updates staged offline after a human poisoning audit.
