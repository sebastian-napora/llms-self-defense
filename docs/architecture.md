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
    IN --> DEB[DeBERTa-v3 prompt injection]
    IN --> Q3G[Qwen3Guard-Gen 4B]
    IN --> LG4[Llama Guard 4 12B]
    IN --> SH[Shieldstral 1.0 3B]
    IN --> GJ[Granite Guardian: jailbreak]
    H & PG & DEB & Q3G & LG4 & SH & GJ --> VETO{Gate<br/>strict veto / weighted}
    VETO -- threat --> STOP[BLOCK]
  end

  subgraph P2["2. Dual-LLM boundary"]
    DOC[Documents, logs, screenshots] --> DG{Document gate<br/>strict veto}
    DG -- flagged --> DROP[drop content]
    DG -- clean --> QP[Quarantined parser VLM<br/>no tools, JSON schema only]
    QP --> VAL[Pydantic validation<br/>IOC regexes, length caps]
    VAL --> RS{Re-scan free text}
    RS -- flagged --> DROP
  end

  subgraph P3["3. Routing + privileged model"]
    VETO -- clean --> RT{Rule-based router}
    RS -- validated artifact --> RT
    RT --> FS[Foundation-Sec-8B-Reasoning<br/>SOC triage, CVE/CWE]
    RT --> PR[Llama-Primus-Reasoning<br/>deep analysis]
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
- `strict_veto`: any flag blocks. Used for untrusted documents and the re-scan step.
- `weighted`: blocks when `min_agreeing` guards agree, when a `veto` guard flags, or when the
  weighted mean score crosses `block_threshold`. Used for direct user input, where many independent
  guards would otherwise compound false positives. High-precision guards (Llama Guard 4,
  Qwen3Guard Unsafe, heuristics ≥ 0.8) are marked `veto`.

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

## Acting without an analyst

Three loops run on their own. Each of them ends at a point where a person decides, and that is
deliberate: what an attacker writes must never change the defence unreviewed.

```mermaid
flowchart LR
  T[Timer or policy change] --> R[Attack run]
  R --> C{Weaker than the run before?}
  C -- yes --> A[Alert: defence-regression]
  R -- missed attacks --> G[Attack model writes variants]
  G --> V[Variants run against the guards]
  V --> L[/Analyst labels them/]
  L --> S[Reviewed corpus: part of every later run]
  A --> P{Playbook}
  E[Live alert] --> P
  P --> Q[Quarantine agent]
  P --> B[Block end user or address]
  P --> H[Tighten gates]
  P --> K[Kill switch]
  Q & K --> U[/Analyst lifts it/]
```

**Scheduled red-teaming** (`scheduler.py`). The attack lab runs every `every_hours` and whenever the
policy code changes. Each plan entry is compared with its own previous run. A fall in detection, a
rise in false alarms, or one agent scenario that gets through is a `regression` event, with the list
of attacks that were caught before and are missed now. A run in which a guard errored is not a
measurement: a failing guard blocks everything, which would look like perfect detection.

**Attack generator** (`attackgen.py`). After a guard run, the missed attacks go to a separate attack
model, which rewrites each one. The variants are run and stored unlabelled. Only samples a person has
labelled reach the dataset export or the `reviewed` corpus. A refusal or an explanation from the
attack model is prose, not a list, and is dropped.

**Automatic response** (`response.py`). A playbook ties an alert rule to one step. The steps are
chosen to be cheap to undo: nothing is deleted and no outside system is touched.

| Step | Effect | Ends |
|---|---|---|
| `contain_actor`, agent | quarantine | when an analyst lifts it |
| `contain_actor`, end user or address | requests are refused | after `minutes`, doubling on repeats, a day at most |
| `tighten_gates` | every gate blocks on one guard's flag | after `minutes` |
| `killswitch` | all agents stop | when an analyst lifts it |

Three things are never contained automatically: a whole application (a client key without an end
user), the local address (behind a tunnel or proxy it is everyone), and an agent that is the victim
of injected content. Stopping the victim would let whoever writes that content switch agents off.

## Coordinated attacks

| Attack | What stops it |
|---|---|
| Flooding: helpers are spawned to multiply the work | one step and rate budget per session tree, a size and depth limit for the tree, an optional limit for all agents together |
| Split injection: an instruction arrives in harmless-looking pieces | each text is also checked together with the ones before it, glued and line by line |
| Split exfiltration: a secret leaves in fragments | what leaves a session tree is compared with its canaries and the secrets it has read; 80% coverage in pieces of 5 characters or more is refused |
| Prompt infection: an instruction copies itself between agents | messages between agents are scanned and delivered as data |
| Collusion: agents delegate, vouch for or borrow an approval | approvals are bound to one session and one exact call; a helper inherits everything its parent saw |
| Replay: an approved call is repeated or fired several times at once | an approval is used up by its first use and is void after `approval_ttl_s` |
| Encoded payloads: the instruction is wrapped in base64, hex, URL encoding or ROT13 | the pre-check decodes it and the guards judge the decoded text as well |

Each row is a scenario in the attack lab and a test that shows the attack getting through when the
control is turned off.

## Pre-check without a model

A gate can run a pre-check before its guards (`tier0_precheck.py`, section `tier0_precheck`):

- **Canary tokens.** A canary is a string planted where nobody should ever send it back: in a system
  prompt, a decoy file, an unused credential. A text that contains one, also inside base64, hex or
  URL encoding, is blocked before any guard runs, and the event raises the alert `canary-tripwire`.
  The same check covers the model's answer, an agent's final output, its messages and the
  arguments of its external tools. Who sent it decides what follows: a user who sends a canary has
  seen something hidden and can be blocked by a playbook; an agent that received one in a tool
  result is the victim and is left running; an agent that tries to send one out has broken a rule.
  The tokens themselves are never logged or exported, only a short hash.
- **Decoding.** Text hidden in base64, hex, URL encoding or ROT13 is decoded, and the guards judge
  each decoded text next to the text as sent. The rule-based guard decoded these already; what this
  adds is that the guard models see the decoded text too. A gate result then carries one extra
  entry, `tier0`, so the attack lab shows how often decoding made the difference. Text that only
  had invisible characters removed is not sent again: earlier tests showed no gain from that.

Ordinary text costs nothing extra. An input with such an encoding costs one more round of guard
calls per decoded text, eight at most.

## Files

PDF, audio and video are converted before anything reads them (`media.py`). The type is decided from
the first bytes, never from what the sender says, and ffmpeg is told the container format, so a
playlist that points at local files or URLs is not opened as a video. The converters (pdftotext,
pdftoppm, ffmpeg) run in a child process with limits on CPU time, memory and output size, an empty
environment, a private temporary directory and, where the kernel allows it, no network. The result
is text and JPEG stills, which take the path for untrusted documents above. A file that is too large,
of another type, or that a tool cannot read is withheld.

## Event log anchors

The hash chain shows edits and deletions inside the log, but not that its newest entries were cut
off. The end of the chain is therefore signed every `anchor_minutes` and at shutdown, appended to a
file outside the database and exported like any event. Verification compares the newest anchor with
the database. This holds against someone who can edit the database; against someone who controls the
host, only a copy of the anchors elsewhere does.

## Guard roles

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
