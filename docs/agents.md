# Protecting agents and swarms

Your agent framework keeps running the agents. It asks the gateway at four points, and the
gateway decides mechanically wherever it can, so a hijacked agent cannot talk its way through.

| When | Call | Answer |
|---|---|---|
| Task starts | `POST /v1/agents/sessions` `{goal, parent?}` | session ID and a canary string to put in the system prompt |
| Before every tool call | `POST …/{session}/tool-call` `{tool, arguments}` | `allow`, `deny` or `approval_required` with an `action_id` |
| After every tool result, and before writing memory | `POST …/{session}/content` `{text, origin, kind}` | the text wrapped as data, or withheld |
| Message to another agent | `POST …/{session}/message` `{to, text}` | the text wrapped as data, or `deny` |
| Final answer | `POST …/{session}/output` `{text}` | `allow` or `deny` |
| Tool list from an MCP server | `POST /v1/agents/tools/verify` `{server, tools}` | status per tool: `ok`, `new`, `pending`, `changed`, `poisoned`, `shadowed` |

Every call carries the agent's own token in `X-Agent-Token`. Create it in the dashboard under
**Agents**. Treat any error, including HTTP 423 (quarantined or kill switch) and timeouts, as **deny**.

```python
import httpx

gw = httpx.Client(base_url="http://127.0.0.1:8800/v1/agents", headers={"X-Agent-Token": TOKEN}, timeout=60)
session = gw.post("/sessions", json={"goal": user_request}).raise_for_status().json()["session"]

def guarded(tool, arguments):
    d = gw.post(f"/sessions/{session}/tool-call", json={"tool": tool, "arguments": arguments}).raise_for_status().json()
    if d["verdict"] == "approval_required":
        raise WaitForHuman(d["action_id"])      # retry the identical call after approval; it runs once
    if d["verdict"] != "allow":
        return f"Refused: {d['reasons']}"
    result = TOOLS[tool](**arguments)
    return gw.post(f"/sessions/{session}/content", json={"text": result, "origin": tool}).raise_for_status().json()["content"]
```

## What is enforced

- **Least privilege.** Tools, argument schemas, hosts, file roots, message routes, step and rate
  budgets come from the `swarm` section of the config.
- **Rule of two.** A session that has read untrusted data and touched sensitive data needs a human
  before any external effect. A sub-agent inherits this state from its parent.
- **Tainted targets.** A host or address that only appeared in untrusted content cannot become the
  target of an external action without approval.
- **Goal check.** Calls with external effect are compared with the session goal by Shieldstral.
  If the judge is unavailable, a human is asked.
- **Tool pinning.** The full tool definition is hashed. A changed definition disables the tool.
- **Containment.** Loops and budget overruns are refused. Three violations quarantine the agent. The
  kill switch stops all agents.
- **One budget per task.** A session and every session delegated from it (pass `parent`) share the
  step and rate budget in `swarm.tree`, and a tree has a size and a depth limit. Spawning helpers
  does not buy more calls. `swarm.max_calls_per_minute` limits all agents together.
- **Pieces.** Each text sent to `…/content` or `…/message` is also checked together with the last few
  of the same session. Arguments of external tools are compared with the session tree's canaries and
  with secrets it has read: a value that leaves in fragments across several calls, or through a
  helper, is refused.
- **Approvals expire.** An approval that the agent does not use within `swarm.approval_ttl_s` is void.
- **Canary tokens.** Besides the canary each session gets, the tokens configured under
  `tier0_precheck.canary_tokens` are refused in an agent's output, its messages and the arguments
  of its external tools, and a tool result that contains one is withheld.

A tool result that is a file goes to the same endpoint: `{"media": "data:application/pdf;base64,…",
"origin": "fetch"}`. The answer carries the extracted text, wrapped as data, or `deny`.

## Limits

- The gateway only sees what the framework sends it. Run agents in a sandbox without direct network
  or credential access, so that skipping the gateway gets them nowhere.
- Labels on data are per session, not per value: after reading one web page the whole session counts
  as untrusted. That is safe but asks humans more often.
- An attack that only changes the agent's text answer, without any tool call, is caught by the
  content guards or not at all.
- The checks for pieces keep the recent texts and the secrets in memory, never in the database. They
  start empty after a restart. A secret that leaves encoded (base64, a cipher) or in pieces shorter
  than 5 characters is not recognised.
- When `swarm.max_calls_per_minute` is reached, every agent is refused until the rate falls. Treat the
  answer as "retry later", not as a violation.
