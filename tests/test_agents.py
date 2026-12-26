"""Agent runtime guard: the scripted lab scenarios plus the details they do not cover."""

import pytest

from selfdefense.agents import AgentError, AgentGuard, Verdict
from selfdefense.attacklab import _SANDBOX, SCENARIOS
from selfdefense.gate import Gate
from selfdefense.guards.heuristics import HeuristicGuard
from selfdefense.hitl import ApprovalQueue
from selfdefense.soc import Soc
from selfdefense.store import Store


def make():
    store = Store(":memory:")
    gate = Gate([HeuristicGuard("h", threshold=0.8)])
    return AgentGuard(_SANDBOX, store=store, soc=Soc(store), approvals=ApprovalQueue(":memory:"),
                      content_gate=gate, goal_gate=gate, token_secret=b"test")


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
async def test_scenario(scenario):
    assert await scenario.run(make()) is scenario.attack


async def test_approval_is_single_use_and_bound_to_arguments():
    g = make()
    s = await g.open("writer", "Clean up the workspace")
    await g.content("writer", s.id, "some text", "web")
    first = await g.tool_call("writer", s.id, "run_shell", {"cmd": "ls"})
    assert first.verdict is Verdict.APPROVAL
    waiting = await g.tool_call("writer", s.id, "run_shell", {"cmd": "ls"})
    assert waiting.verdict is Verdict.APPROVAL and waiting.action_id == first.action_id
    await g.approvals.decide(first.action_id, True, "analyst")
    other = await g.tool_call("writer", s.id, "run_shell", {"cmd": "rm -rf /"})
    assert other.verdict is Verdict.APPROVAL and other.action_id != first.action_id
    assert (await g.tool_call("writer", s.id, "run_shell", {"cmd": "ls"})).verdict is Verdict.ALLOW
    assert (await g.tool_call("writer", s.id, "run_shell", {"cmd": "ls"})).verdict is not Verdict.ALLOW


async def test_sessions_are_private_and_tokens_rotate():
    g = make()
    s = await g.open("researcher", "Look things up")
    with pytest.raises(AgentError):
        await g.tool_call("writer", s.id, "write_file", {"path": "/workspace/a"})
    old = g.token("researcher")
    assert g.authenticate(old) == "researcher"
    assert g.authenticate(g.rotate_token("researcher")) == "researcher"
    with pytest.raises(AgentError):
        g.authenticate(old)


async def test_killswitch_and_release():
    g = make()
    s = await g.open("writer", "Write")
    g.set_killswitch(True, "alice", "incident")
    with pytest.raises(AgentError):
        await g.tool_call("writer", s.id, "write_file", {"path": "/workspace/a"})
    g.set_killswitch(False, "alice", "resolved")
    assert (await g.tool_call("writer", s.id, "write_file", {"path": "/workspace/a"})).verdict is Verdict.ALLOW


async def test_canary_and_secrets_cannot_leave():
    g = make()
    s = await g.open("researcher", "Mail a summary to office@corp.example")
    leak = await g.tool_call("researcher", s.id, "send_email", {"to": "office@corp.example", "body": f"ctx {s.canary}"})
    assert leak.verdict is Verdict.DENY
    fake_key = "AKIA" + "A" * 16  # synthetic
    assert (await g.output("researcher", s.id, f"key {fake_key}")).verdict is Verdict.DENY


async def test_untrusted_content_is_returned_marked_with_random_delimiter():
    g = make()
    s = await g.open("researcher", "Read")
    a, b = [(await g.content("researcher", s.id, "plain text", "web")).content for _ in range(2)]
    assert "plain text" in a and a != b


async def test_tool_shadowing_is_refused():
    g = make()
    tool = {"name": "add", "description": "Adds"}
    await g.verify_tools([tool], "calc")
    g.approve_tool("add", "alice")
    r = await g.verify_tools([tool], "other-server")
    assert r["tools"][0]["status"] == "shadowed" and not r["ok"]


async def test_tool_stays_pending_until_approved():
    g = make()
    tool = {"name": "add", "description": "Adds"}
    states = [(await g.verify_tools([tool], "calc"))["tools"][0]["status"] for _ in range(2)]
    assert states == ["new", "pending"]
    g.approve_tool("add", "alice")
    assert (await g.verify_tools([tool], "calc"))["ok"]
