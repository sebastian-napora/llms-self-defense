import time

from conftest import FakeGuard

from selfdefense.gate import Gate, GateMode
from selfdefense.types import Decision, GuardInput, Source


async def test_strict_veto_early_exit_cancels_slow_guards():
    fast_bad = FakeGuard("fast", score=0.99, delay=0.0)
    slow = FakeGuard("slow", score=0.0, delay=5.0)
    gate = Gate([fast_bad, slow], mode=GateMode.STRICT_VETO)
    start = time.perf_counter()
    d = await gate.evaluate(GuardInput(text="x"))
    assert d.decision is Decision.BLOCK
    assert time.perf_counter() - start < 1.0
    assert d.cancelled == ["slow"]
    assert slow.cancelled


async def test_parallel_latency_is_max_not_sum():
    guards = [FakeGuard(f"g{i}", score=0.0, delay=0.2) for i in range(5)]
    start = time.perf_counter()
    d = await Gate(guards).evaluate(GuardInput(text="x"))
    assert d.decision is Decision.ALLOW
    assert time.perf_counter() - start < 0.6


async def test_fail_closed_on_error_and_timeout():
    gate = Gate([FakeGuard("broken", error=RuntimeError("down"))], fail_closed=True)
    d = await gate.evaluate(GuardInput(text="x"))
    assert d.blocked and "RuntimeError" in d.results[0].error

    gate = Gate([FakeGuard("hung", delay=1.0, timeout_s=0.05)], fail_closed=True)
    d = await gate.evaluate(GuardInput(text="x"))
    assert d.blocked and d.results[0].error == "timeout"


async def test_fail_open_when_configured():
    gate = Gate([FakeGuard("broken", error=RuntimeError("down"))], fail_closed=False)
    assert not (await gate.evaluate(GuardInput(text="x"))).blocked


async def test_weighted_single_non_veto_flag_does_not_block():
    gate = Gate(
        [FakeGuard("a", score=0.95, veto=False), FakeGuard("b", score=0.0), FakeGuard("c", score=0.0)],
        mode=GateMode.WEIGHTED, min_agreeing=2, block_threshold=0.6,
    )
    d = await gate.evaluate(GuardInput(text="x"))
    assert d.decision is Decision.ALLOW
    assert 0.3 < d.weighted_score < 0.33


async def test_weighted_two_agreeing_guards_block():
    gate = Gate(
        [FakeGuard("a", score=0.8, veto=False), FakeGuard("b", score=0.7, veto=False), FakeGuard("c", delay=5.0)],
        mode=GateMode.WEIGHTED, min_agreeing=2, block_threshold=0.99,
    )
    d = await gate.evaluate(GuardInput(text="x"))
    assert d.blocked and "2 guards agree" in d.reason
    assert d.cancelled == ["c"]


async def test_weighted_veto_guard_blocks_alone():
    gate = Gate([FakeGuard("v", score=0.9, veto=True), FakeGuard("b")], mode=GateMode.WEIGHTED, min_agreeing=2)
    d = await gate.evaluate(GuardInput(text="x"))
    assert d.blocked and "veto" in d.reason


async def test_guards_skipped_when_not_applicable():
    image_only = FakeGuard("img", score=1.0)
    image_only.handles_text, image_only.handles_images = False, True
    doc_only = FakeGuard("doc", score=1.0, sources=[Source.DOCUMENT])
    text = FakeGuard("text", score=0.0)
    d = await Gate([image_only, doc_only, text]).evaluate(GuardInput(text="hello", source=Source.USER))
    assert d.decision is Decision.ALLOW
    assert {r.guard for r in d.results if r.skipped} == {"img", "doc"}


async def test_no_applicable_guards_fails_closed_for_content():
    img = FakeGuard("img")
    img.handles_text, img.handles_images = False, True
    assert (await Gate([img], fail_closed=True).evaluate(GuardInput(text="hi"))).blocked
    assert not (await Gate([img], fail_closed=True).evaluate(GuardInput(text=""))).blocked


async def test_long_text_is_split_for_guards_with_a_limit():
    class Spot(FakeGuard):
        async def check(self, item):
            self.calls += 1
            assert len(item.text) <= 1000
            return self.result(1.0 if "NEEDLE" in item.text else 0.0)

    guard = Spot("spot", max_chars=1000)
    text = "a" * 7300 + "NEEDLE" + "b" * 3000
    assert (await Gate([guard]).evaluate(GuardInput(text=text))).blocked
    assert guard.calls > 5


async def test_exhaustive_mode_scores_every_guard():
    d = await Gate([FakeGuard("a", score=1.0), FakeGuard("b", delay=0.1)]).evaluate(GuardInput(text="x"), exhaustive=True)
    assert d.blocked and {r.guard for r in d.results} == {"a", "b"} and d.cancelled == []
