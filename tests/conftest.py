import asyncio

import pytest

from selfdefense.guards.base import Guard
from selfdefense.types import GuardInput, GuardResult


class FakeGuard(Guard):
    """Returns a fixed score after a delay; optionally raises or records cancellation."""

    def __init__(self, name, score=0.0, delay=0.0, error=None, **kwargs):
        super().__init__(name, **kwargs)
        self.score, self.delay, self.error = score, delay, error
        self.calls = 0
        self.cancelled = False

    async def check(self, item: GuardInput) -> GuardResult:
        self.calls += 1
        try:
            await asyncio.sleep(self.delay)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        if self.error:
            raise self.error
        return self.result(self.score)


@pytest.fixture
def fake_guard():
    return FakeGuard
