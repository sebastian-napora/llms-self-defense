"""In-process sequence-classification guards (Llama Prompt Guard 2, ProtectAI DeBERTa-v3).

Small enough to run on CPU. Long inputs are split into overlapping token windows and ALL windows
are scored; the maximum counts, so an injection buried in a long document is neither diluted nor
skipped. An input with more windows than `max_windows` raises, which the gate treats as a block.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property

from selfdefense.guards.base import Guard
from selfdefense.types import GuardInput, GuardResult


class HFClassifierGuard(Guard):
    def __init__(
        self,
        name: str,
        *,
        model: str,
        revision: str | None = None,
        malicious_labels: list[str],
        device: str = "cpu",
        max_length: int = 512,
        stride: int = 64,
        batch_size: int = 8,
        max_windows: int = 128,
        max_queue: int = 32,
        num_threads: int | None = 8,
        **kwargs,
    ) -> None:
        super().__init__(name, **kwargs)
        self.model_id = model
        self.revision = revision  # pin it: a guard model must not change unnoticed
        self.malicious_labels = set(malicious_labels)
        self.device = device
        self.max_length = max_length
        self.stride = stride
        self.batch_size = batch_size
        self.max_windows = max_windows
        self.max_queue = max_queue
        # torch's default (one thread per core) is several times slower for these small models.
        # Note: torch.set_num_threads is process-wide.
        self.num_threads = num_threads
        # One worker: a timed-out request that never started is dropped from the queue instead of
        # adding another forward pass on top of the running one.
        self._pool = ThreadPoolExecutor(1, thread_name_prefix=f"clf-{name}")

    @cached_property
    def _components(self):
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise RuntimeError("install the 'classifiers' extra: uv sync --extra classifiers") from exc
        if self.num_threads:
            torch.set_num_threads(self.num_threads)
        tokenizer = AutoTokenizer.from_pretrained(self.model_id, revision=self.revision)
        model = AutoModelForSequenceClassification.from_pretrained(self.model_id, revision=self.revision)
        model = model.to(self.device).eval()
        id2label = model.config.id2label
        malicious_ids = [i for i, label in id2label.items() if label in self.malicious_labels]
        if not malicious_ids:
            raise ValueError(f"{self.model_id}: none of {self.malicious_labels} in labels {id2label}")
        return torch, tokenizer, model, malicious_ids

    def load(self) -> None:
        """Load weights eagerly (call at startup to avoid first-request latency)."""
        _ = self._components

    def _score(self, text: str) -> float:
        torch, tokenizer, model, malicious_ids = self._components
        enc = tokenizer(text, truncation=True, max_length=self.max_length, stride=self.stride,
                        return_overflowing_tokens=True, padding=True, return_tensors="pt")
        enc.pop("overflow_to_sample_mapping", None)
        windows = len(enc["input_ids"])
        if windows > self.max_windows:
            raise ValueError(f"input too long: {windows} windows > {self.max_windows}")
        worst = 0.0
        for start in range(0, windows, self.batch_size):
            batch = {k: v[start:start + self.batch_size].to(self.device) for k, v in enc.items()}
            with torch.inference_mode():
                probs = torch.softmax(model(**batch).logits.float(), dim=-1)
            worst = max(worst, float(probs[:, malicious_ids].sum(dim=-1).max()))
            if worst >= self.threshold:
                break
        return worst

    async def check(self, item: GuardInput) -> GuardResult:
        if self._pool._work_queue.qsize() >= self.max_queue:
            raise RuntimeError("classifier overloaded")
        score = await asyncio.get_running_loop().run_in_executor(self._pool, self._score, item.text)
        return self.result(score, categories=["prompt_injection"] if score >= self.threshold else [])

    async def aclose(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
