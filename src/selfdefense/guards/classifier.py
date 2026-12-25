"""In-process sequence-classification guards (Llama Prompt Guard 2, ProtectAI DeBERTa-v3).

Small enough to run on CPU. Long inputs are split into overlapping token windows and the
maximum malicious probability is reported, so an injection buried in a long document is not
diluted by benign text around it.
"""

from __future__ import annotations

import asyncio
from functools import cached_property

from selfdefense.guards.base import Guard
from selfdefense.types import GuardInput, GuardResult


class HFClassifierGuard(Guard):
    def __init__(
        self,
        name: str,
        *,
        model: str,
        malicious_labels: list[str],
        device: str = "cpu",
        max_length: int = 512,
        stride: int = 64,
        max_windows: int = 16,
        num_threads: int | None = 8,
        **kwargs,
    ) -> None:
        super().__init__(name, **kwargs)
        self.model_id = model
        self.malicious_labels = set(malicious_labels)
        self.device = device
        self.max_length = max_length
        self.stride = stride
        self.max_windows = max_windows
        # torch's default (one thread per core) is several times slower for these small models.
        # Note: torch.set_num_threads is process-wide.
        self.num_threads = num_threads
        self._lock = asyncio.Lock()

    @cached_property
    def _components(self):
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise RuntimeError("install the 'classifiers' extra: uv sync --extra classifiers") from exc
        if self.num_threads:
            torch.set_num_threads(self.num_threads)
        tokenizer = AutoTokenizer.from_pretrained(self.model_id)
        model = AutoModelForSequenceClassification.from_pretrained(self.model_id).to(self.device).eval()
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
        enc = tokenizer(
            text,
            truncation=True,
            max_length=self.max_length,
            stride=self.stride,
            return_overflowing_tokens=True,
            padding=True,
            return_tensors="pt",
        )
        enc.pop("overflow_to_sample_mapping", None)
        enc = {k: v[: self.max_windows].to(self.device) for k, v in enc.items()}
        with torch.inference_mode():
            probs = torch.softmax(model(**enc).logits.float(), dim=-1)
        return float(probs[:, malicious_ids].sum(dim=-1).max())

    async def check(self, item: GuardInput) -> GuardResult:
        async with self._lock:  # one forward pass at a time per model
            score = await asyncio.to_thread(self._score, item.text)
        return self.result(score, categories=["prompt_injection"] if score >= self.threshold else [])
