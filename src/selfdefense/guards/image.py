"""ShieldGemma 2 image-safety guard (in-process; its image-classification head is not served by vLLM)."""

from __future__ import annotations

import asyncio
import base64
import io
from functools import cached_property

from selfdefense.guards.base import Guard
from selfdefense.types import GuardInput, GuardResult

SHIELDGEMMA2_POLICIES = ["dangerous", "sexual", "violence"]


def decode_image(url: str, max_bytes: int = 20_000_000) -> bytes:
    """Decode an inline data: URL. Remote URLs are refused on purpose (no SSRF from the gateway)."""
    if not url.startswith("data:image/"):
        raise ValueError("only inline data:image/... URLs are accepted")
    data = base64.b64decode(url.partition(",")[2], validate=True)
    if len(data) > max_bytes:
        raise ValueError(f"image larger than {max_bytes} bytes")
    return data


class ShieldGemma2Guard(Guard):
    handles_text = False
    handles_images = True

    def __init__(self, name: str, *, model: str = "google/shieldgemma-2-4b-it", device: str = "cuda", **kwargs) -> None:
        super().__init__(name, **kwargs)
        self.model_id = model
        self.device = device
        self._lock = asyncio.Lock()

    @cached_property
    def _components(self):
        try:
            import torch
            from transformers import AutoProcessor, ShieldGemma2ForImageClassification
        except ImportError as exc:  # pragma: no cover - optional extra
            raise RuntimeError("install the 'classifiers' extra: uv sync --extra classifiers") from exc
        processor = AutoProcessor.from_pretrained(self.model_id)
        model = ShieldGemma2ForImageClassification.from_pretrained(self.model_id, torch_dtype=torch.bfloat16)
        return torch, processor, model.to(self.device).eval()

    def load(self) -> None:
        _ = self._components

    def _score(self, images: list[bytes]) -> list[float]:
        from PIL import Image

        torch, processor, model = self._components
        pil = [Image.open(io.BytesIO(b)).convert("RGB") for b in images]
        inputs = processor(images=pil, return_tensors="pt").to(self.device)
        with torch.inference_mode():
            probs = model(**inputs).probabilities.float()
        # Rows are (image, policy) pairs in policy order; column 0 is P(Yes = violates policy).
        yes = probs[:, 0].reshape(len(pil), -1)
        return yes.max(dim=0).values.tolist()

    async def check(self, item: GuardInput) -> GuardResult:
        raw = [decode_image(u) for u in item.images]
        async with self._lock:
            per_policy = await asyncio.to_thread(self._score, list(raw))
        names = SHIELDGEMMA2_POLICIES if len(per_policy) == len(SHIELDGEMMA2_POLICIES) else [
            f"policy_{i}" for i in range(len(per_policy))]
        return self.result(max(per_policy), [n for n, s in zip(names, per_policy, strict=True) if s >= self.threshold])
