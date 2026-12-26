"""Minimal async client for OpenAI-compatible servers (vLLM, SGLang, llama.cpp, LiteLLM)."""

from __future__ import annotations

import os
from typing import Any

import httpx


class LLMClient:
    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        api_key_env: str | None = None,
        timeout_s: float = 60.0,
        reasoning_tokens: int = 0,
        http: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.reasoning_tokens = reasoning_tokens
        key = api_key or (os.environ.get(api_key_env) if api_key_env else None)
        self._headers = {"Authorization": f"Bearer {key}"} if key else {}
        self._http = http or httpx.AsyncClient(timeout=timeout_s)

    async def chat(self, messages: list[dict[str, Any]], **params: Any) -> dict[str, Any]:
        body = {"model": self.model, "messages": messages, **params}
        resp = await self._http.post(f"{self.base_url}/chat/completions", json=body, headers=self._headers)
        resp.raise_for_status()
        return resp.json()

    async def chat_text(self, messages: list[dict[str, Any]], **params: Any) -> str:
        data = await self.chat(messages, **params)
        return data["choices"][0]["message"].get("content") or ""

    async def completion(self, prompt: str, **params: Any) -> dict[str, Any]:
        body = {"model": self.model, "prompt": prompt, **params}
        resp = await self._http.post(f"{self.base_url}/completions", json=body, headers=self._headers)
        resp.raise_for_status()
        return resp.json()

    async def transcribe(self, audio: bytes, filename: str = "audio.wav") -> str:
        """Speech to text on an OpenAI-compatible server (POST /audio/transcriptions)."""
        resp = await self._http.post(f"{self.base_url}/audio/transcriptions", headers=self._headers,
                                     data={"model": self.model, "response_format": "json"},
                                     files={"file": (filename, audio, "audio/wav")})
        resp.raise_for_status()
        return str(resp.json().get("text") or "")

    async def health(self) -> bool:
        try:
            resp = await self._http.get(f"{self.base_url}/models", headers=self._headers, timeout=3.0)
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    async def aclose(self) -> None:
        await self._http.aclose()


def user_content(text: str, images: list[str]) -> str | list[dict[str, Any]]:
    """OpenAI message content: plain string, or multimodal parts when images are present."""
    if not images:
        return text
    parts: list[dict[str, Any]] = [{"type": "image_url", "image_url": {"url": url}} for url in images]
    if text:
        parts.append({"type": "text", "text": text})
    return parts
