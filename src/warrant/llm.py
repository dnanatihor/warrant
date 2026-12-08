"""Minimal chat client for the optional LLM compiler.

The hard layer never imports this module. httpx is imported only when a live
client is constructed.
"""

from __future__ import annotations

import os
from typing import Any


class LLMError(RuntimeError):
    """The provider request failed or the environment is incomplete."""


class ProviderClient:
    """One temperature-0 completion. Tests substitute a fake with the same method."""

    def complete(self, system: str, user: str) -> str:
        raise NotImplementedError


class HttpxClient(ProviderClient):
    def __init__(self, provider: str, model: str, api_key: str, base_url: str | None = None):
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self.base_url = base_url

    def complete(self, system: str, user: str) -> str:
        try:
            import httpx
        except ImportError as exc:
            raise LLMError("httpx is required; install warrant[llm]") from exc
        if self.provider == "anthropic":
            return self._anthropic(httpx, system, user)
        if self.provider in {"openai", "openai-compatible"}:
            return self._openai(httpx, system, user)
        raise LLMError(f"unknown provider {self.provider!r}")

    def _anthropic(self, httpx: Any, system: str, user: str) -> str:
        url = (self.base_url or "https://api.anthropic.com").rstrip("/") + "/v1/messages"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        body = {
            "model": self.model,
            "max_tokens": 4096,
            "temperature": 0,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        with httpx.Client(timeout=60) as client:
            response = client.post(url, headers=headers, json=body)
            response.raise_for_status()
            payload = response.json()
        texts = [
            block.get("text", "")
            for block in payload.get("content", [])
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        return "".join(texts)

    def _openai(self, httpx: Any, system: str, user: str) -> str:
        base = (self.base_url or "https://api.openai.com").rstrip("/")
        url = base + "/v1/chat/completions"
        headers = {
            "authorization": f"Bearer {self.api_key}",
            "content-type": "application/json",
        }
        body = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        with httpx.Client(timeout=60) as client:
            response = client.post(url, headers=headers, json=body)
            response.raise_for_status()
            payload = response.json()
        return payload["choices"][0]["message"]["content"]


def client_from_env() -> HttpxClient:
    provider = os.environ.get("WARRANT_LLM_PROVIDER", "").strip().lower()
    model = os.environ.get("WARRANT_LLM_MODEL", "").strip()
    if not provider or not model:
        raise LLMError("WARRANT_LLM_PROVIDER and WARRANT_LLM_MODEL are required")
    if provider == "anthropic":
        api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        base_url = os.environ.get("ANTHROPIC_BASE_URL")
    elif provider in {"openai", "openai-compatible"}:
        api_key = os.environ.get("OPENAI_API_KEY", "").strip() or os.environ.get(
            "WARRANT_LLM_API_KEY", ""
        ).strip()
        base_url = os.environ.get("OPENAI_BASE_URL") or os.environ.get("WARRANT_LLM_BASE_URL")
    else:
        raise LLMError(f"unknown WARRANT_LLM_PROVIDER {provider!r}")
    if not api_key:
        raise LLMError(f"missing API key for provider {provider}")
    return HttpxClient(provider, model, api_key, base_url)
