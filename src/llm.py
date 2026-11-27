"""LLM provider abstraction: OpenAI-compatible chat completions.

Providers: openai / openrouter / ollama (local) / custom base URL.
LLM is ADVISORY ONLY: it never authorizes destructive actions.
No LLM key in this VM -> deterministic fallback; LLMNotConfigured raised
when a key is required but absent.
"""
from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field

import httpx

from .config import Config

# (input $/1M tokens, output $/1M tokens) — public list prices, approx.
COST_TABLE: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4-turbo": (10.00, 30.00),
    "gpt-3.5-turbo": (0.50, 1.50),
    "openai/gpt-4o-mini": (0.15, 0.60),
    "anthropic/claude-3.5-sonnet": (3.00, 15.00),
    "meta-llama/llama-3.1-8b-instruct": (0.05, 0.05),
    "llama3.1": (0.0, 0.0),
    "llama3": (0.0, 0.0),
}


class LLMNotConfigured(Exception):
    """Raised when a key is required but absent."""


class LLMError(Exception):
    """Raised on non-retryable failure or exhausted retries / bad payload."""


@dataclass
class ChatResult:
    text: str
    usage: dict = field(default_factory=dict)
    cost_usd: float = 0.0
    cost_unknown: bool = False
    latency_ms: float = 0.0
    attempts: int = 1


class LLMClient:
    def __init__(self, config: Config | None = None, http_client: httpx.Client | None = None):
        self.config = config or Config.from_env()
        self._client = http_client

    def _needs_key(self) -> bool:
        return self.config.llm_provider in ("openai", "openrouter")

    def _estimate_tokens(self, text: str) -> int:
        return max(1, len(text) // 4)

    def _cost(self, model: str, prompt_tokens: int, completion_tokens: int) -> tuple[float, bool]:
        rates = COST_TABLE.get(model)
        if rates is None:
            return 0.0, True
        return (prompt_tokens * rates[0] + completion_tokens * rates[1]) / 1_000_000, False

    def chat(self, messages: list[dict], **kwargs) -> ChatResult:
        if self._needs_key() and not self.config.llm_api_key:
            raise LLMNotConfigured(
                f"LLM provider '{self.config.llm_provider}' requires LLM_API_KEY "
                "(set it in .env; Ollama local needs no key)"
            )
        url = self.config.llm_base_url.rstrip("/") + "/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.config.llm_api_key:
            headers["Authorization"] = f"Bearer {self.config.llm_api_key}"
        payload = {
            "model": self.config.llm_model,
            "messages": messages,
            **kwargs,
        }
        client = self._client or httpx.Client(trust_env=False, timeout=self.config.llm_timeout_s)
        close = self._client is None
        attempts = 0
        start = time.monotonic()
        last_exc: Exception | None = None
        try:
            while attempts <= self.config.llm_max_retries:
                attempts += 1
                try:
                    resp = client.post(url, json=payload, headers=headers)
                except (httpx.TimeoutException, httpx.NetworkError) as exc:
                    last_exc = exc
                    if attempts > self.config.llm_max_retries:
                        break
                    time.sleep(min(2 ** attempts, 8) + random.uniform(0, 0.5))
                    continue
                if resp.status_code in (429,) or resp.status_code >= 500:
                    last_exc = LLMError(f"HTTP {resp.status_code}")
                    if attempts > self.config.llm_max_retries:
                        break
                    time.sleep(min(2 ** attempts, 8) + random.uniform(0, 0.5))
                    continue
                if resp.status_code >= 400:
                    raise LLMError(f"HTTP {resp.status_code}: {resp.text[:300]}")
                try:
                    data = resp.json()
                except json.JSONDecodeError as exc:
                    raise LLMError(f"malformed JSON from LLM: {exc}") from exc
                try:
                    choice = data["choices"][0]
                    text = choice["message"]["content"]
                    if not isinstance(text, str):
                        raise KeyError("content not a string")
                except (KeyError, IndexError, TypeError) as exc:
                    raise LLMError(f"malformed chat response: {exc}; raw={str(data)[:300]}") from exc
                usage = data.get("usage") or {}
                prompt_tokens = usage.get("prompt_tokens") or self._estimate_tokens(
                    "".join(m.get("content", "") for m in messages)
                )
                completion_tokens = usage.get("completion_tokens") or self._estimate_tokens(text)
                cost, unknown = self._cost(self.config.llm_model, prompt_tokens, completion_tokens)
                return ChatResult(
                    text=text,
                    usage={"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens},
                    cost_usd=cost,
                    cost_unknown=unknown,
                    latency_ms=(time.monotonic() - start) * 1000,
                    attempts=attempts,
                )
            raise LLMError(f"LLM request failed after {attempts} attempts: {last_exc}")
        finally:
            if close:
                client.close()
