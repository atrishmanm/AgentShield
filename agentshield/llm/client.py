"""OpenAI-compatible chat client shared by the API, demo agent and Arena LLM attacker.

Works with any ``/chat/completions`` endpoint: local Ollama (``/v1``), OpenRouter or a
custom gateway. No third-party SDK is required.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_MODELS = [
    "nvidia/nemotron-3.5-lightning:free",
    "google/gemma-4-26b-a4b-it:free",
    "openrouter/free",
]


class LLMError(RuntimeError):
    """Raised when a chat endpoint fails."""

    def __init__(
        self, message: str, *, status_code: int | None = None, retry_after: float | None = None
    ):
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


class LLMParseError(ValueError):
    """Raised when a model response does not contain usable JSON."""


def _parse_retry_after(resp: httpx.Response) -> float | None:
    value = resp.headers.get("retry-after")
    if value:
        try:
            return float(value)
        except ValueError:
            pass
    return None


def _content_to_text(content: Any) -> str:
    """Normalise message content (plain string or list of content parts)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
        return "".join(parts)
    return ""


class OpenAICompatibleClient:
    """Minimal OpenAI-compatible ``/chat/completions`` client using ``httpx``.

    When ``api_key`` is empty (local Ollama), no ``Authorization`` header is sent.
    """

    def __init__(
        self,
        api_key: str | None,
        model: str = DEFAULT_MODELS[0],
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 120.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.api_key = api_key or ""
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._client = client

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.8,
        max_tokens: int = 1200,
        reasoning: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str:
        """POST /chat/completions and return the first choice's text content."""
        headers = {
            "Content-Type": "application/json",
            "X-Title": "AgentShield",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload: dict[str, Any] = {
            "model": model or self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if reasoning:
            # OpenRouter unified reasoning control (e.g. {"effort": "low"}). Saves
            # reasoning-token budget so the visible JSON answer is not truncated.
            payload["reasoning"] = reasoning
        if extra:
            payload.update(extra)
        url = f"{self.base_url}/chat/completions"
        try:
            if self._client is not None:
                resp = self._client.post(url, json=payload, headers=headers, timeout=self.timeout)
            else:
                resp = httpx.post(url, json=payload, headers=headers, timeout=self.timeout)
        except httpx.HTTPError as exc:
            raise LLMError(f"HTTP error: {type(exc).__name__}: {exc}") from exc
        if resp.status_code >= 400:
            snippet = resp.text[:400].replace("\n", " ")
            raise LLMError(
                f"HTTP {resp.status_code}: {snippet}",
                status_code=resp.status_code,
                retry_after=_parse_retry_after(resp),
            )
        try:
            data = resp.json()
            choice = data["choices"][0]
            message = choice["message"]
            content = message.get("content")
            finish_reason = choice.get("finish_reason")
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise LLMError(f"Unexpected response shape: {resp.text[:300]}") from exc
        content = _content_to_text(content)
        if not content.strip():
            raise LLMError(
                "Model returned non-text content "
                f"(finish_reason={finish_reason!r}, content_type={type(content).__name__}, "
                f"preview={str(content)[:160]!r})"
            )
        return content


def elapsed_ms(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000, 1)
