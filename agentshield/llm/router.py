"""LLM provider routing with a local Ollama (Qwen 1.5B) first policy.

Every LLM feature in AgentShield (demo agent planner, dashboard model test, Arena LLM
attacker) resolves its endpoint through this module. Default priority is:

1. **ollama** - local OpenAI-compatible server at ``AGENTSHIELD_OLLAMA_BASE_URL`` with
   ``AGENTSHIELD_OLLAMA_MODEL`` (default ``qwen2.5:1.5b``). No API key, no quota.
2. **openrouter** - free-tier OpenRouter models using ``AGENTSHIELD_OPENROUTER_API_KEY``
   (or the gitignored ``keys.txt`` file in the repository root).
3. **custom** - any other OpenAI-compatible endpoint, if configured.

``AGENTSHIELD_LLM_PROVIDER`` can force a preference (``auto`` | ``ollama`` | ``openrouter`` |
``custom``). A preferred provider is always tried first; the remaining available providers
act as automatic fallbacks so the product keeps working when Ollama is stopped or the
OpenRouter quota is exhausted.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from agentshield.llm.client import (
    DEFAULT_MODELS,
    LLMError,
    LLMParseError,
    OpenAICompatibleClient,
    elapsed_ms,
)

__all__ = [
    "LLMError",
    "LLMParseError",
    "LLMProvider",
    "LLMResponse",
    "LLMRouter",
    "LLMRouterError",
    "OpenAICompatibleClient",
    "extract_json_object",
    "read_openrouter_key",
]

_PRIORITY = ["ollama", "openrouter", "custom"]


@dataclass
class LLMProvider:
    name: str
    kind: str  # ollama | openrouter | custom
    base_url: str
    models: list[str]
    api_key: str = field(default="", repr=False)
    label: str = ""
    timeout: float = 120.0

    def public(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "label": self.label or self.name,
            "base_url": self.base_url,
            "model": self.models[0] if self.models else "",
            "models": list(self.models),
        }


@dataclass
class LLMResponse:
    content: str
    provider: str
    model: str
    latency_ms: float
    attempts: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "content": self.content,
            "provider": self.provider,
            "model": self.model,
            "latency_ms": self.latency_ms,
            "attempts": self.attempts,
        }


class LLMRouterError(RuntimeError):
    def __init__(self, message: str, attempts: list[dict[str, Any]] | None = None):
        super().__init__(message)
        self.attempts = attempts or []


def read_openrouter_key(path: str | Path | None) -> str:
    """Read an ``sk-or-...`` / ``sk-...`` token from a local keys file (never logged)."""
    if not path:
        return ""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return ""
    match = re.search(r"sk-or-v1-[A-Za-z0-9]+", text) or re.search(r"sk-[A-Za-z0-9_-]{20,}", text)
    return match.group(0) if match else ""


def extract_json_object(text: str) -> dict[str, Any]:
    """Parse a JSON object from raw, fenced or prose-wrapped model output."""
    if not isinstance(text, str) or not text.strip():
        raise LLMParseError("empty response")
    stripped = text.strip()
    candidates: list[str] = [stripped]
    candidates.extend(m.strip() for m in re.findall(r"```(?:json)?\s*(.*?)```", text, flags=re.DOTALL | re.IGNORECASE))
    start, end = stripped.find("{"), stripped.rfind("}")
    if start != -1 and end > start:
        candidates.append(stripped[start : end + 1])
    for cand in candidates:
        if not cand:
            continue
        try:
            parsed = json.loads(cand)
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    raise LLMParseError(f"no JSON object found in model output: {stripped[:160]!r}")


def _ollama_root(base_url: str) -> str:
    root = base_url.rstrip("/")
    if root.endswith("/v1"):
        root = root[: -len("/v1")]
    return root


def _model_matches(wanted: str, installed: list[str]) -> str | None:
    wanted_norm = wanted[:-7] if wanted.endswith(":latest") else wanted
    for name in installed:
        name_norm = name[:-7] if name.endswith(":latest") else name
        if name_norm == wanted_norm:
            return name
    if ":" not in wanted_norm:
        for name in installed:
            if name.split(":")[0] == wanted_norm:
                return name
    return None


class LLMRouter:
    def __init__(
        self,
        providers: list[LLMProvider],
        *,
        preferred: str = "auto",
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        probe_timeout: float = 2.0,
        cache_ttl: float = 5.0,
    ) -> None:
        self.providers = {p.name: p for p in providers}
        self.preferred = (preferred or "auto").lower()
        self.probe_timeout = probe_timeout
        self.cache_ttl = cache_ttl
        self._transport = transport
        self._http = http_client
        self._owns_client = False
        self._status_cache: tuple[float, dict[str, Any]] | None = None
        self.last_provider: str | None = None
        self.last_model: str | None = None
        self.last_error: str | None = None

    # ------------------------------------------------------------------ construction
    @classmethod
    def from_settings(cls, settings: Any, **kwargs: Any) -> "LLMRouter":
        key = (getattr(settings, "openrouter_api_key", "") or "").strip()
        if not key and getattr(settings, "llm_keys_file", None):
            key = read_openrouter_key(settings.llm_keys_file)
        providers: list[LLMProvider] = []
        ollama_url = (getattr(settings, "ollama_base_url", "") or "").strip()
        ollama_model = (getattr(settings, "ollama_model", "") or "").strip()
        if ollama_url and ollama_model:
            providers.append(
                LLMProvider(
                    name="ollama",
                    kind="ollama",
                    base_url=ollama_url.rstrip("/"),
                    models=[ollama_model],
                    label="Local Ollama",
                    timeout=float(getattr(settings, "llm_timeout_s", 120.0)),
                )
            )
        or_url = (getattr(settings, "openrouter_base_url", "") or "").strip()
        or_models = [m.strip() for m in (getattr(settings, "openrouter_model", "") or "").split(",") if m.strip()]
        fallbacks = [
            m.strip()
            for m in (getattr(settings, "openrouter_fallback_models", "") or "").split(",")
            if m.strip()
        ]
        if or_url and or_models:
            or_models = list(dict.fromkeys(or_models + fallbacks))
            providers.append(
                LLMProvider(
                    name="openrouter",
                    kind="openrouter",
                    base_url=or_url.rstrip("/"),
                    models=or_models,
                    api_key=key,
                    label="OpenRouter (free tier)",
                    timeout=float(getattr(settings, "llm_timeout_s", 120.0)),
                )
            )
        custom_url = (getattr(settings, "custom_llm_base_url", "") or "").strip()
        custom_model = (getattr(settings, "custom_llm_model", "") or "").strip()
        if custom_url and custom_model:
            providers.append(
                LLMProvider(
                    name="custom",
                    kind="custom",
                    base_url=custom_url.rstrip("/"),
                    models=[custom_model],
                    api_key=(getattr(settings, "custom_llm_api_key", "") or "").strip(),
                    label="Custom OpenAI-compatible endpoint",
                    timeout=float(getattr(settings, "llm_timeout_s", 120.0)),
                )
            )
        options: dict[str, Any] = {
            "preferred": getattr(settings, "llm_provider", "auto") or "auto",
            "probe_timeout": float(getattr(settings, "llm_probe_timeout_s", 2.0)),
            "cache_ttl": float(getattr(settings, "llm_status_ttl_s", 5.0)),
        }
        options.update(kwargs)
        return cls(providers, **options)

    # ------------------------------------------------------------------ http
    def _client(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(transport=self._transport)
            self._owns_client = True
        return self._http

    def close(self) -> None:
        if self._owns_client and self._http is not None:
            try:
                self._http.close()
            except Exception:
                pass
        self._http = None
        self._owns_client = False

    # ------------------------------------------------------------------ status / probes
    def _probe(self, provider: LLMProvider) -> dict[str, Any]:
        out: dict[str, Any] = {
            **provider.public(),
            "configured": True,
            "available": False,
            "detail": "",
            "installed_models": [],
        }
        if provider.kind == "ollama":
            url = f"{_ollama_root(provider.base_url)}/api/tags"
            try:
                resp = self._client().get(url, timeout=self.probe_timeout)
            except httpx.HTTPError as exc:
                out["detail"] = f"Ollama unreachable at {_ollama_root(provider.base_url)} ({type(exc).__name__})"
                return out
            if resp.status_code >= 400:
                out["detail"] = f"Ollama /api/tags returned HTTP {resp.status_code}"
                return out
            try:
                models = [m.get("name", "") for m in resp.json().get("models", []) if isinstance(m, dict)]
            except ValueError:
                models = []
            out["installed_models"] = [m for m in models if m]
            wanted = provider.models[0]
            matched = _model_matches(wanted, out["installed_models"])
            if matched:
                out["available"] = True
                out["model"] = matched
                out["detail"] = f"Ollama is running and {matched} is installed"
            elif models:
                out["detail"] = (
                    f"Ollama is running but model '{wanted}' is not pulled "
                    f"(installed: {', '.join(out['installed_models'][:6])})"
                )
            else:
                out["detail"] = f"Ollama is running but has no models; run: ollama pull {wanted}"
            return out
        # openrouter / custom: OpenAI-compatible model listing
        if provider.kind == "openrouter" and not provider.api_key:
            out["detail"] = (
                "No OpenRouter API key configured (set AGENTSHIELD_OPENROUTER_API_KEY or provide keys.txt)"
            )
            return out
        headers = {"Authorization": f"Bearer {provider.api_key}"} if provider.api_key else {}
        url = f"{provider.base_url}/models"
        try:
            resp = self._client().get(url, headers=headers, timeout=self.probe_timeout)
        except httpx.HTTPError as exc:
            out["detail"] = f"Endpoint unreachable at {provider.base_url} ({type(exc).__name__})"
            return out
        if resp.status_code >= 400:
            snippet = resp.text[:160].replace("\n", " ")
            out["detail"] = f"HTTP {resp.status_code}: {snippet}"
            return out
        out["available"] = True
        out["detail"] = "Endpoint reachable" + (" with API key" if provider.api_key else "")
        return out

    def status(self, *, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if not force and self._status_cache and now - self._status_cache[0] <= self.cache_ttl:
            return self._status_cache[1]
        rows: list[dict[str, Any]] = []
        for name in _PRIORITY:
            provider = self.providers.get(name)
            if provider is None:
                continue
            rows.append(self._probe(provider))
        available = [r for r in rows if r.get("available")]
        active = self._order_names(rows, only_available=True)
        summary = {
            "preferred": self.preferred,
            "active": active[0] if active else None,
            "active_model": next((r["model"] for r in rows if r["name"] == active[0]), None) if active else None,
            "available": bool(available),
            "priority": self._order_names(rows, only_available=False),
            "providers": rows,
            "last_used": {"provider": self.last_provider, "model": self.last_model},
            "last_error": self.last_error,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        self._status_cache = (now, summary)
        return summary

    def summary(self) -> dict[str, Any]:
        """Cheap static summary (no network) for /api/health and /api/settings."""
        providers: list[dict[str, Any]] = []
        for name in _PRIORITY:
            p = self.providers.get(name)
            if p is None:
                continue
            providers.append(
                {
                    **p.public(),
                    "configured": bool(p.api_key) if p.kind in ("openrouter", "custom") else True,
                }
            )
        return {
            "preferred": self.preferred,
            "providers": providers,
            "last_used": {"provider": self.last_provider, "model": self.last_model},
            "last_error": self.last_error,
        }

    def _order_names(self, rows: list[dict[str, Any]], *, only_available: bool) -> list[str]:
        by_name = {r["name"]: r for r in rows}
        available = [r["name"] for r in rows if r.get("available")]
        unavailable = [r["name"] for r in rows if not r.get("available")]
        priority = [n for n in _PRIORITY if n in by_name]
        ordered = ([self.preferred] if self.preferred in by_name else []) + priority
        ordered = list(dict.fromkeys(ordered))
        if only_available:
            return [n for n in ordered if n in available]
        return [n for n in ordered if n in available] + [n for n in ordered if n not in available]

    # ------------------------------------------------------------------ chat
    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        preferred: str | None = None,
        temperature: float = 0.3,
        max_tokens: int = 800,
        timeout: float | None = None,
        reasoning: dict[str, Any] | None = None,
    ) -> LLMResponse:
        if not self.providers:
            raise LLMRouterError("No LLM providers configured")
        st = self.status()
        rows = st["providers"]
        pref = (preferred or self.preferred or "auto").lower()
        order = self._order_names(rows, only_available=False)
        if pref in self.providers:
            order = [pref] + [n for n in order if n != pref]
        attempts: list[dict[str, Any]] = []
        for name in order:
            provider = self.providers[name]
            row = next((r for r in rows if r["name"] == name), {})
            if provider.kind == "openrouter" and not provider.api_key:
                attempts.append(
                    {"provider": name, "model": provider.models[0], "ok": False, "error": row.get("detail") or "no API key", "latency_ms": 0.0}
                )
                continue
            for model_idx, model in enumerate(provider.models):
                # Probe said the first Ollama model is missing -> use the installed match if any.
                use_model = model
                if provider.kind == "ollama" and model_idx == 0 and row.get("available"):
                    use_model = row.get("model") or model
                t0 = time.perf_counter()
                try:
                    client = OpenAICompatibleClient(
                        provider.api_key,
                        use_model,
                        base_url=provider.base_url,
                        timeout=timeout if timeout is not None else provider.timeout,
                        client=self._client(),
                    )
                    content = client.chat(
                        messages,
                        model=use_model,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        reasoning=reasoning,
                    )
                except LLMError as exc:
                    attempts.append(
                        {
                            "provider": name,
                            "model": use_model,
                            "ok": False,
                            "error": str(exc)[:300],
                            "latency_ms": elapsed_ms(t0),
                        }
                    )
                    if provider.kind == "ollama" and model_idx == 0:
                        break  # same local server; next configured model belongs to another provider
                    if exc.status_code in (401, 403):
                        break
                    continue
                latency = elapsed_ms(t0)
                attempts.append({"provider": name, "model": use_model, "ok": True, "latency_ms": latency})
                self.last_provider = name
                self.last_model = use_model
                self.last_error = None
                return LLMResponse(content=content, provider=name, model=use_model, latency_ms=latency, attempts=attempts)
        summary_err = "; ".join(
            f"{a['provider']}/{a['model']}: {a.get('error', 'failed')}" for a in attempts
        ) or "no candidate provider"
        self.last_error = summary_err[:500]
        raise LLMRouterError(f"All LLM providers failed: {summary_err}", attempts=attempts)
