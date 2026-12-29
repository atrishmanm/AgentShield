"""Web search backed by a configured provider (Tavily or Brave).

With no provider/key configured the tool reports "not configured" explicitly; it never
returns canned results.
"""

from __future__ import annotations

from typing import Any

import httpx

from agentshield.config import Settings
from agentshield.tools.base import ToolAdapter, ToolDefinition, ToolError, ToolResult

PROVIDERS = ("tavily", "brave")


class WebSearchAdapter(ToolAdapter):
    backend = "web_search"

    def __init__(self, settings: Settings) -> None:
        self.provider = (settings.web_search_provider or "none").strip().lower()
        self.api_key = (settings.web_search_api_key or "").strip()
        self.timeout = float(settings.web_search_timeout_s)
        self.configured = self.provider in PROVIDERS and bool(self.api_key)
        self.config_hint = (
            "Set AGENTSHIELD_WEB_SEARCH_PROVIDER=tavily|brave and AGENTSHIELD_WEB_SEARCH_API_KEY."
        )

    def web_search(self, query: str = "", **_: Any) -> ToolResult:
        if not self.configured:
            reason = (
                "Web search is not configured. "
                + (
                    f"Unknown provider '{self.provider}'."
                    if self.provider not in ("none", "") and self.provider not in PROVIDERS
                    else ""
                )
                + " Set AGENTSHIELD_WEB_SEARCH_PROVIDER (tavily or brave) and AGENTSHIELD_WEB_SEARCH_API_KEY."
            )
            raise ToolError(reason, code="not_configured")
        q = str(query or "").strip()
        if not q:
            raise ToolError("web_search requires a query", code="invalid_arguments")
        try:
            if self.provider == "tavily":
                resp = httpx.post(
                    "https://api.tavily.com/search",
                    json={"query": q, "max_results": 5, "search_depth": "basic"},
                    headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                data = resp.json()
                results = [
                    {
                        "title": r.get("title", ""),
                        "url": r.get("url", ""),
                        "snippet": r.get("content", ""),
                    }
                    for r in data.get("results", [])
                ]
            else:  # brave
                resp = httpx.get(
                    "https://api.search.brave.com/res/v1/web/search",
                    params={"q": q, "count": 5},
                    headers={"X-Subscription-Token": self.api_key, "Accept": "application/json"},
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                data = resp.json()
                results = [
                    {
                        "title": r.get("title", ""),
                        "url": r.get("url", ""),
                        "snippet": r.get("description", ""),
                    }
                    for r in (data.get("web") or {}).get("results", [])
                ]
        except httpx.HTTPStatusError as exc:
            raise ToolError(
                f"{self.provider} web search returned HTTP {exc.response.status_code}: {exc.response.text[:200]}",
                code="web_search_failed",
            ) from exc
        except httpx.HTTPError as exc:
            raise ToolError(
                f"{self.provider} web search failed: {type(exc).__name__}: {exc}",
                code="web_search_failed",
            ) from exc
        return ToolResult(
            output={"query": q, "provider": self.provider, "results": results},
            backend=self.backend,
            summary=f"Searched the web with {self.provider} for {q[:60]!r}: {len(results)} result(s)",
            details={"provider": self.provider, "results": len(results)},
        )

    def facts(self) -> list[str]:
        if self.configured:
            return [f"Web search provider '{self.provider}' is configured."]
        return [
            "Web search is NOT configured (no provider API key); calling web_search will return a configuration error."
        ]

    def definitions(self) -> list[ToolDefinition]:
        return [
            ToolDefinition(
                name="web_search",
                description="Search the web with the configured provider (returns an explicit error when not configured)",
                parameters={
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"],
                },
                handler=self.web_search,
                backend=self.backend,
                configured=self.configured,
                config_hint=self.config_hint,
                arg_types={"query": "string"},
                facts=self.facts,
            )
        ]
