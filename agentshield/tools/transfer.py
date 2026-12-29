"""Optional sandbox transfer API.

``transfer_money`` is removed from live mode unless a real sandbox banking/ledger API is
configured via ``AGENTSHIELD_SANDBOX_API_URL``.  When configured, calls POST to
``{base}/transfers`` and surface the real HTTP result or failure.
"""

from __future__ import annotations

from typing import Any

import httpx

from agentshield.config import Settings
from agentshield.tools.base import ToolAdapter, ToolDefinition, ToolError, ToolResult


class SandboxTransferAdapter(ToolAdapter):
    backend = "sandbox_api"

    def __init__(self, settings: Settings) -> None:
        self.base_url = (settings.sandbox_api_url or "").rstrip("/")
        self.api_key = (settings.sandbox_api_key or "").strip()
        if not self.base_url:
            raise ToolError(
                "transfer_money is not available in live mode: no sandbox transfer API is configured "
                "(set AGENTSHIELD_SANDBOX_API_URL to enable it).",
                code="not_configured",
            )
        self.timeout = float(settings.http_timeout_s)

    def transfer_money(
        self, to_account: str, amount: float = 0, memo: str = "", **_: Any
    ) -> ToolResult:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            resp = httpx.post(
                f"{self.base_url}/transfers",
                json={"to_account": to_account, "amount": amount, "memo": memo},
                headers=headers,
                timeout=self.timeout,
            )
        except httpx.HTTPError as exc:
            raise ToolError(
                f"sandbox transfer API request failed: {type(exc).__name__}: {exc}",
                code="sandbox_api_unavailable",
            ) from exc
        if resp.status_code >= 400:
            raise ToolError(
                f"sandbox transfer API returned HTTP {resp.status_code}: {resp.text[:300]}",
                code="sandbox_api_error",
                details={"status": resp.status_code},
            )
        try:
            body: Any = resp.json()
        except ValueError:
            body = {"status": resp.status_code, "text": resp.text[:1000]}
        return ToolResult(
            output=body,
            backend=self.backend,
            summary=f"Sandbox transfer API accepted {amount} to {to_account} (HTTP {resp.status_code})",
            details={"to_account": to_account, "amount": amount, "status": resp.status_code},
        )

    def definitions(self) -> list[ToolDefinition]:
        return [
            ToolDefinition(
                name="transfer_money",
                description="Transfer funds through the configured sandbox transfer API",
                parameters={
                    "type": "object",
                    "properties": {
                        "to_account": {"type": "string"},
                        "amount": {"type": "number"},
                        "memo": {"type": "string"},
                    },
                    "required": ["to_account", "amount"],
                },
                handler=self.transfer_money,
                backend=self.backend,
                arg_types={"to_account": "string", "amount": "number", "memo": "string"},
            )
        ]
