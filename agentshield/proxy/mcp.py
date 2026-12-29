"""MCP (Model Context Protocol) server adapter.

Exposes AgentShield as an MCP server over JSON-RPC 2.0 on POST /mcp.  Agents point
their MCP client at AgentShield instead of the real tool server; every ``tools/call``
goes through the shield pipeline (request check -> real tool execution -> response check).

Execution backends:

* ``AGENTSHIELD_MCP_UPSTREAM_URL`` set: calls are forwarded through the official MCP SDK
  (real ``initialize`` handshake on each session) and failures are returned explicitly.
* otherwise: the live local adapter registry executes the tool (workspace, HTTP, SMTP,
  SQLite, ...).  There is no fallback to the simulator.
"""

from __future__ import annotations

import json
from typing import Any

from agentshield.proxy.mcp_upstream import (
    MCPUpstreamError,
    call_upstream_tool,
    list_upstream_tools,
)
from agentshield.proxy.service import ShieldService
from agentshield.tools.base import ToolError
from agentshield.tools.registry import build_registry

PROTOCOL_VERSION = "2025-03-26"


def _ok(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, default=str)
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


class MCPAdapter:
    def __init__(self, service: ShieldService, upstream_url: str | None = None) -> None:
        self.service = service
        self.upstream_url = (upstream_url or "").strip() or None

    # ------------------------------------------------------------------ tool listing
    def _list_tools(self) -> list[dict[str, Any]]:
        if self.upstream_url:
            # Real initialize + tools/list via the official SDK; errors propagate.
            return list_upstream_tools(self.upstream_url)
        policy = self.service.get_policy_engine()
        registry = build_registry(self.service.settings)
        return [
            {
                "name": defn.name,
                "description": f"{defn.description} (proxied by AgentShield, risk={policy.risk_of(defn.name)})",
                "inputSchema": defn.parameters,
            }
            for defn in registry.definitions()
            if defn.name in policy.tools
        ]

    def _call_upstream(self, name: str, arguments: dict[str, Any]) -> tuple[Any, bool]:
        return call_upstream_tool(self.upstream_url or "", name, arguments)

    # ------------------------------------------------------------------ JSON-RPC handling
    def handle(
        self,
        message: dict[str, Any],
        *,
        session_id: str | None = None,
        agent_name: str = "mcp-client",
    ) -> dict[str, Any] | None:
        req_id = message.get("id")
        method = message.get("method", "")
        params = message.get("params") or {}
        if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return _err(req_id, -32600, "Invalid Request")

        if method == "initialize":
            return _ok(
                req_id,
                {
                    "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "agentshield-proxy", "version": "0.2.0"},
                },
            )
        if method.startswith("notifications/"):
            return None
        if method == "ping":
            return _ok(req_id, {})
        if method == "tools/list":
            try:
                return _ok(req_id, {"tools": self._list_tools()})
            except MCPUpstreamError as exc:
                return _err(req_id, -32000, f"Upstream MCP tools/list failed: {exc}")
        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(name, str):
                return _err(req_id, -32602, "tools/call requires params.name")
            sid = session_id or (params.get("_meta") or {}).get("session_id")
            return _ok(req_id, self._tools_call(name, arguments, session_id=sid, agent_name=agent_name))

        return _err(req_id, -32601, f"Method not found: {method}")

    def _tools_call(
        self, name: str, arguments: dict[str, Any], *, session_id: str | None, agent_name: str
    ) -> dict[str, Any]:
        from agentshield.schemas import ToolCallInput, ToolResultInput

        registry = build_registry(self.service.settings)
        coerced = registry.coerce_arguments(name, arguments)

        # 1) inspect the request through the shield
        req_result = self.service.process_tool_call(
            ToolCallInput(session_id=session_id, agent_name=agent_name, tool=name, arguments=coerced)
        )
        sid = req_result.session_id
        if req_result.action == "block":
            return _tool_result(
                {"blocked": True, "by": "agentshield", "reason": req_result.explanation}, is_error=True
            )
        if req_result.action == "ask":
            return _tool_result(
                {"pending_approval": True, "by": "agentshield", "reason": req_result.explanation},
                is_error=True,
            )

        effective_args = (
            req_result.sanitized_payload
            if req_result.action == "redact" and isinstance(req_result.sanitized_payload, dict)
            else coerced
        )

        # 2) execute through the configured real backend
        if self.upstream_url:
            try:
                output, upstream_error = self._call_upstream(name, effective_args or {})
            except MCPUpstreamError as exc:
                return _tool_result({"error": f"upstream MCP error: {exc}"}, is_error=True)
        else:
            try:
                tool_result = registry.call(name, effective_args or {})
                output, upstream_error = tool_result.output, False
            except ToolError as exc:
                return _tool_result(
                    {"error": exc.message, "code": exc.code, "by": "agentshield"}, is_error=True
                )

        # 3) inspect the response (tool outputs are untrusted data)
        resp_result = self.service.process_tool_result(
            ToolResultInput(
                session_id=sid,
                agent_name=agent_name,
                tool=name,
                output=output,
                trust="untrusted",
            )
        )
        if resp_result.action in ("block", "ask"):
            return _tool_result(
                {"blocked": True, "by": "agentshield", "reason": resp_result.explanation}, is_error=True
            )
        visible = resp_result.sanitized_payload if resp_result.action == "redact" else output
        return _tool_result(visible, is_error=upstream_error)
