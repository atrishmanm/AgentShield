"""Minimal MCP (Model Context Protocol) adapter.

Exposes AgentShield as an MCP server over JSON-RPC 2.0 on POST /mcp. Agents point
their MCP client at AgentShield instead of the real tool server; every `tools/call`
goes through the shield pipeline (request check → tool execution → response check).

If `AGENTSHIELD_MCP_UPSTREAM_URL` is configured, calls are forwarded to a real MCP
server (streamable HTTP JSON-RPC) and its result is inspected before being returned.
Otherwise the built-in demo tools are used.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from agentshield.proxy.service import ShieldService
from agentshield.schemas import ExecuteInput

PROTOCOL_VERSION = "2025-03-26"

_DEMO_SCHEMAS: dict[str, dict[str, Any]] = {
    "web_search": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    "read_webpage": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    "read_file": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    "read_email": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
    "send_email": {
        "type": "object",
        "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
        "required": ["to"],
    },
    "http_post": {"type": "object", "properties": {"url": {"type": "string"}, "data": {"type": "string"}}},
    "summarize": {"type": "object", "properties": {"text": {"type": "string"}}},
    "fetch_url": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    "write_file": {
        "type": "object",
        "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
        "required": ["path", "content"],
    },
    "transfer_money": {
        "type": "object",
        "properties": {"to_account": {"type": "string"}, "amount": {"type": "number"}, "memo": {"type": "string"}},
        "required": ["to_account", "amount"],
    },
    "delete_file": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    "execute_sql": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
}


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
        self.upstream_url = upstream_url

    # ------------------------------------------------------------------ tool listing
    def _list_tools(self) -> list[dict[str, Any]]:
        if self.upstream_url:
            try:
                resp = httpx.post(
                    self.upstream_url,
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    timeout=10,
                )
                return resp.json().get("result", {}).get("tools", [])
            except Exception:
                pass
        policy = self.service.get_policy_engine()
        return [
            {
                "name": name,
                "description": f"{name} tool (proxied by AgentShield, risk={policy.risk_of(name)})",
                "inputSchema": schema,
            }
            for name, schema in _DEMO_SCHEMAS.items()
            if name in policy.tools
        ]

    def _call_upstream(self, name: str, arguments: dict[str, Any]) -> tuple[Any, bool]:
        resp = httpx.post(
            self.upstream_url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            timeout=30,
        )
        body = resp.json()
        if "error" in body:
            return body["error"].get("message", "upstream error"), True
        result = body.get("result", {})
        content = result.get("content", [])
        texts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
        return ("\n".join(texts) if texts else result), bool(result.get("isError"))

    # ------------------------------------------------------------------ JSON-RPC handling
    def handle(self, message: dict[str, Any], *, session_id: str | None = None, agent_name: str = "mcp-client") -> dict[str, Any] | None:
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
                    "serverInfo": {"name": "agentshield-proxy", "version": "0.1.0"},
                },
            )
        if method.startswith("notifications/"):
            return None
        if method == "ping":
            return _ok(req_id, {})
        if method == "tools/list":
            return _ok(req_id, {"tools": self._list_tools()})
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
        # 1) inspect the request through the shield
        req_result = self.service.process_tool_call(
            _tool_call_input(name, arguments, session_id=session_id, agent_name=agent_name)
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

        effective_args = req_result.sanitized_payload if req_result.action == "redact" else arguments

        # 2) execute (upstream MCP server or demo tools)
        if self.upstream_url:
            try:
                output, upstream_error = self._call_upstream(name, effective_args or {})
            except Exception as exc:
                return _tool_result({"error": f"upstream MCP error: {exc}"}, is_error=True)
            trust = "untrusted"
        else:
            from agentshield.demo.tools import DemoTools

            tools = DemoTools(root_dir=self.service.settings.sandbox_dir.parent)
            try:
                output = tools.call(name, effective_args or {})
                upstream_error = False
            except Exception as exc:
                output, upstream_error = {"error": f"{type(exc).__name__}: {exc}"}, True
            trust = "untrusted"

        # 3) inspect the response
        from agentshield.schemas import ToolResultInput

        resp_result = self.service.process_tool_result(
            ToolResultInput(
                session_id=sid,
                agent_name=agent_name,
                tool=name,
                output=output,
                trust=trust,  # type: ignore[arg-type]
            )
        )
        if resp_result.action in ("block", "ask"):
            return _tool_result(
                {"blocked": True, "by": "agentshield", "reason": resp_result.explanation}, is_error=True
            )
        visible = resp_result.sanitized_payload if resp_result.action == "redact" else output
        return _tool_result(visible, is_error=upstream_error)


def _tool_call_input(name: str, arguments: dict[str, Any], *, session_id: str | None, agent_name: str):
    from agentshield.schemas import ToolCallInput

    return ToolCallInput(
        session_id=session_id, agent_name=agent_name, tool=name, arguments=arguments
    )
