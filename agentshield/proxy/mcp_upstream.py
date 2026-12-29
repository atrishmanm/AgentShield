"""MCP streamable-HTTP upstream client built on the official MCP Python SDK.

Every call performs a real ``initialize`` handshake on a fresh session before listing
tools or calling one.  There is no silent fallback to demo tools: transport or protocol
failures propagate as :class:`MCPUpstreamError` so callers can surface them.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any


class MCPUpstreamError(RuntimeError):
    """Raised when the upstream MCP server is unreachable or misbehaves."""


def _import_sdk():
    try:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client
    except ImportError as exc:  # pragma: no cover - dependency is declared in pyproject.toml
        raise MCPUpstreamError(
            "The official 'mcp' package is required for AGENTSHIELD_MCP_UPSTREAM_URL; "
            "install it with `pip install 'mcp>=1.2'`."
        ) from exc
    return ClientSession, streamable_http_client


async def _with_session(url: str, action):
    ClientSession, streamable_http_client = _import_sdk()
    async with streamable_http_client(url) as streams:
        read_stream, write_stream = streams[0], streams[1]
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            return await action(session, init)


def _content_to_payload(result: Any) -> tuple[Any, bool]:
    """Convert an SDK CallToolResult into JSON-friendly content."""
    texts: list[str] = []
    blocks: list[dict[str, Any]] = []
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            texts.append(text)
        if hasattr(block, "model_dump"):
            try:
                blocks.append(block.model_dump(mode="json"))
            except Exception:  # pragma: no cover - defensive
                blocks.append({"type": getattr(block, "type", "unknown")})
    if texts:
        combined = "\n".join(texts)
        try:
            parsed = json.loads(combined)
            payload: Any = parsed
        except (ValueError, TypeError):
            payload = combined
    elif blocks:
        payload = blocks
    else:
        structured = getattr(result, "structuredContent", None) or getattr(result, "structured_content", None)
        payload = structured if structured is not None else {}
    return payload, bool(getattr(result, "isError", False))


async def _list_tools_async(url: str) -> list[dict[str, Any]]:
    async def action(session, _init):
        result = await session.list_tools()
        return list(result.tools)

    tools = await _with_session(url, action)
    out: list[dict[str, Any]] = []
    for tool in tools:
        schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None) or {"type": "object"}
        out.append(
            {
                "name": tool.name,
                "description": tool.description or "",
                "inputSchema": schema,
            }
        )
    return out


async def _call_tool_async(url: str, name: str, arguments: dict[str, Any]) -> tuple[Any, bool]:
    async def action(session, _init):
        return await session.call_tool(name, arguments)

    result = await _with_session(url, action)
    return _content_to_payload(result)


async def _probe_async(url: str) -> dict[str, Any]:
    async def action(session, init):
        listed = await session.list_tools()
        return {
            "protocol_version": getattr(init, "protocolVersion", None) or getattr(init, "protocol_version", None),
            "server_info": str(getattr(init, "serverInfo", None) or getattr(init, "server_info", None) or ""),
            "tools": [t.name for t in listed.tools],
        }

    return await _with_session(url, action)


def _run(coro, timeout: float):
    async def bounded():
        return await asyncio.wait_for(coro, timeout=timeout)

    try:
        return asyncio.run(bounded())
    except MCPUpstreamError:
        raise
    except (asyncio.TimeoutError, TimeoutError) as exc:
        raise MCPUpstreamError(f"upstream MCP request timed out after {timeout}s") from exc
    except Exception as exc:  # SDK/transport exceptions are surfaced, never swallowed
        raise MCPUpstreamError(f"upstream MCP request failed: {type(exc).__name__}: {exc}") from exc


def list_upstream_tools(url: str, timeout: float = 15.0) -> list[dict[str, Any]]:
    return _run(_list_tools_async(url), timeout)


def call_upstream_tool(url: str, name: str, arguments: dict[str, Any], timeout: float = 30.0) -> tuple[Any, bool]:
    return _run(_call_tool_async(url, name, arguments), timeout)


def probe_upstream(url: str, timeout: float = 10.0) -> dict[str, Any]:
    """Initialize the upstream session and list its tools (used by health/settings UI)."""
    return _run(_probe_async(url), timeout)
