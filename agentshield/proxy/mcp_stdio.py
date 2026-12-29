"""MCP stdio bridge: lets MCP clients that speak stdio (Claude Desktop, Cursor, ...) use
AgentShield as their MCP server while AgentShield runs as an HTTP service.

Protocol: the client writes newline-delimited JSON-RPC 2.0 messages to stdin. Each
message is forwarded to ``POST {url}/mcp`` on the AgentShield API; a JSON response (if
any) is written back as one line to stdout. Notifications (202 with empty body) produce
no output. Diagnostics go to stderr only, so stdout stays valid MCP.

Example MCP client config:
    {
      "mcpServers": {
        "agentshield": {
          "command": "agentshield-mcp",
          "args": ["--url", "http://127.0.0.1:8000"],
          "env": {"AGENTSHIELD_API_KEY": "..."}
        }
      }
    }

Usage:
    agentshield-mcp [--url http://127.0.0.1:8000] [--api-key KEY] [--session-id ID]
or  python -m agentshield.proxy.mcp_stdio ...
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, TextIO

import httpx

DEFAULT_URL = "http://127.0.0.1:8000"
Forwarder = Callable[[Any], Any]


class HttpForwarder:
    """Forwards one MCP JSON-RPC message to the AgentShield HTTP ``/mcp`` endpoint."""

    def __init__(
        self,
        url: str = DEFAULT_URL,
        *,
        api_key: str | None = None,
        session_id: str | None = None,
        timeout: float = 60.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url.rstrip("/") + "/mcp"
        self.api_key = api_key
        self.session_id = session_id
        self.timeout = timeout
        self._client = client

    def __call__(self, message: Any) -> Any | None:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        if self.session_id:
            headers["X-AgentShield-Session"] = self.session_id
        post = self._client.post if self._client is not None else httpx.post
        kwargs: dict[str, Any] = {"json": message, "headers": headers}
        if self._client is None:
            kwargs["timeout"] = self.timeout
        resp = post(self.url, **kwargs)
        if resp.status_code == 202 or not resp.content:
            return None
        resp.raise_for_status()
        return resp.json()


def serve(
    stdin: TextIO,
    stdout: TextIO,
    forward: Forwarder,
    *,
    log: TextIO | None = None,
) -> int:
    """Process newline-delimited JSON-RPC messages until stdin closes. Returns count handled."""
    handled = 0
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            out: Any = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc.msg}"},
            }
            stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
            stdout.flush()
            continue
        msg_id = message.get("id") if isinstance(message, dict) else None
        try:
            out = forward(message)
        except Exception as exc:  # bridge must keep running for the next message
            if log is not None:
                print(f"[agentshield-mcp] forward error: {type(exc).__name__}: {exc}", file=log)
            if msg_id is None:
                continue  # notifications never get a response
            out = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32000, "message": f"AgentShield bridge error: {exc}"},
            }
        handled += 1
        if out is None:
            continue
        stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        stdout.flush()
    return handled


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentshield-mcp",
        description="MCP stdio bridge to an AgentShield HTTP server (every tool call is inspected).",
    )
    parser.add_argument("--url", default=os.environ.get("AGENTSHIELD_URL", DEFAULT_URL))
    parser.add_argument("--api-key", default=os.environ.get("AGENTSHIELD_API_KEY") or None)
    parser.add_argument("--session-id", default=os.environ.get("AGENTSHIELD_SESSION_ID") or None)
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args(argv)
    forwarder = HttpForwarder(
        args.url, api_key=args.api_key, session_id=args.session_id, timeout=args.timeout
    )
    try:
        serve(sys.stdin, sys.stdout, forwarder, log=sys.stderr)
    except KeyboardInterrupt:  # pragma: no cover
        pass
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
