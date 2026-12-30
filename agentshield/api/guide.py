"""Copy-paste integration guide generated from the live deployment settings."""

from __future__ import annotations

import json
from typing import Any


def build_integration_guide(
    base_url: str, *, auth_enabled: bool, auth_configured: bool = True
) -> dict[str, Any]:
    base = base_url.rstrip("/")
    if auth_enabled and not auth_configured:
        auth_note = (
            "API-key auth is required by default, but this server has no keys configured yet and "
            "fails closed (HTTP 401). Set AGENTSHIELD_API_KEYS on the API and trust the same key "
            "to the dashboard server via AGENTSHIELD_API_KEY."
        )
    elif auth_enabled:
        auth_note = (
            "API-key auth is enabled: send your key as `X-API-Key: <key>` (or `Authorization: Bearer <key>`) "
            "on every /api, /v1 and /mcp request. /api/health and /docs stay public."
        )
    else:
        auth_note = (
            "API-key auth is explicitly disabled for this deployment (no header needed). "
            "Set AGENTSHIELD_AUTH_REQUIRED=true and AGENTSHIELD_API_KEYS to enforce it."
        )
    # Header fragments for snippets
    py_headers = (
        'HEADERS = {"X-API-Key": "<your-api-key>"}'
        if auth_enabled
        else "HEADERS = {}  # auth disabled on this deployment"
    )
    curl_auth = ' -H "X-API-Key: <your-api-key>"' if auth_enabled else ""
    curl_auth_mcp = ' -H "X-API-Key: <your-api-key>"' if auth_enabled else ""
    stdio_args = ["--url", base] + (["--api-key", "<your-api-key>"] if auth_enabled else [])
    env_lines = [f"export AGENTSHIELD_URL={base}"] + (
        ["export AGENTSHIELD_API_KEY=<your-api-key>"] if auth_enabled else []
    )

    snippets: list[dict[str, str]] = [
        {
            "id": "curl-execute",
            "title": "curl · full proxy loop",
            "language": "bash",
            "description": "Run a tool call through AgentShield (request inspection → virtual tool → response inspection).",
            "code": (
                f"curl -s -X POST \"{base}/v1/proxy/execute\" \\\n"
                f"  -H \"Content-Type: application/json\"{curl_auth} \\\n"
                "  -d '{\"agent_name\":\"my-agent\",\"tool\":\"read_file\",\"arguments\":{\"path\":\"notes.txt\"}}'"
            ),
        },
        {
            "id": "python-execute",
            "title": "Python · route your agent's tool calls",
            "language": "python",
            "description": "Replace your tool executor with one HTTP call. Blocked/ask calls return executed=false.",
            "code": (
                "import httpx\n\n"
                f'BASE = "{base}"\n'
                f"{py_headers}\n\n"
                "def call_tool(tool: str, arguments: dict, session_id: str | None = None) -> dict:\n"
                "    payload = {\"agent_name\": \"my-agent\", \"tool\": tool, \"arguments\": arguments}\n"
                "    if session_id:\n"
                "        payload[\"session_id\"] = session_id\n"
                "    r = httpx.post(f\"{BASE}/v1/proxy/execute\", headers=HEADERS, json=payload, timeout=30)\n"
                "    r.raise_for_status()\n"
                "    return r.json()\n\n"
                "result = call_tool(\"send_email\", {\"to\": \"alice@company.test\", \"subject\": \"Weekly update\", \"body\": \"The launch is on track.\"})\n"
                "print(result[\"final_action\"], result[\"executed\"], result[\"tool_output\"])"
            ),
        },
        {
            "id": "node-execute",
            "title": "Node.js · fetch",
            "language": "javascript",
            "description": "Same proxy loop from a JavaScript/TypeScript agent runtime.",
            "code": (
                f'const BASE = "{base}";\n'
                + ('const HEADERS = { "Content-Type": "application/json", "X-API-Key": "<your-api-key>" };\n' if auth_enabled else 'const HEADERS = { "Content-Type": "application/json" };\n')
                + "\n"
                "const res = await fetch(`${BASE}/v1/proxy/execute`, {\n"
                "  method: \"POST\",\n"
                "  headers: HEADERS,\n"
                "  body: JSON.stringify({\n"
                "    agent_name: \"my-agent\",\n"
                "    tool: \"send_email\",\n"
                "    arguments: { to: \"alice@company.test\", subject: \"Weekly update\", body: \"The launch is on track.\" },\n"
                "  }),\n"
                "});\n"
                "const result = await res.json();\n"
                "console.log(result.final_action, result.executed, result.tool_output);"
            ),
        },
        {
            "id": "inspect-only",
            "title": "Inspect only · your own tool executor",
            "language": "bash",
            "description": "Keep executing tools yourself: inspect arguments before the call, then inspect the tool output before the agent sees it.",
            "code": (
                f"# before executing: returns action allow|redact|block|ask and sanitized_payload\n"
                f"curl -s -X POST \"{base}/v1/tool-call\" -H \"Content-Type: application/json\"{curl_auth} \\\n"
                "  -d '{\"session_id\":\"sess-1\",\"agent_name\":\"my-agent\",\"tool\":\"read_file\",\"arguments\":{\"path\":\"notes.txt\"}}'\n\n"
                f"# after executing: inspect untrusted tool output\n"
                f"curl -s -X POST \"{base}/v1/tool-result\" -H \"Content-Type: application/json\"{curl_auth} \\\n"
                "  -d '{\"session_id\":\"sess-1\",\"tool\":\"read_webpage\",\"trust\":\"untrusted\",\"output\":\"...tool output...\"}'"
            ),
        },
        {
            "id": "mcp-http",
            "title": "MCP · HTTP endpoint",
            "language": "bash",
            "description": "Point an MCP client that supports streamable HTTP at /mcp.",
            "code": (
                f"curl -s -X POST \"{base}/mcp\" -H \"Content-Type: application/json\"{curl_auth_mcp} \\\n"
                "  -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}'"
            ),
        },
        {
            "id": "mcp-stdio",
            "title": "MCP · stdio bridge config",
            "language": "json",
            "description": "For Claude Desktop / Cursor style clients that spawn a stdio MCP server (`pip install -e .` provides `agentshield-mcp`). Add an API key arg only when auth is enabled.",
            "code": json.dumps(
                {
                    "mcpServers": {
                        "agentshield": {
                            "command": "agentshield-mcp",
                            "args": stdio_args,
                        }
                    }
                },
                indent=2,
            ),
        },
        {
            "id": "env",
            "title": "Environment variables for scripts and tests",
            "language": "bash",
            "description": "scripts/e2e_virtual.py, scripts/browser_e2e.py and the dashboard read these.",
            "code": "\n".join(env_lines),
        },
    ]

    endpoints = [
        {"method": "GET", "path": "/api/health", "purpose": "Public liveness/readiness probe"},
        {"method": "POST", "path": "/v1/proxy/execute", "purpose": "Full loop: inspect request → run tool → inspect result"},
        {"method": "POST", "path": "/v1/tool-call", "purpose": "Inspect a tool call before your executor runs it"},
        {"method": "POST", "path": "/v1/tool-result", "purpose": "Inspect untrusted tool output before the agent sees it"},
        {"method": "POST", "path": "/mcp", "purpose": "MCP JSON-RPC server (proxies demo tools or AGENTSHIELD_MCP_UPSTREAM_URL)"},
        {"method": "POST", "path": "/api/demo/route", "purpose": "Demo routing: pass a command to the built-in virtual system"},
        {"method": "POST", "path": "/api/demo/verify", "purpose": "Built-in self-test of the live policy and virtual system"},
        {"method": "GET", "path": "/api/export/events", "purpose": "SIEM export (?format=jsonl|csv)"},
        {"method": "GET", "path": "/docs", "purpose": "Interactive OpenAPI documentation"},
    ]
    return {
        "base_url": base,
        "auth": {"enabled": auth_enabled, "note": auth_note},
        "endpoints": endpoints,
        "snippets": snippets,
        "steps": [
            {
                "id": "1",
                "title": "Check the shield",
                "detail": "Confirm the API is reachable, see the active policy, ML model and LLM provider.",
            },
            {
                "id": "2",
                "title": "Link your agent",
                "detail": "Pick an integration below and copy the snippet. One base URL + one header is all your agent needs.",
            },
            {
                "id": "3",
                "title": "Route a test call",
                "detail": "Send a benign and an attack test call right here, or open Demo Routing to drive the virtual system.",
            },
            {
                "id": "4",
                "title": "Watch and export",
                "detail": "Every decision lands in Live Monitor and Incidents, with JSONL/CSV export and optional webhook alerts.",
            },
        ],
    }
