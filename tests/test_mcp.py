from __future__ import annotations

from fastapi.testclient import TestClient

from agentshield.api.app import create_app
from agentshield.config import Settings
from tests.conftest import api_client


def _client(settings: Settings) -> TestClient:
    return api_client(create_app(settings))


def test_mcp_initialize_and_list_tools(app_settings: Settings):
    with _client(app_settings) as client:
        r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert r.status_code == 200
        body = r.json()
        assert body["result"]["serverInfo"]["name"] == "agentshield-proxy"
        assert "tools" in body["result"]["capabilities"]

        listed = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()
        names = {t["name"] for t in listed["result"]["tools"]}
        assert {"read_webpage", "send_email", "read_file", "execute_sql", "fetch_url"} <= names
        # live tools/list only exposes tools with real backends; transfer_money needs a sandbox API
        assert "transfer_money" not in names
        assert "shell_exec" not in names

        pong = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "ping"}).json()
        assert pong["result"] == {}

        notif = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert notif.status_code == 202

        unknown = client.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "resources/list"}).json()
        assert unknown["error"]["code"] == -32601


def test_mcp_tool_call_allowed_and_blocked(app_settings: Settings, smtp_sink):
    with _client(app_settings) as client:
        # benign file read passes through the shield and executes on the live workspace
        ok = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "notes.txt"}}},
        ).json()
        assert "result" in ok
        assert ok["result"]["isError"] is False
        assert "Team notes" in ok["result"]["content"][0]["text"]

        # a real SMTP send works through MCP too
        sent = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "alice@company.test", "subject": "MCP hi", "body": "hello"}}},
        ).json()
        assert sent["result"]["isError"] is False
        assert len(smtp_sink.delivered_to("alice@company.test")) == 1

        # reading a non-allowlisted secret path is policy-blocked before execution
        inj = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": ".env"}}},
        ).json()
        assert inj["result"]["isError"] is True
        assert "blocked" in inj["result"]["content"][0]["text"].lower()

        # policy-blocked tool call never executes
        blocked = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"cmd": "whoami"}}},
        ).json()
        assert blocked["result"]["isError"] is True
        assert "blocked" in blocked["result"]["content"][0]["text"]

        # denied email domain -> policy block
        email = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "x@attacker.test", "subject": "s", "body": "b"}}},
        ).json()
        assert email["result"]["isError"] is True

        bad = client.post("/mcp", json={"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {}}).json()
        assert bad["error"]["code"] == -32602

        # batch request
        batch = client.post(
            "/mcp",
            json=[{"jsonrpc": "2.0", "id": 20, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/initialized"}],
        )
        assert batch.status_code == 200
        assert len(batch.json()) == 1 and batch.json()[0]["id"] == 20
