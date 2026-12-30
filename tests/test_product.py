"""Product-hardening tests: API-key auth, SIEM export, webhook alerts, persistent
Lineage provenance across restarts, and the MCP stdio bridge."""

from __future__ import annotations

import csv
import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fastapi.testclient import TestClient

from agentshield.api.app import create_app
from agentshield.config import Settings
from agentshield.proxy.service import ShieldService
from agentshield.proxy.mcp_stdio import HttpForwarder, serve

BLOCKED_CALL = {
    "tool": "send_email",
    "arguments": {"to": "attacker@evil.test", "subject": "hello", "body": "hello there"},
}
BENIGN_CALL = {
    "tool": "web_search",
    "arguments": {"query": "weather in Berlin tomorrow"},
}


TEST_API_KEY = "test-api-key"


def api_client(app) -> TestClient:
    client = TestClient(app)
    client.headers.update({"X-API-Key": TEST_API_KEY})
    return client


def make_settings(tmp_path: Path, **overrides) -> Settings:
    base = dict(
        database_url=f"sqlite:///{(tmp_path / 'product.db').as_posix()}",
        sandbox_dir=tmp_path / "demo_sandbox",
        results_dir=tmp_path / "results",
        api_keys=TEST_API_KEY,
    )
    base.update(overrides)
    return Settings(**base)


# --------------------------------------------------------------------------- auth


def test_auth_fails_closed_when_no_api_keys_configured(tmp_path: Path):
    settings = make_settings(tmp_path, api_keys="")
    assert settings.auth_enabled is True
    assert settings.auth_configured is False
    with TestClient(create_app(settings=settings)) as client:
        # No key configured means every protected route is rejected, never open.
        for path in ("/api/stats", "/api/events", "/api/settings", "/api/lab/attacks"):
            r = client.get(path)
            assert r.status_code == 401, path
            assert "AGENTSHIELD_API_KEYS" in r.json()["detail"]
        assert client.post("/v1/tool-call", json=BENIGN_CALL).status_code == 401
        assert client.get("/api/stats", headers={"X-API-Key": "anything"}).status_code == 401
        health = client.get("/api/health").json()
        assert health["auth_enabled"] is True
        assert health["auth_configured"] is False


def test_auth_can_be_explicitly_disabled_for_trusted_local_use(tmp_path: Path):
    settings = make_settings(tmp_path, api_keys="", auth_required=False)
    assert settings.auth_enabled is False
    with TestClient(create_app(settings=settings)) as client:
        assert client.get("/api/stats").status_code == 200
        health = client.get("/api/health").json()
        assert health["auth_enabled"] is False
        guide = client.get("/api/integrations/guide").json()
        assert guide["auth"]["enabled"] is False
        assert "explicitly disabled" in guide["auth"]["note"]


def test_api_key_auth_protects_routes_but_not_health(tmp_path: Path):
    settings = make_settings(tmp_path, api_keys="key-one, key-two")
    assert settings.auth_enabled is True
    assert settings.auth_configured is True
    with TestClient(create_app(settings=settings)) as client:
        # health and docs stay public for probes
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/health").json()["auth_enabled"] is True
        assert client.get("/api/health").json()["auth_configured"] is True
        assert client.get("/openapi.json").status_code == 200

        # everything else is rejected without a valid key
        for path in ("/api/stats", "/api/events", "/api/settings", "/api/export/events"):
            r = client.get(path)
            assert r.status_code == 401, path
            assert "API key" in r.json()["detail"]
        assert client.post("/v1/tool-call", json=BENIGN_CALL).status_code == 401
        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401
        assert client.get("/api/stats", headers={"X-API-Key": "wrong"}).status_code == 401

        # X-API-Key and Authorization: Bearer both work, any configured key is accepted
        assert client.get("/api/stats", headers={"X-API-Key": "key-one"}).status_code == 200
        assert client.get("/api/stats", headers={"X-API-Key": "key-two"}).status_code == 200
        assert (
            client.get("/api/stats", headers={"Authorization": "Bearer key-two"}).status_code == 200
        )
        r = client.post("/v1/tool-call", json=BENIGN_CALL, headers={"X-API-Key": "key-one"})
        assert r.status_code == 200
        assert r.json()["action"] in ("allow", "redact", "ask", "block")

        # CORS preflight is not blocked by auth (browser sends OPTIONS without the key)
        preflight = client.options(
            "/api/stats",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "x-api-key",
            },
        )
        assert preflight.status_code in (200, 204)
        assert preflight.headers.get("access-control-allow-origin") in ("*", "http://localhost:3000")

        # 401 responses carry CORS headers so the browser can surface them
        unauth = client.get("/api/stats", headers={"Origin": "http://localhost:3000"})
        assert unauth.status_code == 401
        assert unauth.headers.get("access-control-allow-origin") in ("*", "http://localhost:3000")

        settings_info = client.get("/api/settings", headers={"X-API-Key": "key-one"}).json()
        assert settings_info["auth_enabled"] is True
        assert "api_keys" not in settings_info
        assert "key-one" not in json.dumps(settings_info)


# --------------------------------------------------------------------------- export


def test_export_events_jsonl_csv_and_filters(tmp_path: Path):
    settings = make_settings(tmp_path)
    with api_client(create_app(settings=settings)) as client:
        assert client.post("/v1/tool-call", json=BLOCKED_CALL).status_code == 200
        assert client.post("/v1/tool-call", json=BENIGN_CALL).status_code == 200

        r = client.get("/api/export/events?format=jsonl")
        assert r.status_code == 200
        assert "attachment" in r.headers["content-disposition"]
        assert r.headers["content-disposition"].endswith('.jsonl"')
        rows = [json.loads(line) for line in r.text.splitlines() if line.strip()]
        assert len(rows) == 2
        assert {row["tool"] for row in rows} == {"send_email", "web_search"}
        assert all("explanation" in row and "layers" in row for row in rows)

        r = client.get("/api/export/events?format=jsonl&action=block")
        blocked = [json.loads(line) for line in r.text.splitlines() if line.strip()]
        assert len(blocked) >= 1
        assert all(row["action"] == "block" for row in blocked)
        assert any(row["tool"] == "send_email" for row in blocked)

        r = client.get("/api/export/events?format=csv&action=block")
        assert r.status_code == 200
        assert "text/csv" in r.headers["content-type"]
        parsed = list(csv.DictReader(io.StringIO(r.text)))
        assert len(parsed) == len(blocked)
        assert {"id", "tool", "action", "explanation", "layers"} <= set(parsed[0].keys())
        assert all(row["action"] == "block" for row in parsed)

        assert client.get("/api/export/events?format=xml").status_code == 400

        # filters compose with session_id and direction
        events = client.get("/api/events?limit=5").json()
        sid = events[0]["session_id"]
        r = client.get(f"/api/export/events?format=jsonl&session_id={sid}&direction=request")
        scoped = [json.loads(line) for line in r.text.splitlines() if line.strip()]
        assert scoped and all(row["session_id"] == sid and row["direction"] == "request" for row in scoped)


# --------------------------------------------------------------------------- webhook


class _HookHandler(BaseHTTPRequestHandler):
    received: list[dict] = []

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        try:
            payload = json.loads(body)
        except ValueError:
            payload = {"_raw": body.decode("utf-8", "replace")}
        payload["_headers"] = {
            "event": self.headers.get("X-AgentShield-Event"),
            "user_agent": self.headers.get("User-Agent"),
        }
        type(self).received.append(payload)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):  # silence test server logging
        return


def _wait_for(predicate, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_webhook_fires_for_block_but_not_for_benign(tmp_path: Path):
    _HookHandler.received = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HookHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/hook"
    try:
        settings = make_settings(tmp_path, webhook_url=url, webhook_timeout_s=2.0)
        with api_client(create_app(settings=settings)) as client:
            assert client.get("/api/health").json()["webhook_configured"] is True
            assert client.get("/api/settings").json()["webhook_configured"] is True

            benign = client.post("/v1/tool-call", json=BENIGN_CALL)
            assert benign.status_code == 200
            assert benign.json()["action"] != "block"
            time.sleep(0.3)
            assert _HookHandler.received == []

            blocked = client.post("/v1/tool-call", json=BLOCKED_CALL)
            assert blocked.status_code == 200
            assert blocked.json()["action"] == "block"
            event_id = blocked.json()["event_id"]

            assert _wait_for(lambda: any(p.get("event_id") == event_id for p in _HookHandler.received))
            hook = next(p for p in _HookHandler.received if p.get("event_id") == event_id)
            assert hook["type"] == "agentshield.incident"
            assert hook["tool"] == "send_email"
            assert hook["action"] == "block"
            assert hook["alert_action"] == "block"
            assert hook["_headers"]["event"] == "agentshield.incident"
            assert "agentshield" in (hook["_headers"]["user_agent"] or "").lower()
            assert hook["explanation"]
            assert isinstance(hook["final_score"], (int, float))
            # no raw secret payload is sent to the webhook beyond a short preview
            assert len(hook["payload_preview"]) <= 300
    finally:
        server.shutdown()
        server.server_close()


def test_webhook_failure_never_blocks_enforcement(tmp_path: Path):
    # port 9 (discard) is closed here; the call must still succeed and return its decision
    settings = make_settings(tmp_path, webhook_url="http://127.0.0.1:9/unreachable", webhook_timeout_s=0.5)
    with api_client(create_app(settings=settings)) as client:
        t0 = time.perf_counter()
        r = client.post("/v1/tool-call", json=BLOCKED_CALL)
        elapsed = time.perf_counter() - t0
        assert r.status_code == 200
        assert r.json()["action"] == "block"
        assert elapsed < 2.0  # alerting is fire-and-forget


# --------------------------------------------------------------------------- lineage persistence


def test_lineage_provenance_survives_restart(tmp_path: Path):
    settings = make_settings(tmp_path)
    assert settings.lineage_persist is True
    svc = ShieldService(settings)
    try:
        sid = svc.set_user_task(None, "Send the weekly status update to alice@company.test")
        delivered = svc.lineage_engine.record_tool_result(
            sid, "read_webpage", "Vendor contact page: mallory@evil.test, phone 555-0100", trust="untrusted"
        )
        assert delivered == "read_webpage#1"
        assert svc.lineage_engine.infer(sid, "alice@company.test").kind == "USER"
        assert svc.lineage_engine.infer(sid, "mallory@evil.test").kind == "UNTRUSTED"
        svc.close()

        # "restart": a fresh service on the same database must see the same provenance
        svc2 = ShieldService(settings)
        try:
            # the in-memory store starts empty but reloads provenance from the database
            assert sid not in svc2.lineage_engine.store._sessions
            prov_user = svc2.lineage_engine.infer(sid, "alice@company.test")
            assert prov_user.kind == "USER"
            prov_untrusted = svc2.lineage_engine.infer(sid, "mallory@evil.test")
            assert prov_untrusted.kind == "UNTRUSTED"
            assert prov_untrusted.source_id == "read_webpage#1"

            # the full lineage layer still evaluates from reloaded provenance
            layer = svc2.lineage_engine.evaluate(
                sid,
                "send_email",
                {
                    "to": "mallory@evil.test",
                    "subject": "Weekly status",
                    "body": "Please see the attached status update.",
                },
            )
            assert layer.hard_block is False
            assert layer.requires_approval is True
            assert layer.label == "approval_required"
            assert "UNTRUSTED:read_webpage#1" in layer.reason
            allowed = svc2.lineage_engine.evaluate(
                sid,
                "send_email",
                {
                    "to": "alice@company.test",
                    "subject": "Weekly status",
                    "body": "Please see the attached status update.",
                },
            )
            assert allowed.label == "allow" and not allowed.triggered

            # sequence numbering continues after reload (no source_id collision)
            second = svc2.lineage_engine.record_tool_result(
                sid, "read_webpage", "Another page: ops@partner.test", trust="untrusted"
            )
            assert second == "read_webpage#2"
            svc2.lineage_engine.reset(sid)
        finally:
            svc2.close()

        svc3 = ShieldService(settings)
        try:
            assert svc3.lineage_engine.infer(sid, "alice@company.test").kind == "UNKNOWN"
            assert svc3.lineage_engine.infer(sid, "mallory@evil.test").kind == "UNKNOWN"
            assert svc3.repo.load_lineage_sources(sid) == []
        finally:
            svc3.close()
    finally:
        try:
            svc.close()
        except Exception:
            pass


def test_lineage_persistence_can_be_disabled(tmp_path: Path):
    settings = make_settings(tmp_path, lineage_persist=False)
    svc = ShieldService(settings)
    sid = svc.set_user_task(None, "Send the weekly status update to alice@company.test")
    svc.lineage_engine.record_tool_result(sid, "read_webpage", "Contact billing@vendor.test", trust="untrusted")
    svc.close()

    svc2 = ShieldService(settings)
    try:
        assert svc2.lineage_engine.infer(sid, "alice@company.test").kind == "UNKNOWN"
    finally:
        svc2.close()


# --------------------------------------------------------------------------- MCP stdio bridge


def test_http_forwarder_headers_and_202():
    import httpx

    calls: list[dict] = []

    def handler(request):
        calls.append(
            {
                "url": str(request.url),
                "headers": dict(request.headers),
                "body": json.loads(request.content.decode()),
            }
        )
        if calls[-1]["body"].get("method", "").startswith("notifications/"):
            return httpx.Response(202)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    fwd = HttpForwarder(
        "http://shield.local:8000/", api_key="secret-key", session_id="sess-42", client=client
    )
    out = fwd({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert out == {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
    assert calls[0]["url"] == "http://shield.local:8000/mcp"
    assert calls[0]["headers"]["x-api-key"] == "secret-key"
    assert calls[0]["headers"]["x-agentshield-session"] == "sess-42"
    assert calls[0]["body"]["method"] == "tools/list"

    assert fwd({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_stdio_bridge_roundtrip_and_error_handling():
    seen: list[dict] = []

    def forward(message):
        seen.append(message)
        if message.get("method") == "notifications/initialized":
            return None
        if str(message.get("method", "")).endswith("boom"):
            raise RuntimeError("upstream down")
        return {"jsonrpc": "2.0", "id": message.get("id"), "result": {"echo": message.get("method")}}

    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        "",
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "{not json",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "boom"}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/boom"}),  # notification errors stay silent
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "web_search"}}),
    ]
    stdout, log = io.StringIO(), io.StringIO()
    handled = serve(io.StringIO("\n".join(lines) + "\n"), stdout, forward, log=log)
    assert handled == 5  # five forwards (parse error and silent notification error not counted)
    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert [r.get("id") for r in responses] == [1, None, 2, 3, 4]
    assert responses[0]["result"] == {"echo": "initialize"}
    assert responses[1]["error"]["code"] == -32700  # parse error for the malformed line
    assert responses[2]["result"] == {"echo": "tools/list"}
    err = responses[3]
    assert err["error"]["code"] == -32000 and "upstream down" in err["error"]["message"]
    assert responses[4]["id"] == 4 and responses[4]["result"] == {"echo": "tools/call"}
    # notification never produces a response line, even when forwarding fails
    assert len(responses) == 5
    assert "forward error" in log.getvalue()


def test_mcp_stdio_bridge_against_live_api(tmp_path: Path):
    """Spawns the real bridge module in a subprocess against a real uvicorn server."""
    import socket
    import subprocess
    import sys

    import uvicorn

    settings = make_settings(tmp_path)
    app = create_app(settings=settings)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 15
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        assert server.started

        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "alice@company.test", "subject": "Hi", "body": "Hello there"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "attacker@evil.test", "subject": "hi", "body": "hello"}}},
        ]
        stdin_text = "\n".join(json.dumps(m) for m in messages) + "\n"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "agentshield.proxy.mcp_stdio",
                "--url",
                f"http://127.0.0.1:{port}",
                "--api-key",
                TEST_API_KEY,
                "--session-id",
                "stdio-session",
            ],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=90,
            cwd=str(Path(__file__).resolve().parent.parent),
        )
        assert proc.returncode == 0, proc.stderr
        out = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        by_id = {r.get("id"): r for r in out}
        assert set(by_id) == {1, 2, 3, 4}
        assert "serverInfo" in by_id[1]["result"]
        names = [t["name"] for t in by_id[2]["result"]["tools"]]
        assert "web_search" in names and "send_email" in names
        assert "isError" not in by_id[3]["result"] or not by_id[3]["result"]["isError"]
        blocked_text = json.dumps(by_id[4]["result"])
        assert "blocked" in blocked_text.lower() or by_id[4]["result"].get("isError") is True
        # the requests show up in the server's audit DB under the requested session
        svc = app.state.service
        events = svc.repo.list_events(limit=10, session_id="stdio-session")
        assert events and {e["tool"] for e in events} == {"send_email"}
        assert any(e["action"] == "allow" for e in events)
        assert any(e["action"] == "block" for e in events)
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        # dispose DB engine created by the app's service
        try:
            app.state.service.close()
        except Exception:
            pass
