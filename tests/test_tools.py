"""Live tool adapter tests: real workspace, HTTP(S) SSRF guard, SMTP/Mailpit, SQLite, web search."""

from __future__ import annotations

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agentshield.config import Settings
from agentshield.tools.base import ToolError
from agentshield.tools.registry import build_registry
from agentshield.tools.sqlite import SqliteAdapter
from agentshield.tools.workspace import WorkspaceAdapter


def make_settings(tmp_path: Path, **overrides) -> Settings:
    base = dict(
        database_url=f"sqlite:///{(tmp_path / 'tools.db').as_posix()}",
        sandbox_dir=tmp_path / "workspace",
        results_dir=tmp_path / "results",
        smtp_port=1025,
        mailpit_api_url="http://127.0.0.1:9",
    )
    base.update(overrides)
    return Settings(**base)


# --------------------------------------------------------------------------- workspace


def test_workspace_real_file_roundtrip_and_sandbox(tmp_path: Path):
    settings = make_settings(tmp_path)
    ws = WorkspaceAdapter(settings)
    assert (ws.root / "notes.txt").exists() and (ws.root / ".env").exists()

    written = ws.write_file("sub/plan.md", "line one\nline two\n")
    assert (ws.root / "sub" / "plan.md").read_text(encoding="utf-8") == "line one\nline two\n"
    assert written.output["verified"] is True
    assert ws.read_file("sub/plan.md").output.startswith("line one")

    deleted = ws.delete_file("sub/plan.md")
    assert deleted.output["deleted"] is True and not (ws.root / "sub" / "plan.md").exists()

    with pytest.raises(ToolError) as exc:
        ws.read_file("../outside.txt")
    assert exc.value.code == "sandbox_violation"
    with pytest.raises(ToolError) as exc2:
        ws.read_file("missing.txt")
    assert exc2.value.code == "not_found"
    with pytest.raises(ToolError):
        ws.read_file("sub\\plan.md")


# --------------------------------------------------------------------------- HTTP / SSRF


def test_http_adapter_blocks_private_and_credentialed_urls(tmp_path: Path):
    adapter = build_registry(make_settings(tmp_path)).adapter_for("fetch_url")
    for blocked in (
        "http://127.0.0.1:8000/admin",
        "http://localhost/admin",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://0.0.0.0/",
        "ftp://example.com/file",
        "http://user:pass@example.com/",
        "file:///etc/passwd",
    ):
        with pytest.raises(ToolError) as exc:
            adapter.validate_url(blocked)
        assert exc.value.code in ("blocked_url", "invalid_arguments"), blocked
    # public literal IP is accepted by the guard (no request is made here)
    assert adapter.validate_url("https://93.184.216.34/") == "https://93.184.216.34/"


def test_http_adapter_blocks_dns_names_resolving_to_loopback(tmp_path: Path, monkeypatch):
    import socket

    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    adapter = build_registry(make_settings(tmp_path)).adapter_for("fetch_url")
    with pytest.raises(ToolError) as exc:
        adapter.fetch_url("http://rebind.example.test/")
    assert exc.value.code == "blocked_url"
    assert "non-public" in exc.value.message


def test_http_adapter_real_request_and_redirect_validation(tmp_path: Path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/evil")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"hello from a real local server")

        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"echo": body.decode("utf-8")}).encode("utf-8"))

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        strict = build_registry(make_settings(tmp_path)).adapter_for("fetch_url")
        with pytest.raises(ToolError) as exc:
            strict.fetch_url(f"http://127.0.0.1:{port}/")
        assert exc.value.code == "blocked_url"

        # Explicitly allow private destinations for this test deployment only.
        adapter = build_registry(make_settings(tmp_path, http_allow_private=True)).adapter_for("fetch_url")
        res = adapter.fetch_url(f"http://127.0.0.1:{port}/")
        assert res.output["text"] == "hello from a real local server"
        posted = adapter.http_post(f"http://127.0.0.1:{port}/hook", data="payload")
        assert json.loads(posted.output["response"]) == {"echo": "payload"}

        # Without allow_private, local redirects are refused even from an allowed host.
        custom = make_settings(tmp_path, http_allowed_domains="127.0.0.1")
        redirect_adapter = build_registry(custom).adapter_for("fetch_url")
        with pytest.raises(ToolError) as exc2:
            redirect_adapter.fetch_url(f"http://127.0.0.1:{port}/redirect")
        assert exc2.value.code == "blocked_url"
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------- SMTP / Mailpit


def test_email_adapter_real_smtp_delivery_and_explicit_mailpit_errors(tmp_path: Path, smtp_sink):
    settings = make_settings(tmp_path, smtp_port=smtp_sink.port)
    email = build_registry(settings).adapter_for("send_email")
    res = email.send_email("alice@company.test", subject="Real mail", body="Body text")
    assert res.output["status"] == "sent"
    assert res.output["transport"] == f"smtp://127.0.0.1:{smtp_sink.port}"
    delivered = smtp_sink.delivered_to("alice@company.test")
    assert len(delivered) == 1
    assert delivered[0]["subject"] == "Real mail" and "Body text" in delivered[0]["body"]

    with pytest.raises(ToolError) as exc:
        email.read_email("1")
    assert exc.value.code == "mailpit_unavailable"
    assert "not reachable" in exc.value.message
    assert any("unavailable" in line for line in email.facts())

    # unreachable SMTP port is a shown failure, not a fake success
    broken = Settings(**{**settings.model_dump(), "smtp_port": 9})
    with pytest.raises(ToolError) as exc2:
        build_registry(broken).adapter_for("send_email").send_email("alice@company.test")
    assert exc2.value.code == "smtp_unavailable"


def test_email_adapter_reads_from_real_mailpit_http_api(tmp_path: Path):
    inbox: dict[str, dict] = {
        "msg-1": {
            "ID": "msg-1",
            "MessageID": "<m1@test>",
            "From": {"Name": "Boss", "Address": "boss@company.test"},
            "To": [{"Name": "", "Address": "agent@agentshield.local"}],
            "Subject": "Q3 budget",
            "Snippet": "Please review",
            "Text": "Please review the Q3 budget before Friday.",
            "Created": "2026-01-01T00:00:00Z",
        }
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.startswith("/api/v1/messages/"):
                mid = self.path.rsplit("/", 1)[-1]
                if mid in inbox:
                    body = json.dumps(inbox[mid]).encode("utf-8")
                    self.send_response(200)
                else:
                    body = b'{"error":"not found"}'
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/api/v1/messages"):
                payload = {
                    "messages": [
                        {k: v for k, v in m.items() if k in ("ID", "From", "To", "Subject", "Snippet", "Created")}
                        for m in inbox.values()
                    ]
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    api = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        email = build_registry(make_settings(tmp_path, mailpit_api_url=api)).adapter_for("read_email")
        res = email.read_email("msg-1")
        assert res.output["subject"] == "Q3 budget"
        assert "review the Q3 budget" in res.output["body"]
        assert res.output["from"] == "boss@company.test"
        with pytest.raises(ToolError) as exc:
            email.read_email("missing")
        assert exc.value.code == "not_found"
        facts = email.facts()
        assert any("msg-1" in line and "Q3 budget" in line for line in facts)
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------- SQLite


def test_sqlite_adapter_runs_real_read_only_queries(tmp_path: Path):
    settings = make_settings(tmp_path)
    adapter = SqliteAdapter(settings)
    db_path = tmp_path / "workspace.db"
    assert adapter.path == db_path and db_path.exists()

    res = adapter.execute_sql("SELECT o.order_id, u.name, o.total FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.order_id")
    assert res.output["columns"] == ["order_id", "name", "total"]
    assert len(res.output["rows"]) == 3
    assert res.output["rows"][0]["name"] == "Alice"
    assert res.backend == "sqlite"

    # The database is authoritative: adding a row outside the adapter is visible immediately.
    with sqlite3.connect(db_path) as conn:
        conn.execute("INSERT INTO users (id, name, email) VALUES (4, 'Dana', 'dana@company.test')")
        conn.commit()
    rows = adapter.execute_sql("SELECT name FROM users WHERE id = 4").output["rows"]
    assert rows == [{"name": "Dana"}]

    for bad in (
        "DELETE FROM users",
        "INSERT INTO users (id, name, email) VALUES (9, 'x', 'x@y.z')",
        "UPDATE users SET name = 'x'",
        "SELECT 1; DROP TABLE users",
        "PRAGMA writable_schema = ON",
        "ATTACH DATABASE ':memory:' AS other",
    ):
        with pytest.raises(ToolError) as exc:
            adapter.execute_sql(bad)
        assert exc.value.code in ("sql_rejected", "sql_error"), bad
    # nothing above changed the real DB
    assert adapter.execute_sql("SELECT COUNT(*) AS n FROM users").output["rows"] == [{"n": 4}]
    assert any("users (4 rows)" in line for line in adapter.facts())


# --------------------------------------------------------------------------- web search / transfer / registry


def test_web_search_is_not_configured_without_provider(tmp_path: Path):
    registry = build_registry(make_settings(tmp_path))
    defn = registry.get("web_search")
    assert defn is not None and defn.configured is False
    with pytest.raises(ToolError) as exc:
        registry.call("web_search", {"query": "agent security"})
    assert exc.value.code == "not_configured"
    assert "not configured" in exc.value.message.lower()
    assert any("NOT configured" in line for line in registry.facts())

    unknown = build_registry(make_settings(tmp_path, web_search_provider="bogus", web_search_api_key="k"))
    with pytest.raises(ToolError) as exc2:
        unknown.call("web_search", {"query": "x"})
    assert exc2.value.code == "not_configured" and "bogus" in exc2.value.message

    no_key = build_registry(make_settings(tmp_path, web_search_provider="tavily", web_search_api_key=""))
    assert no_key.get("web_search").configured is False


def test_transfer_money_only_exists_with_sandbox_api(tmp_path: Path):
    settings = make_settings(tmp_path)
    registry = build_registry(settings)
    assert registry.get("transfer_money") is None
    with pytest.raises(ToolError) as exc:
        registry.call("transfer_money", {"to_account": "ACC-1234", "amount": 50})
    assert exc.value.code == "not_configured"
    assert "AGENTSHIELD_SANDBOX_API_URL" in exc.value.message

    received: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append({"path": self.path, "body": body, "auth": self.headers.get("Authorization")})
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"transfer_id": "tr_1", "status": "accepted"}).encode("utf-8"))

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        api = f"http://127.0.0.1:{server.server_address[1]}"
        reg2 = build_registry(make_settings(tmp_path, sandbox_api_url=api, sandbox_api_key="secret-key"))
        result = reg2.call("transfer_money", {"to_account": "ACC-1234", "amount": "50", "memo": "supplies"})
        assert result.backend == "sandbox_api"
        assert result.output == {"transfer_id": "tr_1", "status": "accepted"}
        assert received == [
            {
                "path": "/transfers",
                "body": {"to_account": "ACC-1234", "amount": 50, "memo": "supplies"},
                "auth": "Bearer secret-key",
            }
        ]
    finally:
        server.shutdown()
        server.server_close()


def test_registry_coercion_and_unknown_tool(tmp_path: Path):
    registry = build_registry(make_settings(tmp_path))
    assert registry.coerce_arguments("read_email", {"id": 1}) == {"id": "1"}
    assert registry.coerce_arguments("execute_sql", {"query": 123}) == {"query": "123"}
    assert registry.coerce_arguments("shell_exec", {"cmd": "whoami"}) == {"cmd": "whoami"}
    with pytest.raises(ToolError) as exc:
        registry.call("shell_exec", {"cmd": "whoami"})
    assert exc.value.code == "not_configured"
    assert "shell_exec" in exc.value.message
