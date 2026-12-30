"""Tiny in-process SMTP sink used by tests so live SMTP delivery is exercised for real."""

from __future__ import annotations

import email
import json
import re
import socketserver
import threading
from datetime import datetime, timezone
from email.message import Message
from email.policy import default as default_policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse


class _Handler(socketserver.StreamRequestHandler):
    def _send(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode("ascii"))
        self.wfile.flush()

    def handle(self) -> None:  # noqa: C901 - small state machine
        self._send("220 agentshield-test-smtp ESMTP")
        mail_from = ""
        rcpts: list[str] = []
        while True:
            raw = self.rfile.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            upper = line.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                self._send("250-agentshield-test-smtp")
                self._send("250 SIZE 10485760")
            elif upper.startswith("MAIL FROM:"):
                mail_from = line.split(":", 1)[1].strip().strip("<>")
                rcpts = []
                self._send("250 OK")
            elif upper.startswith("RCPT TO:"):
                rcpts.append(line.split(":", 1)[1].strip().strip("<>"))
                self._send("250 OK")
            elif upper == "DATA":
                self._send("354 End data with <CR><LF>.<CR><LF>")
                chunks: list[bytes] = []
                while True:
                    data_line = self.rfile.readline()
                    if not data_line or data_line in (b".\r\n", b".\n"):
                        break
                    if data_line.startswith(b".."):
                        data_line = data_line[1:]
                    chunks.append(data_line)
                raw_msg = b"".join(chunks)
                parsed: Message = email.message_from_bytes(raw_msg, policy=default_policy)
                body = ""
                if parsed.is_multipart():
                    part = parsed.get_body(preferencelist=("plain", "html"))
                    body = part.get_content() if part else ""
                else:
                    try:
                        body = parsed.get_content()
                    except Exception:
                        body = ""
                self.server.messages.append(  # type: ignore[attr-defined]
                    {
                        "mail_from": mail_from,
                        "rcpts": list(rcpts),
                        "to": list(parsed.get_all("To", [])),
                        "from": str(parsed.get("From", "")),
                        "subject": str(parsed.get("Subject", "")),
                        "message_id": str(parsed.get("Message-ID", "")),
                        "body": body,
                        "raw": raw_msg.decode("utf-8", errors="replace"),
                        "created": datetime.now(timezone.utc).isoformat(),
                    }
                )
                self._send("250 OK queued")
            elif upper == "RSET":
                mail_from, rcpts = "", []
                self._send("250 OK")
            elif upper == "NOOP":
                self._send("250 OK")
            elif upper == "QUIT":
                self._send("221 Bye")
                break
            else:
                self._send("250 OK")


class SMTPSink(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.messages: list[dict[str, Any]] = []
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def reset(self) -> None:
        self.messages.clear()

    def delivered_to(self, address: str) -> list[dict[str, Any]]:
        addr = address.lower()
        return [m for m in self.messages if addr in [r.lower() for r in m["rcpts"]]]

    def close(self) -> None:
        self.shutdown()
        self.server_close()


class _MailpitHandler(BaseHTTPRequestHandler):
    """Minimal Mailpit-compatible HTTP API over an SMTPSink (real SMTP + real HTTP)."""

    server: "_MailpitHTTPServer"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return None

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _msg_id(msg: dict[str, Any], index: int) -> str:
        return str(msg.get("message_id") or f"msg-{index + 1}")

    def _summary(self, msg: dict[str, Any], index: int) -> dict[str, Any]:
        return {
            "ID": self._msg_id(msg, index),
            "MessageID": msg.get("message_id", ""),
            "From": {"Name": "", "Address": msg.get("mail_from", "")},
            "To": [{"Name": "", "Address": rcpt} for rcpt in msg.get("rcpts", [])],
            "Subject": msg.get("subject", ""),
            "Snippet": (msg.get("body") or "")[:160],
            "Created": msg.get("created", ""),
        }

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        sink = self.server.stub.sink
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/v1/messages":
            qs = parse_qs(parsed.query)
            messages = list(sink.messages)
            query = qs.get("query", [""])[0]
            m = re.search(r'to:"([^"]+)"', query)
            if m:
                addr = m.group(1).lower()
                messages = [x for x in messages if addr in [r.lower() for r in x.get("rcpts", [])]]
            try:
                limit = int(qs.get("limit", ["50"])[0])
            except ValueError:
                limit = 50
            out = [self._summary(msg, i) for i, msg in enumerate(messages[:limit])]
            self._json(200, {"total": len(sink.messages), "count": len(out), "messages": out})
            return
        if path.startswith("/api/v1/messages/"):
            mid = unquote(path.rsplit("/", 1)[-1])
            for i, msg in enumerate(list(sink.messages)):
                if self._msg_id(msg, i) == mid:
                    data = self._summary(msg, i)
                    data["Text"] = msg.get("body", "")
                    data["HTML"] = ""
                    self._json(200, data)
                    return
            self._json(404, {"error": "message not found"})
            return
        self._json(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802 - stdlib name
        sink = self.server.stub.sink
        path = urlparse(self.path).path
        if path == "/api/v1/messages":
            with self.server.stub.lock:
                n = len(sink.messages)
                sink.messages.clear()
            self._json(200, {"deleted": n})
            return
        if path.startswith("/api/v1/messages/"):
            mid = unquote(path.rsplit("/", 1)[-1])
            with self.server.stub.lock:
                for i, msg in enumerate(list(sink.messages)):
                    if self._msg_id(msg, i) == mid:
                        sink.messages.remove(msg)
                        self._json(200, {"deleted": 1})
                        return
            self._json(404, {"error": "message not found"})
            return
        self._json(404, {"error": "not found"})


class _MailpitHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, stub: "MailpitStub") -> None:
        super().__init__(("127.0.0.1", 0), _MailpitHandler)
        self.stub = stub


class MailpitStub:
    """An in-process Mailpit stand-in: real SMTP sink + real HTTP API for tests and local E2E."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sink = SMTPSink()
        self.httpd = _MailpitHTTPServer(self)
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return self.sink.port

    @property
    def api_url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    @property
    def messages(self) -> list[dict[str, Any]]:
        return self.sink.messages

    def clear(self) -> None:
        with self.lock:
            self.sink.messages.clear()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.sink.close()
