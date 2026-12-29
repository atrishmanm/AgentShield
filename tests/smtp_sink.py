"""Tiny in-process SMTP sink used by tests so live SMTP delivery is exercised for real."""

from __future__ import annotations

import email
import socketserver
import threading
from email.message import Message
from email.policy import default as default_policy
from typing import Any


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
