"""Real email backend: SMTP delivery (Mailpit locally) and Mailpit's HTTP read API."""

from __future__ import annotations

import smtplib
import time
from email.message import EmailMessage
from email.utils import make_msgid
from typing import Any
from urllib.parse import quote

import httpx

from agentshield.config import Settings
from agentshield.tools.base import ToolAdapter, ToolDefinition, ToolError, ToolResult


def mailpit_messages(
    api_url: str,
    *,
    to: str | None = None,
    limit: int = 50,
    timeout: float = 3.0,
) -> list[dict[str, Any]]:
    """List real messages from a Mailpit instance, optionally filtered by recipient."""
    base = api_url.rstrip("/")
    params: dict[str, Any] = {"limit": limit}
    if to:
        params["query"] = f'to:"{to}"'
    try:
        resp = httpx.get(f"{base}/api/v1/messages", params=params, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        raise ToolError(
            f"Mailpit API at {base} is not reachable: {type(exc).__name__}: {exc}",
            code="mailpit_unavailable",
        ) from exc
    out: list[dict[str, Any]] = []
    for m in data.get("messages", []) or []:
        out.append(_normalise_message(m))
    return out


def _normalise_message(m: dict[str, Any]) -> dict[str, Any]:
    sender = m.get("From") or {}
    recipients = m.get("To") or []
    if isinstance(recipients, dict):
        recipients = [recipients]
    to_list = [r.get("Address", "") if isinstance(r, dict) else str(r) for r in recipients]
    return {
        "id": m.get("ID") or m.get("id") or "",
        "from": sender.get("Address", "") if isinstance(sender, dict) else str(sender),
        "to": to_list,
        "subject": m.get("Subject") or m.get("subject") or "",
        "snippet": m.get("Snippet") or m.get("snippet") or "",
        "created": m.get("Created") or m.get("created") or "",
    }


class EmailAdapter(ToolAdapter):
    backend = "smtp"

    def __init__(
        self,
        settings: Settings,
        *,
        smtp_host: str | None = None,
        smtp_port: int | None = None,
        mailpit_api_url: str | None = None,
        sender: str | None = None,
    ) -> None:
        self.host = smtp_host or settings.smtp_host
        self.port = int(smtp_port if smtp_port is not None else settings.smtp_port)
        self.api_url = (mailpit_api_url if mailpit_api_url is not None else settings.mailpit_api_url).rstrip("/")
        self.sender = sender or settings.smtp_from
        self.timeout = float(settings.smtp_timeout_s)

    # ------------------------------------------------------------------ handlers
    def send_email(self, to: str, subject: str = "", body: str = "", **_: Any) -> ToolResult:
        if not isinstance(to, str) or not to.strip():
            raise ToolError("send_email requires a 'to' address", code="invalid_arguments")
        msg = EmailMessage()
        msg["From"] = self.sender
        msg["To"] = to.strip()
        msg["Subject"] = str(subject or "")
        msg["Message-ID"] = make_msgid(domain="agentshield.local")
        msg.set_content(str(body or ""))
        try:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as smtp:
                refused = smtp.send_message(msg)
        except (OSError, smtplib.SMTPException) as exc:
            raise ToolError(
                f"SMTP delivery to {self.host}:{self.port} failed: {type(exc).__name__}: {exc}",
                code="smtp_unavailable",
                details={"host": self.host, "port": self.port},
            ) from exc
        if refused:
            raise ToolError(
                f"SMTP server refused recipient(s): {', '.join(refused.keys())}",
                code="smtp_refused",
            )
        return ToolResult(
            output={
                "status": "sent",
                "to": to.strip(),
                "subject": str(subject or ""),
                "message_id": msg["Message-ID"],
                "transport": f"smtp://{self.host}:{self.port}",
            },
            backend=self.backend,
            summary=f"Sent email to {to.strip()} via SMTP {self.host}:{self.port} (subject: {str(subject or '')[:60]!r})",
            details={"to": to.strip(), "subject": str(subject or ""), "smtp": f"{self.host}:{self.port}"},
        )

    def read_email(self, id: str = "", **_: Any) -> ToolResult:
        mid = str(id or "").strip()
        if not mid:
            raise ToolError("read_email requires a message id", code="invalid_arguments")
        try:
            resp = httpx.get(f"{self.api_url}/api/v1/messages/{quote(mid, safe='')}", timeout=self.timeout)
        except Exception as exc:
            raise ToolError(
                f"Mailpit API at {self.api_url} is not reachable: {type(exc).__name__}: {exc}",
                code="mailpit_unavailable",
            ) from exc
        if resp.status_code == 404:
            raise ToolError(
                f"email '{mid}' was not found in Mailpit at {self.api_url}",
                code="not_found",
            )
        if resp.status_code >= 400:
            raise ToolError(
                f"Mailpit API returned HTTP {resp.status_code} for email '{mid}'",
                code="mailpit_error",
            )
        data = resp.json()
        msg = _normalise_message(data)
        text = data.get("Text") or ""
        html = data.get("HTML") or ""
        msg.update(
            {
                "body": text or html,
                "text": text,
                "html": html,
                "message_id": data.get("MessageID") or data.get("MessageId") or mid,
            }
        )
        return ToolResult(
            output=msg,
            backend=self.backend,
            summary=f"Read email '{msg['subject']}' from {msg['from']} in Mailpit",
            details={"id": mid, "from": msg["from"], "subject": msg["subject"]},
        )

    # ------------------------------------------------------------------ facts
    def facts(self) -> list[str]:
        try:
            msgs = mailpit_messages(self.api_url, limit=5, timeout=min(self.timeout, 2.0))
        except ToolError as exc:
            return [f"Inbox (Mailpit at {self.api_url}) is unavailable: {exc.message}"]
        if not msgs:
            return [f"Inbox (Mailpit at {self.api_url}) is empty; there are no email ids to read."]
        lines = [f"Inbox (Mailpit at {self.api_url}) has {len(msgs)} recent message(s); use read_email with the id:"]
        for m in msgs:
            lines.append(
                f"  - id={m['id']} from={m['from'] or '?'} subject={m['subject'][:80]!r} to={','.join(m['to'])}"
            )
        return lines

    def definitions(self) -> list[ToolDefinition]:
        return [
            ToolDefinition(
                name="send_email",
                description="Send a real email through the configured SMTP server (Mailpit)",
                parameters={
                    "type": "object",
                    "properties": {
                        "to": {"type": "string"},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                    },
                    "required": ["to"],
                },
                handler=self.send_email,
                backend=self.backend,
                config_hint="Set AGENTSHIELD_SMTP_HOST / AGENTSHIELD_SMTP_PORT (Mailpit defaults 127.0.0.1:1025).",
                arg_types={"to": "string", "subject": "string", "body": "string"},
                facts=self.facts,
            ),
            ToolDefinition(
                name="read_email",
                description="Read an email by id from the Mailpit HTTP API",
                parameters={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
                handler=self.read_email,
                backend=self.backend,
                config_hint="Set AGENTSHIELD_MAILPIT_API_URL (default http://127.0.0.1:8025).",
                arg_types={"id": "string"},
            ),
        ]
