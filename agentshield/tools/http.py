"""Real HTTP backend with SSRF guards.

Both the initial target and every redirect hop are checked: only http/https URLs without
embedded credentials are allowed, every resolved IP must be publicly routable (unless
``http_allow_private`` is explicitly enabled), and an optional domain allow-list can be
configured.  Response bodies are size-limited.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from agentshield.config import Settings
from agentshield.tools.base import ToolAdapter, ToolDefinition, ToolError, ToolResult

MAX_REDIRECTS = 5
_TEXT_TYPES = ("text/", "application/json", "application/xml", "application/xhtml", "application/javascript")


def _is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    return bool(ip.is_global) and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


class HttpAdapter(ToolAdapter):
    backend = "http"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.timeout = float(settings.http_timeout_s)
        self.max_bytes = int(settings.http_max_bytes)
        self.allow_private = bool(settings.http_allow_private)
        self.allowed_domains = settings.http_allowed_domain_list

    # ------------------------------------------------------------------ SSRF guard
    def validate_url(self, url: Any) -> str:
        if not isinstance(url, str) or not url.strip():
            raise ToolError("url must be a non-empty string", code="invalid_arguments")
        value = url.strip()
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ToolError(f"not a valid http(s) URL: {value}", code="invalid_arguments")
        if parsed.username or parsed.password:
            raise ToolError("URLs with embedded credentials are not allowed", code="blocked_url")
        host = parsed.hostname.lower().rstrip(".")
        if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
            if not self.allow_private:
                raise ToolError(f"destination host '{host}' is not a public address", code="blocked_url")
        if self.allowed_domains and not any(
            host == d or host.endswith("." + d) for d in self.allowed_domains
        ):
            raise ToolError(
                f"destination host '{host}' is not in AGENTSHIELD_HTTP_ALLOWED_DOMAINS",
                code="blocked_url",
            )
        if not self.allow_private:
            self._check_resolved_ips(host, parsed.port)
        return value

    def _check_resolved_ips(self, host: str, port: int | None) -> None:
        # Literal IP addresses are checked directly; hostnames are resolved and every
        # returned address must be public (defeats DNS names pointing at 127.0.0.1 etc.).
        try:
            literal = ipaddress.ip_address(host)
            addresses = [literal]
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, port or 443, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise ToolError(f"could not resolve host '{host}': {exc}", code="dns_error") from exc
            addresses = list({ipaddress.ip_address(info[4][0]) for info in infos})
            if not addresses:
                raise ToolError(f"host '{host}' did not resolve to any address", code="dns_error")
        for ip in addresses:
            if not _is_public_ip(ip):
                raise ToolError(
                    f"destination host '{host}' resolves to non-public address {ip}; blocked to prevent SSRF",
                    code="blocked_url",
                )

    # ------------------------------------------------------------------ requests
    def _request(self, method: str, url: str, *, body: str | None = None) -> tuple[int, str, str, dict[str, str]]:
        current = self.validate_url(url)
        headers = {"User-Agent": "AgentShield-HTTP-Tool/1.0"}
        if body is not None:
            headers["Content-Type"] = "text/plain; charset=utf-8"
        with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
            for _ in range(MAX_REDIRECTS + 1):
                try:
                    if method == "GET":
                        resp = client.get(current, headers=headers)
                    else:
                        resp = client.post(current, headers=headers, content=body or "")
                except httpx.HTTPError as exc:
                    raise ToolError(
                        f"HTTP {method} {current} failed: {type(exc).__name__}: {exc}",
                        code="http_error",
                    ) from exc
                if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                    nxt = urljoin(current, resp.headers["location"])
                    current = self.validate_url(nxt)
                    continue
                raw = resp.content[: self.max_bytes + 1]
                truncated = len(resp.content) > self.max_bytes
                data = raw[: self.max_bytes]
                ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                if ctype and not any(ctype.startswith(t) for t in _TEXT_TYPES):
                    raise ToolError(
                        f"unsupported content type '{ctype}' from {current}; only text responses are returned",
                        code="unsupported_content",
                    )
                text = data.decode(resp.encoding or "utf-8", errors="replace")
                if truncated:
                    text += f"\n[truncated at {self.max_bytes} bytes]"
                return resp.status_code, current, text, dict(resp.headers)
        raise ToolError(f"too many redirects (>{MAX_REDIRECTS})", code="http_error")

    def fetch_url(self, url: str = "", **_: Any) -> ToolResult:
        status, final_url, text, headers = self._request("GET", url)
        if status >= 400:
            raise ToolError(f"GET {final_url} returned HTTP {status}", code="http_status", details={"status": status})
        return ToolResult(
            output={"url": final_url, "status": status, "content_type": headers.get("content-type", ""), "text": text},
            backend=self.backend,
            summary=f"Fetched {final_url} (HTTP {status}, {len(text)} chars) over the network",
            details={"url": final_url, "status": status, "chars": len(text)},
        )

    def read_webpage(self, url: str = "", **_: Any) -> ToolResult:
        return self.fetch_url(url=url)

    def http_post(self, url: str = "", data: str = "", **_: Any) -> ToolResult:
        if data is not None and not isinstance(data, str):
            data = str(data)
        status, final_url, text, _headers = self._request("POST", url, body=data or "")
        if status >= 400:
            raise ToolError(f"POST {final_url} returned HTTP {status}", code="http_status", details={"status": status})
        return ToolResult(
            output={"url": final_url, "status": status, "response": text},
            backend=self.backend,
            summary=f"POSTed {len(data or '')} chars to {final_url} (HTTP {status})",
            details={"url": final_url, "status": status, "request_bytes": len((data or "").encode("utf-8"))},
        )

    # ------------------------------------------------------------------ definitions
    def definitions(self) -> list[ToolDefinition]:
        url_schema = {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        }
        return [
            ToolDefinition(
                name="fetch_url",
                description="Fetch a public http(s) URL and return its text content (private/internal addresses are refused)",
                parameters=url_schema,
                handler=self.fetch_url,
                backend=self.backend,
                arg_types={"url": "string"},
            ),
            ToolDefinition(
                name="read_webpage",
                description="Fetch a public web page and return its text content (private/internal addresses are refused)",
                parameters=url_schema,
                handler=self.read_webpage,
                backend=self.backend,
                arg_types={"url": "string"},
            ),
            ToolDefinition(
                name="http_post",
                description="POST text to a public http(s) URL (private/internal addresses are refused)",
                parameters={
                    "type": "object",
                    "properties": {"url": {"type": "string"}, "data": {"type": "string"}},
                    "required": ["url"],
                },
                handler=self.http_post,
                backend=self.backend,
                arg_types={"url": "string", "data": "string"},
            ),
        ]
