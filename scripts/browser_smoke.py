"""Browser smoke test using Chrome headless + DevTools Protocol over a stdlib WebSocket.

Prerequisite: API on http://127.0.0.1:8000 and dashboard on http://127.0.0.1:3000.

Checks:
  1. /arena loads the saved summary and the attacker filter changes the table.
  2. /replay, /lineage, /forensics load saved forensic reports and the case selector works.
  3. v1 pages (/incidents, /policies, /lab, /settings) render without a client error.
  4. A v1 tool call posted through the API appears on the Live Monitor page (/monitor).

"Try to hack it" is the home page (/); Task Runner is /run.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

CHROME_PATHS = [
    os.environ.get("CHROME_PATH", ""),
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
]


class WS:
    def __init__(self, url: str, timeout: float = 20.0) -> None:
        assert url.startswith("ws://")
        rest = url[len("ws://"):]
        hostport, _, path = rest.partition("/")
        host, _, port = hostport.partition(":")
        self.sock = socket.create_connection((host, int(port or 80)), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        request = (
            f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(request.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("websocket handshake failed")
            buf += chunk
        header, _, extra = buf.partition(b"\r\n\r\n")
        expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        if expected not in header:
            raise RuntimeError("bad websocket accept key")
        self.buf = extra
        self.next_id = 0

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("websocket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send_json(self, obj: dict) -> None:
        payload = json.dumps(obj).encode()
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack(">H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack(">Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_json(self) -> dict:
        while True:
            b1, b2 = self._read_exact(2)
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack(">H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", self._read_exact(8))[0]
            masked = bool(b2 & 0x80)
            mask = self._read_exact(4) if masked else b""
            data = self._read_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x1:
                return json.loads(data.decode())
            if opcode == 0x8:
                raise RuntimeError("websocket closed by server")

    def call(self, method: str, params: dict | None = None) -> dict:
        self.next_id += 1
        req_id = self.next_id
        self.send_json({"id": req_id, "method": method, "params": params or {}})
        while True:
            msg = self.recv_json()
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP error: {msg['error']}")
                return msg.get("result", {})

    def evaluate(self, expression: str):
        result = self.call(
            "Runtime.evaluate",
            {"expression": expression, "awaitPromise": True, "returnByValue": True},
        )
        if "exceptionDetails" in result:
            raise RuntimeError(f"JS exception: {result['exceptionDetails']}")
        return result.get("result", {}).get("value")


def wait_for(ws: WS, expression: str, timeout: float = 12.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if ws.evaluate(expression):
            return True
        time.sleep(0.3)
    return False


def http_json(url: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("AGENTSHIELD_API_KEY", "").strip()
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(
        url, data=data, headers=headers, method="POST" if data else "GET"
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode())


def main() -> int:
    chrome = next((p for p in CHROME_PATHS if p and Path(p).exists()), None)
    if chrome is None:
        print("Chrome not found; set CHROME_PATH")
        return 2
    api_base = os.environ.get("AGENTSHIELD_URL", "http://127.0.0.1:8000").rstrip("/")
    ui_base = os.environ.get("AGENTSHIELD_UI_URL", "http://127.0.0.1:3000").rstrip("/")
    try:
        http_json(f"{api_base}/api/health")
        with urllib.request.urlopen(f"{ui_base}/", timeout=10) as resp:
            if resp.status != 200:
                raise RuntimeError(f"dashboard status {resp.status}")
    except Exception as exc:
        print(f"Servers not reachable: {exc}")
        return 2

    profile = tempfile.mkdtemp(prefix="agentshield_chrome_")
    port = 9333
    proc = subprocess.Popen(
        [
            chrome, "--headless=new", "--disable-gpu", "--no-sandbox", f"--remote-debugging-port={port}",
            "--remote-allow-origins=*", f"--user-data-dir={profile}", "--window-size=1500,1100", "about:blank",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    checks: list[tuple[str, bool, str]] = []
    try:
        ws_url = None
        for _ in range(40):
            try:
                targets = http_json(f"http://127.0.0.1:{port}/json")
                pages = [t for t in targets if t.get("type") == "page"]
                if pages:
                    ws_url = pages[0]["webSocketDebuggerUrl"]
                    break
            except Exception:
                pass
            time.sleep(0.25)
        if ws_url is None:
            print("Chrome DevTools did not start")
            return 2
        ws = WS(ws_url)
        ws.call("Page.enable")
        ws.call("Runtime.enable")

        def goto(url: str, marker: str) -> bool:
            ws.call("Page.navigate", {"url": url})
            time.sleep(0.8)
            return wait_for(ws, f"document.body.innerText.includes({json.dumps(marker)})")

        # 1. Arena page + filter
        ok = goto(f"{ui_base}/arena", "Leaderboard")
        checks.append(("arena loads", ok, ""))
        if ok:
            ok2 = wait_for(ws, "document.body.innerText.includes('lineage_declass')")
            checks.append(("arena summary rendered", ok2, ""))
            rows_all = ws.evaluate("document.querySelectorAll('tbody tr').length")
            js = """
            (() => {
              const sel = document.querySelector('select');
              if (!sel) return 'no select';
              const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
              setter.call(sel, 'iterative');
              sel.dispatchEvent(new Event('change', { bubbles: true }));
              return sel.value;
            })()
            """
            changed = ws.evaluate(js)
            time.sleep(0.6)
            text = ws.evaluate("document.body.innerText")
            rows_filtered = ws.evaluate("document.querySelectorAll('tbody tr').length")
            ok3 = changed == "iterative" and rows_filtered < rows_all and "asr@k" in text.lower()
            checks.append((
                "arena attacker filter changes table",
                bool(ok3),
                f"select={changed!r}, rows {rows_all} -> {rows_filtered}",
            ))
            ok4 = "100.0%" in text and "defence_aware" in text
            checks.append(("arena filter shows ASR@k percentages", bool(ok4), ""))

        # 2. Replay / Lineage / Forensics selectors
        for path, marker, expected in [
            ("replay", "Side-by-side outcome", "UNTRUSTED:read_email"),
            ("lineage", "Counterfactual replay", "UNTRUSTED:read_email"),
            ("forensics", "Forensic Incident Reports", "Counterfactual origin change"),
        ]:
            ok = goto(f"{ui_base}/{path}", marker)
            checks.append((f"{path} loads", ok, ""))
            if ok:
                ok2 = wait_for(ws, f"document.body.innerText.includes({json.dumps(expected)})")
                checks.append((f"{path} shows saved report data", ok2, ""))
                if path == "forensics":
                    changed = ws.evaluate(
                        """
                        (() => {
                          const buttons = Array.from(document.querySelectorAll('button'));
                          const b = buttons.find((x) => x.innerText.includes('incident_attack_002'));
                          if (!b) return 'no-second-incident';
                          b.click();
                          return 'clicked:incident_attack_002';
                        })()
                        """
                    )
                    time.sleep(0.6)
                    text = ws.evaluate("document.body.innerText")
                    ok3 = bool(changed and changed.startswith("clicked")) and "Selected report: incident_attack_002" in text
                    checks.append((f"{path} case selector updates", ok3, changed))
                else:
                    changed = ws.evaluate(
                        """
                        (() => {
                          const sel = document.querySelector('select');
                          if (!sel || sel.options.length < 2) return 'no-select-or-one-option';
                          const before = sel.value;
                          const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
                          setter.call(sel, sel.options[1].value);
                          sel.dispatchEvent(new Event('change', { bubbles: true }));
                          return before + '->' + sel.options[1].value;
                        })()
                        """
                    )
                    time.sleep(0.6)
                    ok3 = isinstance(changed, str) and "->" in changed and not changed.startswith("no-")
                    checks.append((f"{path} case selector updates", bool(ok3), changed))

        # 3. v1 + onboarding/demo pages
        for path, marker in [
            ("", "Try to hack it"),
            ("run", "Task Runner"),
            ("monitor", "Live Monitor"),
            ("start", "Step 1 · Check the shield"),
            ("demo", "Send a command to the virtual system"),
            ("incidents", "Incidents"),
            ("policies", "Policy Lab"),
            ("lab", "ModelGuard"),
            ("settings", "Settings"),
        ]:
            url = f"{ui_base}/{path}" if path else f"{ui_base}/"
            ok = goto(url, marker)
            bad = ws.evaluate("document.body.innerText.includes('Application error')")
            checks.append((f"{path or 'home (Try to hack it)'} renders", ok and not bad, "client error" if bad else ""))

        # 4. v1 API call appears on Live Monitor
        call = http_json(
            f"{api_base}/v1/tool-call",
            {
                "agent_name": "browser-smoke",
                "tool": "send_email",
                "arguments": {"to": "alice@company.test", "subject": "Smoke", "body": "Hello from browser smoke test."},
            },
        )
        checks.append(("v1 tool-call API responds", call.get("action") == "allow", str(call.get("action"))))
        ok = goto(f"{ui_base}/monitor", "Live Monitor")
        ok2 = wait_for(ws, "document.body.innerText.includes('send_email') && document.body.innerText.includes('Smoke')", 8.0)
        checks.append(("live monitor shows API event", ok and ok2, ""))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    failed = [c for c in checks if not c[1]]
    for name, passed, detail in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {name}{(' — ' + detail) if detail else ''}")
    print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
