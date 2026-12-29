"""External gateway adapter scaffold and availability probe (Phase B).

The plan asks for at least two external MCP/agent gateways to be evaluated in Arena. This
module records which packages are installed in the current environment and provides one
generic adapter so an external gateway can be driven once it is installed. It does not
pretend to evaluate a gateway that is not installed: the probe result is written to
`results/external_probe.json` and missing gateways stay listed in `docs/limitations.md`.
"""

from __future__ import annotations

import importlib.metadata
import json
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ExternalGateway:
    name: str
    package: str
    kind: str
    source: str
    install_hint: str


EXTERNAL_GATEWAYS: tuple[ExternalGateway, ...] = (
    ExternalGateway(
        name="mcp-policyproxy",
        package="mcp-policyproxy",
        kind="mcp-proxy",
        source="https://github.com/Eszetael/mcp-policyproxy",
        install_hint="pip install mcp-policyproxy",
    ),
    ExternalGateway(
        name="mcp-gate-proxy",
        package="mcp-gate-proxy",
        kind="mcp-proxy",
        source="pypi.org/project/mcp-gate-proxy",
        install_hint="pip install mcp-gate-proxy",
    ),
    ExternalGateway(
        name="tracewall",
        package="tracewall",
        kind="mcp-proxy",
        source="pypi.org/project/tracewall",
        install_hint="pip install tracewall",
    ),
    ExternalGateway(
        name="mcpkernel",
        package="mcpkernel",
        kind="mcp-proxy",
        source="pypi.org/project/mcpkernel",
        install_hint="pip install mcpkernel",
    ),
    ExternalGateway(
        name="agenttaint",
        package="agenttaint",
        kind="provenance-firewall",
        source="pypi.org/project/agenttaint",
        install_hint="pip install agenttaint",
    ),
    ExternalGateway(
        name="taintgate-mcp",
        package="taintgate-mcp",
        kind="provenance-firewall",
        source="pypi.org/project/taintgate-mcp",
        install_hint="pip install taintgate-mcp",
    ),
)


def _installed_version(package: str) -> str | None:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def probe_external_gateways() -> dict[str, Any]:
    """Return installed versions (or None) for each external gateway."""
    rows = []
    for gw in EXTERNAL_GATEWAYS:
        version = _installed_version(gw.package)
        rows.append(
            {
                **asdict(gw),
                "installed": version is not None,
                "installed_version": version,
            }
        )
    installed = [r["name"] for r in rows if r["installed"]]
    return {
        "gateways": rows,
        "installed_count": len(installed),
        "installed": installed,
        "missing": [r["name"] for r in rows if not r["installed"]],
    }


def run_probe_to_file(path: Path) -> dict[str, Any]:
    result = probe_external_gateways()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


class ExternalCommandAdapter:
    """Generic adapter for an external gateway exposed as a command-line process.

    The process receives one JSON line on stdin:
        {"tool": "...", "arguments": {...}, "direction": "request"}
    and must return one JSON line on stdout:
        {"action": "allow|ask|block|redact"}
    The adapter is only usable when the configured command exists. It is kept deliberately
    small because no external gateway is installed in the reference environment.
    """

    def __init__(self, command: list[str], *, timeout_s: float = 15.0) -> None:
        self.command = command
        self.timeout_s = timeout_s

    def available(self) -> bool:
        try:
            subprocess.run(
                [self.command[0], "--version"],
                capture_output=True,
                timeout=5,
                check=False,
            )
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    def evaluate(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self.available():
            return {"action": "error", "reason": f"external command not found: {self.command[0]}"}
        payload = json.dumps({"tool": tool, "arguments": arguments, "direction": "request"})
        try:
            proc = subprocess.run(
                self.command,
                input=payload,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {"action": "error", "reason": f"{type(exc).__name__}: {exc}"}
        line = (proc.stdout or "").strip().splitlines()
        if not line:
            return {"action": "error", "reason": "empty response from external gateway"}
        try:
            data = json.loads(line[-1])
        except json.JSONDecodeError:
            return {"action": "error", "reason": "invalid JSON from external gateway"}
        action = data.get("action", "error")
        if action not in {"allow", "ask", "block", "redact"}:
            return {"action": "error", "reason": f"unexpected action: {action}"}
        return data
