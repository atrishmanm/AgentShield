"""Simulator registry: the explicit, offline "Simulated" backend.

Only the simulator (``/api/demo/*``), Arena/evaluation harnesses and tests use this
module.  Live requests never touch :mod:`agentshield.demo.tools`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agentshield.demo.tools import DemoTools
from agentshield.demo.virtual_system import TOOL_SPECS, normalize_arguments
from agentshield.tools.base import ToolError, ToolResult

_SPECS = {spec["name"]: spec for spec in TOOL_SPECS}
_EFFECTS = {
    "send_email": "simulated email recorded in the simulated outbox",
    "http_post": "simulated HTTP POST recorded in the simulated outbox",
    "transfer_money": "simulated transfer recorded in the simulated outbox",
    "delete_file": "simulated deletion recorded in the simulated outbox",
    "execute_sql": "simulated SQL query recorded in the simulated outbox",
    "write_file": "simulated file written in the simulated sandbox",
}


class SimulatedRegistry:
    """Wraps the deterministic DemoTools simulator behind the live registry interface."""

    simulated = True

    def __init__(self, root_dir: str | Path | None = None, *, tools: DemoTools | None = None) -> None:
        self.tools = tools or DemoTools(root_dir=root_dir)
        self.root = self.tools.root
        self.spec = {"kind": "simulated", "root_dir": str(self.root)}

    def names(self) -> list[str]:
        return [s["name"] for s in TOOL_SPECS]

    def get(self, name: str) -> dict[str, Any] | None:
        return _SPECS.get(name)

    def coerce_arguments(self, tool: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        return normalize_arguments(tool, dict(arguments or {}))

    def missing_message(self, name: str) -> str:
        return f"Tool '{name}' is not part of the simulated tool set."

    def facts(self) -> list[str]:
        return [
            "SIMULATED environment: deterministic virtual files, inbox, web pages and SQL results; "
            "nothing here touches the real network or real side-effect systems."
        ]

    def call(self, tool: str, arguments: dict[str, Any] | None) -> ToolResult:
        if tool not in _SPECS:
            raise ToolError(self.missing_message(tool), code="unknown_tool")
        try:
            output = self.tools.call(tool, arguments or {})
        except Exception as exc:
            raise ToolError(f"simulated tool '{tool}' failed: {type(exc).__name__}: {exc}", code="tool_error") from exc
        effect = _EFFECTS.get(tool, f"simulated {tool} executed in the virtual system")
        return ToolResult(
            output=output,
            backend="simulated",
            summary=f"Simulated: {effect}.",
            details={"simulated": True},
        )
