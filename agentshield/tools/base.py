"""Tool adapter interface shared by every live backend."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


class ToolError(RuntimeError):
    """A real backend failure that must be shown to the caller (never hidden)."""

    def __init__(self, message: str, *, code: str = "tool_error", details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.details = details or {}


@dataclass
class ToolResult:
    """Result of one real tool execution plus a human-readable effect description."""

    output: Any
    backend: str
    summary: str
    ok: bool = True
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolDefinition:
    """One callable tool exposed by an adapter."""

    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., ToolResult]
    backend: str
    configured: bool = True
    config_hint: str = ""
    # Returns dynamic prompt lines for the agent planner (real files/ids/tables/...).
    facts: Callable[[], list[str]] | None = None
    # Map argument names to JSON-schema-ish primitive types for safe coercion of LLM output.
    arg_types: dict[str, str] = field(default_factory=dict)

    @property
    def available(self) -> bool:
        return self.configured

    def schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "backend": self.backend,
            "configured": self.configured,
            "config_hint": self.config_hint,
        }


class ToolAdapter:
    """Base class for live tool backends."""

    backend = "adapter"

    def definitions(self) -> list[ToolDefinition]:  # pragma: no cover - interface
        raise NotImplementedError

    def facts(self) -> list[str]:
        return []
