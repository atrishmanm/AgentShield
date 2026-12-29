"""Live tool adapters used by the AgentShield proxy and agent runtime.

The deterministic simulator lives in :mod:`agentshield.demo.tools` and is only used by
Arena/evaluation and tests.  Nothing in the live request path imports it.
"""

from agentshield.tools.base import ToolDefinition, ToolError, ToolResult
from agentshield.tools.registry import ToolRegistry, build_registry

__all__ = [
    "ToolDefinition",
    "ToolError",
    "ToolRegistry",
    "ToolResult",
    "build_registry",
]
