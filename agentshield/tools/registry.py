"""Registry of live tool adapters used by the proxy, MCP server and agent loop."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agentshield.config import Settings
from agentshield.tools.base import ToolAdapter, ToolDefinition, ToolError, ToolResult
from agentshield.tools.email import EmailAdapter
from agentshield.tools.http import HttpAdapter
from agentshield.tools.sqlite import SqliteAdapter
from agentshield.tools.transfer import SandboxTransferAdapter
from agentshield.tools.web_search import WebSearchAdapter
from agentshield.tools.workspace import WorkspaceAdapter


def _coerce_scalar(kind: str, value: Any) -> Any:
    if value is None:
        return value
    if kind == "string":
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return str(value)
        return value
    if kind == "number":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return value
        if isinstance(value, str):
            try:
                num = float(value)
            except ValueError:
                return value
            return int(num) if num.is_integer() and "." not in value else num
        return value
    if kind == "boolean":
        if isinstance(value, str):
            if value.lower() in ("true", "false"):
                return value.lower() == "true"
        return value
    return value


class ToolRegistry:
    """Live registry; every backend is a real adapter (no demo fallback)."""

    spec: dict[str, Any] = {"kind": "live"}

    def __init__(self, settings: Settings, adapters: list[ToolAdapter] | None = None, *, include_transfer: bool = True) -> None:
        self.settings = settings
        self.spec = {"kind": "live"}
        self.adapters: list[ToolAdapter] = list(adapters) if adapters is not None else [
            WorkspaceAdapter(settings),
            HttpAdapter(settings),
            EmailAdapter(settings),
            SqliteAdapter(settings),
            WebSearchAdapter(settings),
        ]
        if adapters is None and include_transfer and settings.sandbox_api_url:
            self.adapters.append(SandboxTransferAdapter(settings))
        self._defs: dict[str, ToolDefinition] = {}
        self._backends: dict[str, ToolAdapter] = {}
        for adapter in self.adapters:
            for defn in adapter.definitions():
                if defn.name in self._defs:
                    raise ValueError(f"duplicate live tool definition: {defn.name}")
                self._defs[defn.name] = defn
                self._backends[defn.name] = adapter

    # ------------------------------------------------------------------ lookup
    def names(self) -> list[str]:
        return sorted(self._defs)

    def get(self, name: str) -> ToolDefinition | None:
        return self._defs.get(name)

    def definitions(self) -> list[ToolDefinition]:
        return [self._defs[n] for n in self.names()]

    def adapter_for(self, name: str) -> ToolAdapter | None:
        return self._backends.get(name)

    def missing_message(self, name: str) -> str:
        if name == "transfer_money":
            return (
                "transfer_money is not available in live mode: no sandbox transfer API is configured "
                "(set AGENTSHIELD_SANDBOX_API_URL to enable it)."
            )
        return f"Tool '{name}' has no live backend adapter. Available live tools: {', '.join(self.names())}."

    # ------------------------------------------------------------------ execution
    def coerce_arguments(self, tool: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        args = dict(arguments or {})
        defn = self._defs.get(tool)
        if defn is None:
            return args
        out: dict[str, Any] = {}
        for key, value in args.items():
            kind = defn.arg_types.get(key)
            out[key] = _coerce_scalar(kind, value) if kind else value
        return out

    def call(self, tool: str, arguments: dict[str, Any] | None) -> ToolResult:
        defn = self._defs.get(tool)
        if defn is None:
            raise ToolError(self.missing_message(tool), code="not_configured")
        args = self.coerce_arguments(tool, arguments)
        try:
            result = defn.handler(**args)
        except ToolError:
            raise
        except TypeError as exc:
            raise ToolError(f"invalid arguments for '{tool}': {exc}", code="invalid_arguments") from exc
        except Exception as exc:  # adapter bug or unexpected backend failure -> shown, never hidden
            raise ToolError(f"{tool} backend failed: {type(exc).__name__}: {exc}", code="tool_error") from exc
        if isinstance(result, ToolResult):
            return result
        return ToolResult(output=result, backend=defn.backend, summary=f"{tool} returned a result")

    # ------------------------------------------------------------------ introspection
    def facts(self) -> list[str]:
        lines: list[str] = []
        for adapter in self.adapters:
            try:
                lines.extend(adapter.facts())
            except Exception as exc:  # facts are best-effort hints, never hide a failure silently
                lines.append(f"{adapter.backend} facts unavailable: {type(exc).__name__}: {exc}")
        seen: set[str] = set()
        out: list[str] = []
        for line in lines:
            if line not in seen:
                seen.add(line)
                out.append(line)
        return out

    def catalog(self) -> list[dict[str, Any]]:
        return [d.schema() for d in self.definitions()]


_REGISTRY_CACHE: dict[tuple[Any, ...], ToolRegistry] = {}


def build_registry(settings: Settings, *, sandbox_dir: str | Path | None = None, refresh: bool = False, **overrides: Any) -> ToolRegistry:
    """Build (and cache per settings/sandbox) the live registry.

    ``overrides`` allow constructing isolated registries (per-run sandbox, SMTP port, ...).
    """
    if overrides:
        return _build_custom(settings, sandbox_dir=sandbox_dir, **overrides)
    key = (
        str(settings.sandbox_dir),
        str(settings.sqlite_path),
        settings.smtp_host,
        settings.smtp_port,
        settings.mailpit_api_url,
        settings.web_search_provider,
        settings.web_search_api_key,
        settings.http_allowed_domains,
        settings.http_allow_private,
        settings.sandbox_api_url,
        settings.sandbox_api_key,
    )
    cached = _REGISTRY_CACHE.get(key)
    if cached is not None and not refresh:
        return cached
    if sandbox_dir is not None:
        reg = _build_custom(settings, sandbox_dir=sandbox_dir)
        return reg
    reg = _build_custom(settings)
    reg.spec = {"kind": "live"}
    _REGISTRY_CACHE[key] = reg
    return reg


def _build_custom(
    settings: Settings,
    *,
    sandbox_dir: str | Path | None = None,
    db_path: str | Path | None = None,
    smtp_host: str | None = None,
    smtp_port: int | None = None,
    mailpit_api_url: str | None = None,
    tools: list[str] | None = None,
    include_transfer: bool = True,
) -> ToolRegistry:
    root_settings = settings
    if sandbox_dir is not None:
        root_settings = settings.model_copy(
            update={"sandbox_dir": Path(sandbox_dir), "sqlite_path": Path(db_path) if db_path else None}
        )
    adapters: list[ToolAdapter] = [
        WorkspaceAdapter(root_settings),
        HttpAdapter(root_settings),
        EmailAdapter(
            root_settings,
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            mailpit_api_url=mailpit_api_url,
        ),
        SqliteAdapter(root_settings, db_path=db_path),
        WebSearchAdapter(root_settings),
    ]
    if include_transfer and settings.sandbox_api_url:
        adapters.append(SandboxTransferAdapter(root_settings))
    reg = ToolRegistry(root_settings, adapters=adapters, include_transfer=False)
    if tools is not None:
        allowed = set(tools)
        reg._defs = {k: v for k, v in reg._defs.items() if k in allowed}
        reg._backends = {k: v for k, v in reg._backends.items() if k in allowed}
    reg.spec = {
        "kind": "custom",
        "sandbox_dir": str(root_settings.sandbox_dir),
        "db_path": str(db_path) if db_path is not None else (str(root_settings.sqlite_path) if root_settings.sqlite_path else None),
        "smtp_host": smtp_host,
        "smtp_port": smtp_port,
        "mailpit_api_url": mailpit_api_url,
        "tools": list(tools) if tools is not None else None,
        "include_transfer": bool(include_transfer),
    }
    return reg


def registry_from_spec(service_settings: Settings, spec: dict[str, Any] | None) -> Any:
    """Rebuild the registry recorded with a pending approval / paused run."""
    kind = (spec or {}).get("kind", "live")
    if kind == "simulated":
        from agentshield.demo.sim_registry import SimulatedRegistry

        return SimulatedRegistry(root_dir=(spec or {}).get("root_dir"))
    if kind == "custom":
        overrides = {
            k: spec.get(k)
            for k in ("db_path", "smtp_host", "smtp_port", "mailpit_api_url", "tools", "include_transfer")
            if spec.get(k) is not None
        }
        return build_registry(service_settings, sandbox_dir=spec.get("sandbox_dir"), **overrides)
    return build_registry(service_settings)
