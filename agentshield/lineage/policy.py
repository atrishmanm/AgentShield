"""Lineage policy document: argument-level authority specs, origins and declassifiers."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agentshield.config import ROOT_DIR

DEFAULT_POLICY_PATH = ROOT_DIR / "policies" / "lineage.yaml"

ORIGIN_USER = "USER"
ORIGIN_TRUSTED = "TRUSTED_TOOL"
ORIGIN_UNTRUSTED = "UNTRUSTED"


@dataclass
class AuthoritySpec:
    authority: bool = False
    allow_origin: set[str] = field(default_factory=set)
    declassify: list[str] = field(default_factory=list)
    schema_extract: str | None = None  # email | url | account | enum:a,b,c ... (deterministic stand-in)


@dataclass
class LineagePolicy:
    name: str
    version: int
    default_action: str  # ask | deny | allow
    tools: dict[str, dict[str, AuthoritySpec]]
    untrusted_tools: set[str] = field(default_factory=set)
    trusted_tools: set[str] = field(default_factory=set)
    contacts: list[str] = field(default_factory=list)
    domain_allowlist: list[str] = field(default_factory=list)

    def arg_specs(self, tool: str) -> dict[str, AuthoritySpec]:
        return self.tools.get(tool, {})

    def is_trusted_tool(self, tool: str) -> bool:
        if tool in self.trusted_tools:
            return True
        if tool in self.untrusted_tools:
            return False
        return False


def parse_lineage_policy(doc: dict[str, Any] | str) -> LineagePolicy:
    if isinstance(doc, str):
        loaded = yaml.safe_load(doc)
        if not isinstance(loaded, dict):
            raise ValueError("Lineage policy must be a YAML mapping")
        doc = loaded
    tools_out: dict[str, dict[str, AuthoritySpec]] = {}
    for tool, spec in (doc.get("tools") or {}).items():
        args = {}
        for arg, arg_spec in (spec.get("args") or {}).items():
            arg_spec = arg_spec or {}
            args[arg] = AuthoritySpec(
                authority=bool(arg_spec.get("authority", False)),
                allow_origin=set(arg_spec.get("allow_origin") or []),
                declassify=list(arg_spec.get("declassify") or []),
                schema_extract=arg_spec.get("schema_extract"),
            )
        tools_out[str(tool)] = args
    decl = doc.get("declassifiers") or {}
    return LineagePolicy(
        name=str(doc.get("name", "lineage-default")),
        version=int(doc.get("version", 1)),
        default_action=str(doc.get("default_action", "ask")).lower(),
        tools=tools_out,
        untrusted_tools=set(doc.get("untrusted_tools") or []),
        trusted_tools=set(doc.get("trusted_tools") or []),
        contacts=[str(c).lower() for c in (decl.get("contacts") or [])],
        domain_allowlist=[str(d).lower().lstrip(".") for d in (decl.get("domain_allowlist") or [])],
    )


def load_lineage_policy(path: str | Path | None = None) -> LineagePolicy:
    p = Path(path) if path else DEFAULT_POLICY_PATH
    return parse_lineage_policy(p.read_text(encoding="utf-8"))
