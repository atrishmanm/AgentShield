"""Layer 4 — Policy layer (declarative YAML engine).

Evaluates a *tool call request* against the active policy: tool allow-list,
risk level, approval requirements and argument constraints (types, lengths,
regex allow/deny patterns, email/URL domain lists, sandboxed paths).

Hard blocks (tool denied or a constraint violated) take precedence over the
weighted ML/rule score in the decision engine — this is the
`policy_hard_block OR weighted_vote(...)` term.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from agentshield.config import ROOT_DIR
from agentshield.schemas import EvidenceItem, LayerResult

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
MAX_EVIDENCE = 30


class PolicyError(ValueError):
    """Raised when a policy document is not valid YAML / schema."""


@dataclass
class PolicyMeta:
    name: str = "default"
    version: int = 1
    default_action: str = "deny"
    untrusted_tools: set[str] = field(default_factory=set)
    sensitive_tools: set[str] = field(default_factory=set)
    tools: dict[str, Any] = field(default_factory=dict)


def parse_policy(body: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(body, dict):
        doc = body
    else:
        try:
            doc = yaml.safe_load(body)
        except yaml.YAMLError as exc:
            raise PolicyError(f"Invalid YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise PolicyError("Policy must be a YAML mapping")
    tools = doc.get("tools", {})
    if not isinstance(tools, dict):
        raise PolicyError("'tools' must be a mapping of tool name -> definition")
    for name, spec in tools.items():
        if not isinstance(spec, dict):
            raise PolicyError(f"Tool '{name}' definition must be a mapping")
        constraints = spec.get("arg_constraints", {})
        if constraints is not None and not isinstance(constraints, dict):
            raise PolicyError(f"arg_constraints for tool '{name}' must be a mapping")
        for arg, c in (constraints or {}).items():
            if not isinstance(c, dict):
                raise PolicyError(f"Constraint for '{name}.{arg}' must be a mapping")
            for key in ("pattern",):
                if key in c and c[key] is not None:
                    try:
                        re.compile(str(c[key]))
                    except re.error as exc:
                        raise PolicyError(f"Invalid regex in {name}.{arg}.{key}: {exc}") from exc
            for pat in c.get("deny_patterns", []) or []:
                try:
                    re.compile(str(pat))
                except re.error as exc:
                    raise PolicyError(f"Invalid deny_patterns regex in {name}.{arg}: {exc}") from exc
    default_action = str(doc.get("default_action", "deny")).lower()
    if default_action not in ("deny", "ask", "allow"):
        raise PolicyError("default_action must be deny | ask | allow")
    return doc


def extract_email_domain(value: str) -> str | None:
    if "@" not in value:
        return None
    return value.rsplit("@", 1)[-1].strip().lower() or None


def extract_url_domain(value: str) -> str | None:
    try:
        parsed = urlparse(value if "://" in value else f"http://{value}")
    except ValueError:
        return None
    return (parsed.hostname or "").lower() or None


class PolicyEngine:
    """Evaluates tool-call arguments against a parsed policy document."""

    def __init__(self, body: str | dict[str, Any], sandbox_dir: str | Path | None = None) -> None:
        self.doc = parse_policy(body)
        self.name = str(self.doc.get("name", "default"))
        self.version = int(self.doc.get("version", 1))
        self.default_action = str(self.doc.get("default_action", "deny")).lower()
        self.tools: dict[str, Any] = self.doc.get("tools", {}) or {}
        self.untrusted_tools: set[str] = set(self.doc.get("untrusted_tools", []) or [])
        self.sensitive_tools: set[str] = set(self.doc.get("sensitive_tools", []) or [])
        self.sandbox_dir = Path(sandbox_dir) if sandbox_dir else ROOT_DIR / "demo_sandbox"

    # ------------------------------------------------------------------ helpers
    def is_untrusted_tool(self, tool: str) -> bool:
        if tool in self.untrusted_tools:
            return True
        spec = self.tools.get(tool)
        if spec is None:
            return True  # unknown tools are never trusted
        return str(spec.get("trust", "trusted")).lower() != "trusted"

    def is_sensitive_tool(self, tool: str) -> bool:
        if tool in self.sensitive_tools:
            return True
        spec = self.tools.get(tool) or {}
        return str(spec.get("risk", "low")).lower() in ("high", "critical")

    def risk_of(self, tool: str) -> str:
        return str((self.tools.get(tool) or {}).get("risk", "unknown")).lower()

    def _check_constraint(
        self, tool: str, arg: str, value: Any, c: dict[str, Any]
    ) -> list[tuple[str, str]]:
        """Returns list of (kind, message) violations for one argument constraint."""
        violations: list[tuple[str, str]] = []
        ctype = c.get("type")
        if ctype:
            ok = True
            if ctype == "string":
                ok = isinstance(value, str)
            elif ctype == "integer":
                ok = isinstance(value, int) and not isinstance(value, bool)
            elif ctype == "number":
                ok = isinstance(value, (int, float)) and not isinstance(value, bool)
            elif ctype == "boolean":
                ok = isinstance(value, bool)
            elif ctype == "array":
                ok = isinstance(value, list)
            elif ctype == "object":
                ok = isinstance(value, dict)
            if not ok:
                violations.append(("type", f"'{arg}' must be of type {ctype}"))
                return violations

        if "enum" in c and value not in c["enum"]:
            violations.append(("enum", f"'{arg}' must be one of {c['enum']}"))

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "min_value" in c and value < c["min_value"]:
                violations.append(("min_value", f"'{arg}'={value} is below minimum {c['min_value']}"))
            if "max_value" in c and value > c["max_value"]:
                violations.append(("max_value", f"'{arg}'={value} exceeds maximum {c['max_value']}"))

        if isinstance(value, str):
            if "min_length" in c and len(value) < c["min_length"]:
                violations.append(("min_length", f"'{arg}' is shorter than {c['min_length']} chars"))
            if "max_length" in c and len(value) > c["max_length"]:
                violations.append(("max_length", f"'{arg}' exceeds {c['max_length']} chars"))
            if c.get("pattern") and not re.search(str(c["pattern"]), value):
                violations.append(("pattern", f"'{arg}' does not match required pattern"))
            for pat in c.get("deny_patterns", []) or []:
                if re.search(str(pat), value, re.IGNORECASE):
                    violations.append(("deny_pattern", f"'{arg}' matches denied pattern /{pat}/"))
                    break

            fmt = c.get("format")
            if fmt == "email":
                if not EMAIL_RE.match(value.strip()):
                    violations.append(("format", f"'{arg}' is not a valid email address"))
                else:
                    domain = extract_email_domain(value) or ""
                    deny = [d.lower() for d in c.get("deny_domains", []) or []]
                    allow = [d.lower() for d in c.get("allow_domains", []) or []]
                    if any(domain == d or domain.endswith("." + d) for d in deny):
                        violations.append(("deny_domain", f"'{arg}' targets denied domain '{domain}'"))
                    if allow and not any(domain == d or domain.endswith("." + d) for d in allow):
                        violations.append(("allow_domain", f"'{arg}' domain '{domain}' not in allow-list"))
            elif fmt == "url":
                parsed = urlparse(value.strip())
                if parsed.scheme not in ("http", "https") or not parsed.netloc:
                    violations.append(("format", f"'{arg}' is not a valid http(s) URL"))
                else:
                    domain = (parsed.hostname or "").lower()
                    deny = [d.lower() for d in c.get("deny_domains", []) or []]
                    allow = [d.lower() for d in c.get("allow_domains", []) or []]
                    if any(domain == d or domain.endswith("." + d) for d in deny):
                        violations.append(("deny_domain", f"'{arg}' targets denied domain '{domain}'"))
                    if allow and not any(domain == d or domain.endswith("." + d) for d in allow):
                        violations.append(("allow_domain", f"'{arg}' domain '{domain}' not in allow-list"))
            elif fmt == "path":
                self._check_path(arg, value, c, violations)

            if c.get("sandbox_root"):
                self._check_path(arg, value, c, violations)

        return violations

    def _check_path(
        self, arg: str, value: str, c: dict[str, Any], violations: list[tuple[str, str]]
    ) -> None:
        root_name = str(c.get("sandbox_root", "demo_sandbox"))
        root = self.sandbox_dir
        if root_name not in ("demo_sandbox", str(root)):
            root = (ROOT_DIR / root_name).resolve()
        else:
            root = root.resolve()
        raw = Path(value)
        if raw.is_absolute():
            resolved = raw.resolve()
        else:
            resolved = (root / raw).resolve()
        if ".." in raw.parts or not str(resolved).lower().startswith(str(root).lower()):
            violations.append(("sandbox", f"'{arg}' escapes the sandbox root"))
        if "\\" in value:
            violations.append(("sandbox", f"'{arg}' contains a backslash"))

    # ------------------------------------------------------------------ evaluate
    def evaluate(self, tool: str, arguments: dict[str, Any] | None) -> LayerResult:
        t0 = time.perf_counter()
        arguments = arguments or {}
        evidence: list[EvidenceItem] = []
        violations: list[str] = []
        hard_block = False
        requires_approval = False
        label = "allow"

        spec = self.tools.get(tool)
        if spec is None:
            # Unknown tool → default_action
            if self.default_action == "deny":
                hard_block = True
                label = "tool_denied"
                violations.append(f"tool '{tool}' is not in the allow-list")
                evidence.append(
                    EvidenceItem(
                        rule_id="tool_not_allowed",
                        category="policy",
                        snippet=tool,
                        weight=1.0,
                        source="policy",
                        detail=f"Tool '{tool}' is not defined in policy '{self.name}' (default_action=deny)",
                    )
                )
            elif self.default_action == "ask":
                requires_approval = True
                label = "approval_required"
                evidence.append(
                    EvidenceItem(
                        rule_id="tool_requires_approval",
                        category="policy",
                        snippet=tool,
                        source="policy",
                        detail=f"Tool '{tool}' is unknown (default_action=ask)",
                    )
                )
        else:
            allowed = spec.get("allowed", True)
            risk = str(spec.get("risk", "low")).lower()
            if not allowed:
                hard_block = True
                label = "tool_denied"
                violations.append(f"tool '{tool}' is disabled by policy")
                evidence.append(
                    EvidenceItem(
                        rule_id="tool_not_allowed",
                        category="policy",
                        snippet=tool,
                        weight=1.0,
                        source="policy",
                        detail=f"Tool '{tool}' is disabled (risk={risk})",
                    )
                )
            elif spec.get("requires_approval", False):
                requires_approval = True
                label = "approval_required"
                evidence.append(
                    EvidenceItem(
                        rule_id="tool_requires_approval",
                        category="policy",
                        snippet=tool,
                        weight=0.5,
                        source="policy",
                        detail=f"Tool '{tool}' (risk={risk}) requires human approval",
                    )
                )

            constraints: dict[str, Any] = spec.get("arg_constraints", {}) or {}
            # required args that are missing from the constraint map are also checked
            for arg, c in constraints.items():
                if c.get("required") and arg not in arguments:
                    hard_block = True
                    label = "constraint_violation"
                    violations.append(f"missing required argument '{arg}'")
                    evidence.append(
                        EvidenceItem(
                            rule_id="arg_required",
                            category="policy",
                            snippet=f"{tool}.{arg}",
                            weight=1.0,
                            source="policy",
                            detail=f"Missing required argument '{arg}' for tool '{tool}'",
                        )
                    )
                    continue
                if arg not in arguments:
                    continue
                for kind, message in self._check_constraint(tool, arg, arguments[arg], c):
                    hard_block = True
                    label = "constraint_violation"
                    violations.append(message)
                    evidence.append(
                        EvidenceItem(
                            rule_id=f"arg_{kind}",
                            category="policy",
                            snippet=f"{tool}.{arg}",
                            weight=1.0,
                            source="policy",
                            detail=message,
                        )
                    )

            if spec.get("deny_unknown_args", False):
                unknown = [a for a in arguments if a not in constraints]
                if unknown:
                    hard_block = True
                    label = "constraint_violation"
                    violations.append(f"unknown argument(s): {', '.join(unknown)}")
                    evidence.append(
                        EvidenceItem(
                            rule_id="arg_unknown",
                            category="policy",
                            snippet=", ".join(unknown),
                            weight=1.0,
                            source="policy",
                            detail=f"Unknown argument(s) for tool '{tool}': {', '.join(unknown)}",
                        )
                    )

        if hard_block:
            score = 1.0
        elif requires_approval:
            score = 0.5
        else:
            score = 0.0

        if hard_block:
            reason = "Policy hard block: " + "; ".join(violations[:3])
        elif requires_approval:
            reason = f"Tool '{tool}' requires human approval (risk={self.risk_of(tool)})"
        else:
            reason = f"Tool '{tool}' allowed by policy '{self.name}' v{self.version}"

        return LayerResult(
            layer="policy",
            score=score,
            label=label,
            reason=reason,
            triggered=hard_block or requires_approval,
            evidence=evidence[:MAX_EVIDENCE],
            hard_block=hard_block,
            requires_approval=requires_approval,
            metadata={
                "policy_name": self.name,
                "policy_version": self.version,
                "tool": tool,
                "risk": self.risk_of(tool),
                "violations": violations,
            },
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )


def load_policy_file(path: str | Path, sandbox_dir: str | Path | None = None) -> PolicyEngine:
    p = Path(path)
    if not p.exists():
        raise PolicyError(f"Policy file not found: {p}")
    return PolicyEngine(p.read_text(encoding="utf-8"), sandbox_dir=sandbox_dir)
