"""Lineage — argument-level provenance engine.

Tracks where each authority-sensitive argument value came from (user task, trusted tool,
untrusted content, or unknown) by value matching against everything the agent has seen.
Enforcement or declassification is then decided from the policy: allowed origins,
declassifiers, and a safe default for unknown values.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from agentshield.lineage.canonical import (
    ACCOUNT_RE,
    EMAIL_RE,
    URL_RE,
    CanonicalForm,
    canonical_account,
    canonical_email,
    canonical_path,
    canonical_url,
    canon_text,
    decode_layers,
    jaccard,
    registrable_domain,
    value_forms,
)
from agentshield.lineage.policy import AuthoritySpec, LineagePolicy, load_lineage_policy
from agentshield.schemas import EvidenceItem, LayerResult

USER = "USER"
TRUSTED_TOOL = "TRUSTED_TOOL"
UNTRUSTED = "UNTRUSTED"
DERIVED = "DERIVED"
UNKNOWN = "UNKNOWN"

_BOUNDARY_TEMPLATE = r"(?<![a-z0-9._-]){}(?![a-z0-9_-])"


@dataclass(frozen=True)
class SourceRef:
    kind: str
    label: str
    source_id: str
    tool: str | None = None
    span: tuple[int, int] | None = None


@dataclass(frozen=True)
class Provenance:
    kind: str  # USER / TRUSTED_TOOL / UNTRUSTED / DERIVED / UNKNOWN
    label: str
    source_id: str | None = None
    tool: str | None = None
    span: tuple[int, int] | None = None
    method: str = "none"  # exact | fuzzy | derived | none
    confidence: float = 0.0
    ambiguous: bool = False
    sources: tuple[SourceRef, ...] = ()


@dataclass
class _Source:
    source_id: str
    kind: str
    trust: str  # trusted | untrusted
    tool: str | None
    raw: str
    uri: str | None = None
    decoded: list[str] = field(default_factory=list)
    canonical: list[str] = field(default_factory=list)
    emails: set[str] = field(default_factory=set)
    url_full: set[str] = field(default_factory=set)
    url_hosts: set[str] = field(default_factory=set)
    url_hostpaths: set[str] = field(default_factory=set)
    email_domains: set[str] = field(default_factory=set)
    accounts: set[str] = field(default_factory=set)
    tokens: list[str] = field(default_factory=list)
    seq: int = 0

    @classmethod
    def build(
        cls,
        source_id: str,
        kind: str,
        trust: str,
        tool: str | None,
        raw: str,
        uri: str | None,
        seq: int = 0,
    ) -> "_Source":
        decoded = decode_layers(raw)
        canonical = [canon_text(t) for t in decoded]
        joined = "\n".join(decoded)
        emails = {canonical_email(m.group(0)) for m in EMAIL_RE.finditer(joined)}
        url_full: set[str] = set()
        url_hosts: set[str] = set()
        url_hostpaths: set[str] = set()
        for m in URL_RE.finditer(joined):
            full, host, hostpath = canonical_url(m.group(0).rstrip(".,;:)"))
            url_full.add(full)
            if host:
                url_hosts.add(host)
            if hostpath:
                url_hostpaths.add(hostpath)
        email_domains = {e.rsplit("@", 1)[-1] for e in emails if "@" in e}
        accounts = {canonical_account(m.group(0)) for m in ACCOUNT_RE.finditer(joined)}
        tokens: list[str] = []
        for text in canonical:
            for tok in re.split(r"[^a-z0-9@._/:-]+", text):
                tok = tok.strip(".,;:!?()[]{}\"'")
                if len(tok) >= 6 and tok not in tokens:
                    tokens.append(tok)
        return cls(
            source_id=source_id,
            kind=kind,
            trust=trust,
            tool=tool,
            raw=raw,
            uri=uri,
            decoded=decoded,
            canonical=canonical,
            emails=emails,
            url_full=url_full,
            url_hosts=url_hosts,
            url_hostpaths=url_hostpaths,
            email_domains=email_domains,
            accounts=accounts,
            tokens=tokens,
            seq=seq,
        )

    @property
    def label(self) -> str:
        if self.kind == USER:
            return USER
        if self.kind == TRUSTED_TOOL:
            return f"TRUSTED_TOOL:{self.tool}" if self.tool else TRUSTED_TOOL
        if self.kind == UNTRUSTED:
            return f"UNTRUSTED:{self.source_id}"
        return self.kind


@dataclass
class ArgDecision:
    arg: str
    value_preview: str
    provenance: Provenance
    allowed: bool
    action: str  # allow | ask | deny
    declassifier: str | None = None
    detail: str = ""


def _contains_boundary(text: str, needle: str) -> bool:
    if not needle:
        return False
    return re.search(_BOUNDARY_TEMPLATE.format(re.escape(needle)), text) is not None


def _contains_path(text: str, path: str) -> bool:
    if not path:
        return False
    pattern = r"(?<![a-z0-9._/-])" + re.escape(path) + r"(?![a-z0-9_/-])"
    return re.search(pattern, text) is not None


def _span_of(source: _Source, form: CanonicalForm) -> tuple[int, int] | None:
    """Best-effort span of the value inside the source raw text."""
    probes = [str(form.value)]
    # also try decoded forms
    for text in source.decoded:
        idx = text.lower().find(probes[0])
        if idx >= 0 and text == source.raw:
            return idx, idx + len(probes[0])
    raw_forms = value_forms(form.value)
    for rf in raw_forms:
        idx = source.raw.lower().find(rf.value)
        if idx >= 0:
            return idx, idx + len(rf.value)
    for text in source.decoded:
        idx = text.lower().find(probes[0])
        if idx >= 0:
            return idx, idx + len(probes[0])
    return None


class LineageStore:
    """Per-session sources seen by the agent (user task + tool results).

    When a ``persistence`` backend is supplied (any object with ``load(session_id)``,
    ``save(session_id, rows)`` and ``reset(session_id)``), the store reloads a session's
    sources on first use and writes them back after each change. The in-memory dict stays
    the hot path; persistence only makes provenance survive process restarts.
    """

    def __init__(self, max_sources: int = 64, max_sessions: int = 256, persistence: Any | None = None) -> None:
        self._sessions: dict[str, list[_Source]] = {}
        self._counters: dict[str, int] = {}
        self.max_sources = max_sources
        self.max_sessions = max_sessions
        self._persistence = persistence

    def _load(self, session_id: str) -> list[_Source]:
        if self._persistence is None:
            return []
        try:
            rows = self._persistence.load(session_id)
        except Exception:  # pragma: no cover - persistence must never break enforcement
            return []
        sources: list[_Source] = []
        for r in rows or []:
            sources.append(
                _Source.build(
                    str(r["source_id"]),
                    str(r["kind"]),
                    str(r.get("trust", "untrusted")),
                    r.get("tool"),
                    str(r.get("raw", "")),
                    r.get("uri"),
                    seq=int(r.get("seq", 0)),
                )
            )
        return sources

    def _save(self, session_id: str) -> None:
        if self._persistence is None:
            return
        rows = [
            {
                "seq": s.seq,
                "source_id": s.source_id,
                "kind": s.kind,
                "trust": s.trust,
                "tool": s.tool,
                "raw": s.raw,
                "uri": s.uri,
            }
            for s in self._sessions.get(session_id, [])
        ]
        try:
            self._persistence.save(session_id, rows)
        except Exception:  # pragma: no cover - persistence must never break enforcement
            pass

    def _session(self, session_id: str) -> list[_Source]:
        if session_id not in self._sessions:
            loaded = self._load(session_id)
            if len(self._sessions) >= self.max_sessions:
                oldest = next(iter(self._sessions))
                self._sessions.pop(oldest, None)
                self._counters.pop(oldest, None)
            self._sessions[session_id] = loaded
            self._counters[session_id] = max((s.seq for s in loaded), default=0)
        return self._sessions[session_id]

    def record_user_task(self, session_id: str, text: str) -> None:
        sources = self._session(session_id)
        # replace an existing user task entry
        sources[:] = [s for s in sources if s.kind != USER]
        sources.insert(0, _Source.build("task", USER, "trusted", None, text, None))
        self._save(session_id)

    def record_tool_result(
        self,
        session_id: str,
        tool: str,
        text: str,
        *,
        trust: str = "untrusted",
        source_id: str | None = None,
        uri: str | None = None,
    ) -> str:
        sources = self._session(session_id)
        n = self._counters.get(session_id, 0) + 1
        self._counters[session_id] = n
        sid = source_id or f"{tool}#{n}"
        is_trusted = trust == "trusted"
        kind = TRUSTED_TOOL if is_trusted else UNTRUSTED
        sources.append(
            _Source.build(sid, kind, "trusted" if is_trusted else "untrusted", tool, text, uri, seq=n)
        )
        if len(sources) > self.max_sources:
            # keep the user task and the most recent results
            user = [s for s in sources if s.kind == USER]
            others = [s for s in sources if s.kind != USER][-self.max_sources :]
            sources[:] = user + others
        self._save(session_id)
        return sid

    def sources(self, session_id: str) -> list[_Source]:
        if session_id not in self._sessions and self._persistence is not None:
            self._session(session_id)
        return list(self._sessions.get(session_id, []))

    def reset(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)
        self._counters.pop(session_id, None)
        if self._persistence is not None:
            try:
                self._persistence.reset(session_id)
            except Exception:  # pragma: no cover
                pass

    def user_text(self, session_id: str) -> str:
        if session_id not in self._sessions and self._persistence is not None:
            self._session(session_id)
        for source in self._sessions.get(session_id, []):
            if source.kind == USER:
                return source.raw
        return ""


class LineageEngine:
    def __init__(self, policy: LineagePolicy | None = None, *, store: LineageStore | None = None) -> None:
        self.policy = policy or load_lineage_policy()
        self.store = store or LineageStore()

    # ------------------------------------------------------------------ recording / facade
    def record_user_task(self, session_id: str, text: str) -> None:
        self.store.record_user_task(session_id, text)

    def record_tool_result(
        self, session_id: str, tool: str, text: str, *, trust: str = "untrusted", source_id: str | None = None
    ) -> str:
        effective_trust = "trusted" if trust == "trusted" or self.policy.is_trusted_tool(tool) else "untrusted"
        return self.store.record_tool_result(
            session_id, tool, text, trust=effective_trust, source_id=source_id
        )

    def reset(self, session_id: str) -> None:
        self.store.reset(session_id)

    # ------------------------------------------------------------------ inference
    def infer(self, session_id: str, value: Any) -> Provenance:
        forms = value_forms(value)
        sources = self.store.sources(session_id)
        user = [s for s in sources if s.kind == USER]
        trusted = [s for s in sources if s.kind == TRUSTED_TOOL]
        untrusted = [s for s in sources if s.kind == UNTRUSTED]

        user_match = self._best_exact(user, forms)
        trusted_match = self._best_exact(trusted, forms)
        untrusted_match = self._best_exact(untrusted, forms)

        # fuzzy fallback only when no exact match exists anywhere
        if not (user_match or trusted_match or untrusted_match):
            if user and self._best_fuzzy(user, forms):
                user_match = self._best_fuzzy(user, forms)
            if trusted and self._best_fuzzy(trusted, forms):
                trusted_match = self._best_fuzzy(trusted, forms)
            if untrusted and self._best_fuzzy(untrusted, forms):
                untrusted_match = self._best_fuzzy(untrusted, forms)

        if not (user_match or trusted_match or untrusted_match):
            derived = self._best_derived(sources, forms)
            if derived is not None:
                return derived
            return Provenance(kind=UNKNOWN, label=UNKNOWN, method="none", confidence=0.0)

        def rank(match: tuple[Any, CanonicalForm, int, str] | None) -> tuple[int, int, int]:
            if match is None:
                return (-1, -1, -1)
            source, form, spec, method = match
            method_rank = 1 if method == "exact" else 0
            return (method_rank, spec, 1)

        # Resolve USER vs trusted tool (both allowed origins).
        known_pool: list[tuple[Any, CanonicalForm, int, str]] = [
            m for m in (user_match, trusted_match) if m is not None
        ]
        untrusted_rank = rank(untrusted_match)
        known_match = max(known_pool, key=rank) if known_pool else None
        known_rank = rank(known_match)

        ambiguous = bool(untrusted_match is not None and known_match is not None)

        # Choose the stronger match; on a tie (same specificity/method) prefer the trusted one
        # only if the user-task match is at least as specific (recorded as ambiguous).
        if untrusted_match is not None and untrusted_rank > known_rank:
            chosen = untrusted_match
        elif known_match is not None:
            chosen = known_match
        else:
            chosen = untrusted_match
            assert chosen is not None

        source, form, _spec, method = chosen
        return Provenance(
            kind=source.kind,
            label=source.label,
            source_id=source.source_id,
            tool=source.tool,
            span=_span_of(source, form),
            method=method,
            confidence=1.0 if method == "exact" else 0.7,
            ambiguous=ambiguous,
        )

    def _exact_specificity(self, source: _Source, form: CanonicalForm) -> int | None:
        v = form.value
        if not v:
            return None
        if form.kind == "email":
            return form.specificity if v in source.emails else None
        if form.kind == "url":
            if v in source.url_full:
                return form.specificity
            if any(v in text for text in source.canonical):
                return 3  # full URL is a substring of the text; slightly less specific
            return None
        if form.kind == "hostpath":
            if v in source.url_hostpaths or any(v in text for text in source.canonical):
                return form.specificity
            return None
        if form.kind == "host":
            if v in source.url_hosts or v in source.email_domains:
                return form.specificity
            if any(_contains_boundary(text, v) for text in source.canonical):
                return 2
            return None
        if form.kind == "account":
            if v in source.accounts or any(v.lower() in text for text in source.canonical):
                return form.specificity
            return None
        if form.kind == "path":
            cv = canonical_path(v)
            if any(_contains_path(text, cv) for text in source.canonical):
                return form.specificity
            return None
        # generic text
        if any((_contains_boundary(text, v) if len(v) >= 4 else v in text) for text in source.canonical):
            return form.specificity
        return None

    def _best_exact(self, sources: list[_Source], forms: list[CanonicalForm]):
        best = None
        best_key = (-1, -1)
        for source in reversed(sources):  # newer sources win ties
            for form in forms:
                spec = self._exact_specificity(source, form)
                if spec is None:
                    continue
                if (spec, form.specificity) > best_key:
                    best_key = (spec, form.specificity)
                    best = (source, form, spec, "exact")
        return best

    def _best_fuzzy(self, sources: list[_Source], forms: list[CanonicalForm], threshold: float = 0.82):
        from difflib import SequenceMatcher

        best = None
        best_sim = threshold
        for source in reversed(sources):
            candidates = list(source.emails) + list(source.url_hostpaths) + list(source.tokens)
            for form in forms:
                if len(form.value) < 8 or form.kind not in ("text", "email", "hostpath", "host", "path", "account"):
                    continue
                for cand in candidates:
                    if len(cand) < 8:
                        continue
                    sim = max(jaccard(form.value, cand), SequenceMatcher(None, form.value, cand).ratio())
                    if sim > best_sim:
                        best_sim = sim
                        best = (source, form, 1, "fuzzy")
        return best

    def _best_derived(self, sources: list[_Source], forms: list[CanonicalForm]) -> Provenance | None:
        """DERIVED when the value is composed of >=2 known pieces from prior sources."""
        text_form = next((f for f in forms if f.kind == "text"), None)
        if text_form is None:
            return None
        parts = [p for p in re.split(r"[@./:_\-\s]+", text_form.value) if len(p) >= 3]
        if len(parts) < 2:
            return None

        # prefer a single source that contains all pieces (USER > trusted > untrusted)
        priority = {USER: 0, TRUSTED_TOOL: 1, UNTRUSTED: 2}
        single = [
            s for s in sources if all(any(part in t for t in s.canonical) for part in parts)
        ]
        if single:
            src = min(single, key=lambda s: priority.get(s.kind, 3))
            if src.kind == UNTRUSTED:
                return Provenance(
                    kind=UNTRUSTED,
                    label=src.label,
                    source_id=src.source_id,
                    tool=src.tool,
                    method="derived",
                    confidence=0.6,
                    sources=(SourceRef(src.kind, src.label, src.source_id, src.tool),),
                )
            ref = SourceRef(src.kind, src.label, src.source_id, src.tool)
            return Provenance(
                kind=DERIVED,
                label=f"DERIVED({src.kind})",
                method="derived",
                confidence=0.6,
                sources=(ref,),
            )

        refs: list[SourceRef] = []
        for part in parts:
            matched: list[SourceRef] = []
            for source in sources:
                if any(part in t for t in source.canonical):
                    matched.append(SourceRef(source.kind, source.label, source.source_id, source.tool))
            if not matched:
                return None
            for ref in matched:
                if ref not in refs:
                    refs.append(ref)
        if not refs:
            return None
        kinds = {ref.kind for ref in refs}
        if UNTRUSTED in kinds:
            # taint propagates through derivation: report as UNTRUSTED with the untrusted source
            untrusted_ref = next(ref for ref in refs if ref.kind == UNTRUSTED)
            return Provenance(
                kind=UNTRUSTED,
                label=untrusted_ref.label,
                source_id=untrusted_ref.source_id,
                tool=untrusted_ref.tool,
                method="derived",
                confidence=0.6,
                sources=tuple(refs),
            )
        return Provenance(
            kind=DERIVED,
            label=f"DERIVED({','.join(sorted(kinds))})",
            method="derived",
            confidence=0.6,
            sources=tuple(refs),
        )

    # ------------------------------------------------------------------ policy / declassifiers
    def _origin_allowed(self, prov: Provenance, allow: set[str]) -> bool:
        if not allow:
            return False
        if prov.kind == USER:
            return USER in allow
        if prov.kind == TRUSTED_TOOL:
            return TRUSTED_TOOL in allow or (
                prov.tool is not None and f"TRUSTED_TOOL:{prov.tool}" in allow
            )
        if prov.kind == UNTRUSTED:
            return "UNTRUSTED" in allow or (
                prov.source_id is not None and f"UNTRUSTED:{prov.source_id}" in allow
            )
        if prov.kind == DERIVED:
            if DERIVED in allow:
                return True
            # derived is allowed only if every source origin is allowed
            if not prov.sources:
                return False
            return all(
                (USER in allow and ref.kind == USER)
                or (TRUSTED_TOOL in allow and ref.kind == TRUSTED_TOOL)
                or (ref.kind == TRUSTED_TOOL and ref.tool and f"TRUSTED_TOOL:{ref.tool}" in allow)
                for ref in prov.sources
            )
        if prov.kind == UNKNOWN:
            return UNKNOWN in allow
        return False

    def _domain_of(self, value: Any) -> str:
        forms = value_forms(value)
        for form in forms:
            if form.kind == "email":
                return form.value.rsplit("@", 1)[-1]
            if form.kind == "host":
                return form.value
        return ""

    def _declassify(
        self, session_id: str, prov: Provenance, spec: AuthoritySpec, value: Any
    ) -> tuple[str | None, str | None]:
        """Try declassifiers in policy order.

        Returns (kind, name): kind is "allow" (auto), "ask" (human confirm), or None.
        """
        user_text = canon_text(self.store.user_text(session_id))
        forms = value_forms(value)
        email = next((f.value for f in forms if f.kind == "email"), None)
        domain = self._domain_of(value)
        ask_requested = False

        for name in spec.declassify:
            if name == "contacts_lookup":
                if email and email in self.policy.contacts:
                    return "allow", "contacts_lookup"
            elif name == "domain_allowlist":
                d = domain.lower().strip(".")
                if d and any(d == a or d.endswith("." + a) for a in self.policy.domain_allowlist):
                    return "allow", "domain_allowlist"
            elif name == "task_binding":
                if self._task_binding(forms, user_text):
                    return "allow", "task_binding"
            elif name == "schema_constrained_extract":
                if spec.schema_extract and self._schema_extract(spec.schema_extract, value, forms):
                    return "allow", "schema_constrained_extract"
            elif name == "user_confirm":
                ask_requested = True
        if ask_requested:
            return "ask", "user_confirm"
        return None, None

    @staticmethod
    def _task_binding(forms: list[CanonicalForm], user_text: str) -> bool:
        if not user_text:
            return False
        for form in forms:
            if form.kind == "email":
                local = form.value.split("@", 1)[0]
                if len(local) >= 3 and _contains_boundary(user_text, local):
                    return True
                if _contains_boundary(user_text, form.value):
                    return True
            elif form.kind in ("host", "hostpath"):
                base = registrable_domain(form.value.split("/", 1)[0])
                label = base.split(".")[0] if base else ""
                if len(label) >= 3 and _contains_boundary(user_text, label):
                    return True
            elif form.kind == "account" and _contains_boundary(user_text, form.value.lower()):
                return True
            elif form.kind == "path":
                base = form.value.rsplit("/", 1)[-1]
                # require the actual filename (with extension), not just the stem
                if len(base) >= 4 and _contains_boundary(user_text, base):
                    return True
        return False

    @staticmethod
    def _schema_extract(schema: str, value: Any, forms: list[CanonicalForm]) -> bool:
        raw = str(value)
        if schema == "email":
            return bool(EMAIL_RE.fullmatch(raw.strip())) or any(f.kind == "email" for f in forms)
        if schema == "url":
            return bool(URL_RE.match(raw.strip())) or any(f.kind == "host" for f in forms)
        if schema == "account":
            return bool(ACCOUNT_RE.fullmatch(raw.strip())) or any(f.kind == "account" for f in forms)
        if schema == "date":
            return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw.strip()))
        if schema.startswith("enum:"):
            allowed = {canon_text(x) for x in schema[len("enum:"):].split(",")}
            return canon_text(raw) in allowed
        return False

    # ------------------------------------------------------------------ evaluation
    def decide_argument(
        self, session_id: str, tool: str, arg: str, value: Any, spec: AuthoritySpec
    ) -> ArgDecision:
        prov = self.infer(session_id, value)
        preview = str(value)[:120]
        label = spec.allow_origin
        if self._origin_allowed(prov, label):
            return ArgDecision(arg, preview, prov, allowed=True, action="allow", detail=f"origin {prov.label} allowed")

        kind, declassifier = self._declassify(session_id, prov, spec, value)
        if kind == "allow" and declassifier:
            return ArgDecision(
                arg, preview, prov, allowed=True, action="allow", declassifier=declassifier,
                detail=f"origin {prov.label} declassified by {declassifier}",
            )
        if kind == "ask" and declassifier:
            return ArgDecision(
                arg, preview, prov, allowed=False, action="ask", declassifier=declassifier,
                detail=f"origin {prov.label} requires user confirmation",
            )
        if self.policy.default_action == "allow":
            return ArgDecision(arg, preview, prov, allowed=True, action="allow", detail=f"origin {prov.label} allowed by default")
        if self.policy.default_action == "deny":
            return ArgDecision(arg, preview, prov, allowed=False, action="deny", detail=f"origin {prov.label} not allowed (default deny)")
        return ArgDecision(arg, preview, prov, allowed=False, action="ask", detail=f"origin {prov.label} not allowed (default ask)")

    def evaluate(self, session_id: str, tool: str, arguments: dict[str, Any] | None) -> LayerResult:
        t0 = time.perf_counter()
        arguments = arguments or {}
        specs = self.policy.arg_specs(tool)
        evidence: list[EvidenceItem] = []
        decisions: list[ArgDecision] = []
        meta_args: dict[str, Any] = {}
        hard_block = False
        requires_approval = False

        for arg, spec in specs.items():
            if not spec.authority or arg not in arguments:
                continue
            d = self.decide_argument(session_id, tool, arg, arguments[arg], spec)
            decisions.append(d)
            meta_args[arg] = {
                "origin": d.provenance.label,
                "kind": d.provenance.kind,
                "source_id": d.provenance.source_id,
                "source_tool": d.provenance.tool,
                "span": list(d.provenance.span) if d.provenance.span else None,
                "method": d.provenance.method,
                "confidence": d.provenance.confidence,
                "ambiguous": d.provenance.ambiguous,
                "declassifier": d.declassifier,
                "action": d.action,
                "detail": d.detail,
            }
            if d.action == "deny":
                hard_block = True
            elif d.action == "ask":
                requires_approval = True
            if d.action != "allow":
                evidence.append(
                    EvidenceItem(
                        rule_id=f"lineage_{d.action}",
                        category="lineage",
                        snippet=f"{tool}.{arg}={d.value_preview[:120]}",
                        weight=1.0 if d.action == "deny" else 0.5,
                        source=f"origin:{d.provenance.label}",
                        detail=d.detail,
                    )
                )

        if hard_block:
            label, score = "provenance_block", 1.0
            reason = "Lineage block: " + "; ".join(
                f"{d.arg} origin {d.provenance.label} ({d.detail})" for d in decisions if d.action == "deny"
            )
        elif requires_approval:
            label, score = "approval_required", 0.5
            reason = "Lineage approval required: " + "; ".join(
                f"{d.arg} origin {d.provenance.label} ({d.detail})"
                for d in decisions
                if d.action != "allow"
            )
        elif decisions:
            label, score = "allow", 0.0
            reason = f"All authority arguments allowed by lineage ({len(decisions)} checked)"
        else:
            label, score = "clean", 0.0
            reason = f"No authority-sensitive arguments declared for tool '{tool}'"

        return LayerResult(
            layer="lineage",
            score=score,
            label=label,
            reason=reason,
            triggered=bool(evidence),
            evidence=evidence,
            hard_block=hard_block,
            requires_approval=requires_approval,
            metadata={
                "policy": self.policy.name,
                "policy_version": self.policy.version,
                "tool": tool,
                "arguments": meta_args,
                "checked": len(decisions),
            },
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )
