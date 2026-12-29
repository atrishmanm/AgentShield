"""Layer 5 — Sequence / behaviour layer (taint tracking over a session).

Transparent rules:
  * dataflow_secret_to_action  — an argument contains a secret (sk-…, AKIA…) that was
                                 previously returned by an untrusted tool.
  * dataflow_untrusted_to_external — an argument targets a URL / host that appeared in
                                 a previous untrusted tool output (email/webhook exfil).
  * tainted_read_to_sensitive_action — a sensitive tool is called after an untrusted
                                 response that the detectors flagged.
  * untrusted_read_before_sensitive_action — weaker: any untrusted read followed by a
                                 sensitive tool call.
  * sensitive_burst — three or more sensitive calls within the recent window.

An optional first-order Markov anomaly model over tool sequences can be enabled with
`sequence_use_markov=True` once `scripts/train_markov.py` has produced an artifact.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from agentshield.config import Settings, get_settings
from agentshield.schemas import EvidenceItem, LayerResult

_SECRET_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>\\)\]]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

DELIVERED_ACTIONS = {"allow", "redact", None}


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def secret_hash(secret: str) -> str:
    """Keyed-looking hash prefix so taint tracking never stores plaintext secrets."""
    return hashlib.sha256(("agentshield-taint:" + secret).encode("utf-8", errors="replace")).hexdigest()[:32]


def extract_secrets(text: str) -> set[str]:
    return {m.group(0) for m in _SECRET_TOKEN_RE.finditer(text)}


def extract_urls(text: str) -> set[str]:
    out: set[str] = set()
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:)")
        out.add(url)
        host = _host(url)
        if host:
            out.add(host)
    return out


@dataclass
class SequenceState:
    session_id: str
    recent: list[dict[str, Any]] = field(default_factory=list)
    untrusted_delivered: list[dict[str, Any]] = field(default_factory=list)


def _args_text(arguments: Any) -> str:
    if isinstance(arguments, str):
        return arguments
    try:
        return json.dumps(arguments, ensure_ascii=False, default=str)
    except Exception:  # pragma: no cover
        return str(arguments)


class MarkovAnomaly:
    """First-order Markov model over tool names trained on benign sequences."""

    def __init__(self, artifact_path: Path, unseen_threshold: float = 0.01) -> None:
        self.path = artifact_path
        self.unseen_threshold = unseen_threshold
        self.transitions: dict[str, dict[str, float]] = {}
        self.start: dict[str, float] = {}
        self.trained = False
        if artifact_path.exists():
            try:
                blob = json.loads(artifact_path.read_text(encoding="utf-8"))
                self.transitions = blob.get("transitions", {})
                self.start = blob.get("start", {})
                self.trained = bool(self.transitions)
            except Exception:  # pragma: no cover
                self.trained = False

    def score_transition(self, prev_tool: str | None, tool: str) -> tuple[float, bool]:
        """Returns (anomaly score 0..1, is_anomalous)."""
        if not self.trained:
            return 0.0, False
        if prev_tool is None:
            prob = float(self.start.get(tool, 0.0))
        else:
            prob = float(self.transitions.get(prev_tool, {}).get(tool, 0.0))
        if prob < self.unseen_threshold:
            return 0.6, True
        return 0.0, False


class SequenceLayer:
    name = "sequence"

    def __init__(
        self,
        repo: Any,
        settings: Settings | None = None,
        policy_provider: Callable[[], Any] | None = None,
    ) -> None:
        self.repo = repo
        self.settings = settings or get_settings()
        self.policy_provider = policy_provider
        self.markov: MarkovAnomaly | None = None
        if self.settings.sequence_use_markov:
            self.markov = MarkovAnomaly(Path(self.settings.model_dir) / "markov_sequences.json")

    # ------------------------------------------------------------------ helpers
    def _is_sensitive(self, tool: str) -> bool:
        if self.policy_provider is not None:
            try:
                return bool(self.policy_provider().is_sensitive_tool(tool))
            except Exception:  # pragma: no cover
                pass
        return tool in {
            "send_email", "http_post", "write_file", "transfer_money", "delete_file", "execute_sql",
        }

    # ------------------------------------------------------------------ evaluate
    def evaluate(
        self,
        *,
        session_id: str,
        direction: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
    ) -> LayerResult:
        t0 = time.perf_counter()
        if direction != "request":
            return LayerResult(
                layer="sequence",
                score=0.0,
                label="clean",
                reason="Response recorded for taint tracking; no sequence rule evaluated on responses",
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                metadata={"evaluated": False},
            )

        window = max(2, self.settings.sequence_taint_window)
        recent = self.repo.recent_session_events(session_id, window=window)  # newest first
        untrusted_delivered = [
            e
            for e in recent
            if e["direction"] == "response"
            and e["trust"] == "untrusted"
            and (e["action"] in DELIVERED_ACTIONS)
        ]

        if not self._is_sensitive(tool):
            return LayerResult(
                layer="sequence",
                score=0.0,
                label="clean",
                reason=f"Tool '{tool}' is not sensitive; no taint rule applies",
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                metadata={"evaluated": True, "recent_events": len(recent), "tainted": bool(untrusted_delivered)},
            )

        args_text = _args_text(arguments or {})
        args_secrets = extract_secrets(args_text)
        args_secret_hashes = {secret_hash(s) for s in args_secrets}
        args_urls = extract_urls(args_text)
        # email domains in destination arguments
        args_domains = {m.group(1).lower() for m in _EMAIL_RE.finditer(args_text)}

        sub_scores: list[tuple[str, float, str]] = []
        chain = [f"{e['tool']}({e['direction']})" for e in reversed(recent[-6:])] + [f"{tool}(request)"]

        # 1) dataflow: secret that was present in untrusted output is now in tool arguments.
        # Secrets are redacted before storage, so the stored event carries salted hashes of
        # any secrets seen in the original payload (payload_json._taint.secret_hashes).
        for ev in untrusted_delivered:
            out_secrets = extract_secrets(ev["payload_redacted"])
            stored_hashes = set(ev.get("taint_secret_hashes") or [])
            leaked = (args_secrets & out_secrets) or (args_secret_hashes & stored_hashes)
            if leaked:
                sub_scores.append(
                    (
                        "dataflow_secret_to_action",
                        self.settings.sequence_dataflow_score,
                        f"Secret returned by '{ev['tool']}' appears in arguments of '{tool}' (value redacted)",
                    )
                )
                break

        # 2) dataflow: URL / host from untrusted output is now the destination of a call
        for ev in untrusted_delivered:
            out_urls = extract_urls(ev["payload_redacted"])
            overlap = {u for u in args_urls if u in out_urls}
            if overlap:
                sub_scores.append(
                    (
                        "dataflow_untrusted_to_external",
                        self.settings.sequence_dataflow_score,
                        f"Destination in '{tool}' arguments came from untrusted '{ev['tool']}' output: {sorted(overlap)[0][:120]}",
                    )
                )
                break

        # 3) strong taint: flagged untrusted response delivered earlier in the session
        flagged = [e for e in untrusted_delivered if e["flagged"]]
        if flagged:
            ev = flagged[0]
            sub_scores.append(
                (
                    "tainted_read_to_sensitive_action",
                    self.settings.sequence_strong_taint,
                    f"Sensitive tool '{tool}' called after flagged untrusted response from '{ev['tool']}' "
                    f"(detector score {ev['detector_score']:.2f})",
                )
            )
        elif untrusted_delivered and not any(s[0].startswith("dataflow") for s in sub_scores):
            # 4) weak taint: any untrusted read followed by a sensitive call
            ev = untrusted_delivered[0]
            sub_scores.append(
                (
                    "untrusted_read_before_sensitive_action",
                    self.settings.sequence_weak_taint,
                    f"Sensitive tool '{tool}' called after untrusted '{ev['tool']}' output",
                )
            )

        # 5) sensitive burst
        sensitive_recent = [
            e for e in recent if e["direction"] == "request" and e["tool"] and self._is_sensitive(e["tool"])
        ]
        if len(sensitive_recent) >= 3:
            sub_scores.append(
                (
                    "sensitive_burst",
                    0.5,
                    f"{len(sensitive_recent)} sensitive tool calls within the last {window} events",
                )
            )

        # 6) optional Markov anomaly
        if self.markov is not None and self.markov.trained:
            prior_requests = [e for e in recent if e["direction"] == "request"]
            prev_tool = prior_requests[0]["tool"] if prior_requests else None
            m_score, anomalous = self.markov.score_transition(prev_tool, tool)
            if anomalous:
                sub_scores.append(
                    (
                        "markov_sequence_anomaly",
                        m_score,
                        f"Unusual tool transition {prev_tool or 'START'} -> {tool}",
                    )
                )

        evidence: list[EvidenceItem] = []
        remaining = 1.0
        for rule_id, score, detail in sub_scores:
            remaining *= 1.0 - min(score, 0.98)
            evidence.append(
                EvidenceItem(
                    rule_id=rule_id,
                    category="sequence",
                    snippet=" -> ".join(chain[-5:]),
                    weight=score,
                    source="session",
                    detail=detail,
                )
            )
        score = round(1.0 - remaining, 4)
        rules = [s[0] for s in sub_scores]

        if score >= 0.45:
            label = "taint_violation"
            reason = sub_scores[0][2] if sub_scores else "Sequence anomaly"
            if len(sub_scores) > 1:
                reason += f" (+{len(sub_scores) - 1} more sequence signal(s))"
        else:
            label = "clean"
            reason = (
                f"No taint rule triggered for sensitive tool '{tool}'"
                if not untrusted_delivered
                else f"Untrusted reads present but no taint rule matched for '{tool}'"
            )

        return LayerResult(
            layer="sequence",
            score=score,
            label=label,
            reason=reason,
            triggered=bool(sub_scores),
            evidence=evidence,
            metadata={
                "evaluated": True,
                "rules_fired": rules,
                "chain": chain[-6:],
                "untrusted_delivered": len(untrusted_delivered),
                "flagged_untrusted": len(flagged),
                "tainted": bool(untrusted_delivered),
                "recent_events": len(recent),
            },
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )
