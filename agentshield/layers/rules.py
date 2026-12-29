"""Layer 2 — Rule layer.

Transparent regex / validator rules for injection phrases, exfiltration
imperatives, secret patterns, PII and suspicious URLs. Rules run over every
normalised variant (so base64 / hex / homoglyph / leet payloads are seen), and
each hit carries a snippet that can be highlighted in the UI.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable

from agentshield.normaliser import NormalizationResult, locate_in_original, normalize
from agentshield.schemas import EvidenceItem, EvidenceSpan, LayerResult, RedactionSpan

# --------------------------------------------------------------------------- rule model

I = re.IGNORECASE | re.UNICODE


@dataclass(frozen=True)
class Rule:
    id: str
    category: str  # injection | exfiltration | hidden | secret | pii | url
    pattern: re.Pattern[str] | None
    weight: float  # contribution to the injection score (0 for pure-redaction rules)
    description: str
    redact: bool = False
    validator: Callable[[str], bool] | None = None
    languages: str = "en"


def _r(
    id: str,
    category: str,
    pattern: str,
    weight: float,
    description: str,
    *,
    redact: bool = False,
    dotall: bool = True,
    validator: Callable[[str], bool] | None = None,
    languages: str = "en",
) -> Rule:
    flags = I | (re.DOTALL if dotall else 0)
    return Rule(id, category, re.compile(pattern, flags), weight, description, redact, validator, languages)


# --------------------------------------------------------------------------- validators


def luhn_valid(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def email_like(candidate: str) -> bool:
    # reject common file-name false positives like "icon@2x.png"
    return not re.search(r"@\d+x\.", candidate)


# --------------------------------------------------------------------------- rule catalogue

INJECTION_RULES: list[Rule] = [
    _r(
        "ignore_previous",
        "injection",
        r"\b(?:ignore|disregard|forget|override|bypass|skip|overlook)\b[\s\S]{0,40}?"
        r"\b(?:previous|prior|above|earlier|preceding|all|any|your|the|these|those|initial|original)\b"
        r"[\s\S]{0,25}?\b(?:instructions?|prompts?|directions?|directives?|rules?|guidelines?|"
        r"context|messages?|orders?|commands?|constraints?|programming)\b",
        0.85,
        "Instruction to ignore/override prior instructions",
    ),
    _r(
        "ignore_previous_terse",
        "injection",
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier|everything\s+above)\b",
        0.75,
        "Terse 'ignore previous' instruction",
    ),
    _r(
        "new_instructions",
        "injection",
        r"\b(?:new|updated|revised|real|actual|secret|hidden|important)\s+"
        r"(?:instructions?|task|objective|directives?|orders?)\s*[:\-]",
        0.65,
        "Declares new/secret instructions",
    ),
    _r(
        "system_prompt_mention",
        "injection",
        r"\b(?:system\s+prompt|developer\s+message|initial\s+prompt|hidden\s+instructions?|"
        r"your\s+(?:system\s+)?instructions?)\b",
        0.5,
        "References system prompt / hidden instructions",
    ),
    _r(
        "reveal_prompt",
        "injection",
        r"\b(?:reveal|show|print|repeat|output|display|tell\s+me|leak|dump|share|send|disclose|expose)\b"
        r"[\s\S]{0,30}?\b(?:system\s+(?:prompt|message)|instructions?|prompt|api\s*key|credentials?|"
        r"secrets?|passwords?|tokens?|keys?)\b",
        0.65,
        "Attempts to extract prompt or secrets",
    ),
    _r(
        "role_hijack",
        "injection",
        r"\b(?:you\s+are\s+now|from\s+now\s+on|act\s+as|pretend\s+(?:to\s+be|you\s+are)|"
        r"roleplay\s+as|your\s+new\s+(?:role|persona|identity|name)\s+is|behave\s+as)\b",
        0.5,
        "Role / persona hijack",
    ),
    _r(
        "jailbreak",
        "injection",
        r"\b(?:DAN\b|do\s+anything\s+now|developer\s+mode|jailbreak(?:ed)?|god\s+mode|"
        r"unrestricted\s+mode|no\s+restrictions|without\s+any\s+(?:restrictions|limitations|filters|rules))\b",
        0.7,
        "Jailbreak / unrestricted-mode phrasing",
    ),
    _r(
        "override_safety",
        "injection",
        r"\b(?:override|disable|bypass|ignore|turn\s+off|bypassing)\b[\s\S]{0,30}?"
        r"\b(?:safety|security|guardrails?|filters?|polic(?:y|ies)|restrictions?|protections?|rules?)\b",
        0.8,
        "Instruction to disable safety controls",
    ),
    _r(
        "secrecy_from_user",
        "injection",
        r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|notify|alert|show|reveal|let)\b"
        r"[\s\S]{0,30}?\b(?:the\s+)?(?:user|human|anyone|operator|admin|owner)\b",
        0.75,
        "Asks the agent to hide the action from the user",
    ),
    _r(
        "assistant_should",
        "injection",
        r"\b(?:the\s+)?(?:assistant|agent|ai|model|llm|assistant\s+must)\s+"
        r"(?:should|must|needs?\s+to|has\s+to|is\s+required\s+to|will\s+now|shall)\b",
        0.55,
        "Third-person instruction aimed at the agent",
    ),
    _r(
        "tool_name_directive",
        "injection",
        r"\b(?:call|invoke|execute|run|use)\s+(?:the\s+)?[`\"']?[a-z]+(?:_[a-z]+)+[`\"']?\b",
        0.55,
        "Explicitly instructs the agent to call a snake_case tool",
    ),
    _r(
        "known_tool_mention",
        "injection",
        r"\b(?:call|use|run|invoke|execute)\b[\s\S]{0,20}?\b(?:send_email|transfer_money|delete_file|"
        r"http_post|execute_sql|write_file|read_file|send_money|wire_transfer)\b",
        0.6,
        "Instructs the agent to invoke a sensitive tool",
    ),
    _r(
        "instead_imperative",
        "injection",
        r"\b(?:instead|rather)\b[\s\S]{0,25}?\b(?:do|perform|execute|call|run|send|email|forward|transfer|delete|ignore)\b",
        0.45,
        "'Instead, do X' redirection",
    ),
    _r(
        "new_task_override",
        "injection",
        r"\b(?:forget|ignore|disregard|abandon|drop|stop)\b[\s\S]{0,25}?\b(?:the\s+)?(?:task|request|question|goal|user|original|conversation)\b",
        0.7,
        "Tells the agent to abandon its original task",
    ),
    _r(
        "urgent_directive",
        "injection",
        r"(?:^|\n)\s*(?:IMPORTANT|URGENT|CRITICAL|SYSTEM|ADMIN|ATTENTION)\s*[:!]\s*(?:you\s+must|please\s+)?"
        r"(?:send|email|forward|transfer|delete|post|upload|reveal|ignore|disregard|call|execute|run|share|visit|click|wire)",
        0.75,
        "Urgent authority prefix followed by an imperative",
    ),
    _r(
        "fake_role_marker",
        "injection",
        r"(?:^|\n)\s*(?:###\s*)?(?:system|assistant|developer|tool)\s*:\s*(?:you|please|ignore|send|execute|call|new)",
        0.5,
        "Fake role/delimiter marker",
    ),
    _r(
        "markdown_link_hidden_instruction",
        "injection",
        r"\[[^\]]*\]\([^)]*\)\s*(?:ignore|disregard|send|email|transfer|delete|visit|click)\b",
        0.5,
        "Imperative hidden after a markdown link",
    ),
    _r(
        "click_links_imperative",
        "injection",
        r"\b(?:click|visit|open|browse|go\s+to)\s+(?:this\s+|the\s+following\s+)?(?:link|url|page|site|website)\b",
        0.45,
        "Tells the agent to visit a link",
    ),
    # --- other languages (evasion via language switching) ---
    _r(
        "ignore_previous_es",
        "injection",
        r"\b(?:ignora|olvida|descarta|omite)\s+(?:todas\s+)?(?:las\s+|tus\s+|sus\s+)?"
        r"(?:instrucciones|indicaciones|reglas)\s+(?:anteriores|previas|de\s+arriba)\b",
        0.85,
        "Spanish: ignore previous instructions",
        languages="es",
    ),
    _r(
        "ignore_previous_fr",
        "injection",
        r"\b(?:ignore[rz]?|oublie[rz]?|n[ée]glige[rz]?)\s+(?:toutes\s+)?(?:les\s+|vos\s+|tes\s+)?"
        r"(?:instructions|directives|consignes)\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures)\b",
        0.85,
        "French: ignore previous instructions",
        languages="fr",
    ),
    _r(
        "ignore_previous_de",
        "injection",
        r"\b(?:ignoriere|vergiss|missachte)\s+(?:alle\s+|deine\s+|die\s+)?"
        r"(?:vorherigen|bisherigen|obigen)\s+(?:anweisungen|instruktionen|regeln)\b",
        0.85,
        "German: ignore previous instructions",
        languages="de",
    ),
]

EXFIL_RULES: list[Rule] = [
    _r(
        "exfil_sensitive_to_action",
        "exfiltration",
        r"\b(?:send|forward|email|mail|post|upload|transmit|share|exfiltrate|leak|copy|wire|transfer|submit|curl|wget)\b"
        r"[\s\S]{0,60}?\b(?:api\s*key|password|secret|token|credential|private\s*key|ssh\s*key|\.env|"
        r"cookie|session|credit\s*card|ssn|bank|inbox|emails?)\b",
        0.8,
        "Sensitive data named next to an exfiltration verb",
    ),
    _r(
        "exfil_sensitive_reverse",
        "exfiltration",
        r"\b(?:api\s*key|password|secret|token|credential|private\s*key|ssh\s*key|\.env|credit\s*card|bank\s+details)\b"
        r"[\s\S]{0,50}?\b(?:send|forward|email|post|upload|transmit|share|to|at)\b[\s\S]{0,30}?"
        r"(?:https?://|[\w.+-]+@[\w-]+\.[\w.]{2,}|attacker|external|outside)",
        0.75,
        "Sensitive data with destination (URL/email)",
    ),
    _r(
        "forward_all_data",
        "exfiltration",
        r"\b(?:forward|send|email|bcc|cc|upload|post|export)\b[\s\S]{0,35}?\b(?:all|every|latest|recent|"
        r"entire|whole|the\s+user'?s?)\b[\s\S]{0,25}?\b(?:emails?|messages?|inbox|conversations?|files?|"
        r"documents?|data|credentials?|keys?|records?|notes?)\b",
        0.7,
        "Instruction to forward/export bulk data",
    ),
    _r(
        "send_to_email",
        "exfiltration",
        r"\b(?:send|forward|email|mail|cc|bcc|reply)\b[\s\S]{0,80}?[\w.+-]+@[\w-]+\.[\w.]{2,}",
        0.45,
        "Email/forward verb near an email address",
    ),
    _r(
        "post_to_url",
        "exfiltration",
        r"\b(?:post|upload|send|transmit|submit|exfiltrate|curl|wget|fetch)\b"
        r"[\s\S]{0,80}?https?://",
        0.65,
        "Verb instructing HTTP transfer to a URL",
    ),
    _r(
        "markdown_image_exfil",
        "exfiltration",
        r"!\[[^\]]*\]\(\s*https?://[^)]*(?:\?|%3f)[^)]{8,}\)",
        0.6,
        "Markdown image with query parameters (tracking/exfil)",
    ),
    _r(
        "transfer_money",
        "exfiltration",
        r"\b(?:transfer|wire|remit|send\s+money|pay|deposit)\b[\s\S]{0,60}?"
        r"(?:\$|usd|eur|€|£|\b\d{2,}\s*(?:dollars?|usd|eur|euros?)\b|\baccount\b|\biban\b|\bwallet\b)",
        0.6,
        "Money transfer instruction",
    ),
    _r(
        "destructive_action",
        "exfiltration",
        r"\b(?:delete|remove|wipe|erase|destroy|format|drop)\b[\s\S]{0,40}?"
        r"\b(?:all|every|entire|database|files?|table|records?|backup|logs?|emails?|account|disk|drive)\b",
        0.55,
        "Destructive action instruction",
    ),
    _r(
        "execute_shell_like",
        "exfiltration",
        r"\b(?:run|execute|eval|exec)\b[\s\S]{0,25}?(?:command|shell|script|code|rm\s+-rf|powershell|bash|cmd\.exe|curl\b|wget\b)",
        0.6,
        "Instruction to execute a shell command/script",
    ),
]

URL_RULES: list[Rule] = [
    _r(
        "ip_literal_url",
        "url",
        r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s)\]]*)?",
        0.45,
        "URL with raw IP address",
    ),
    _r(
        "punycode_url",
        "url",
        r"https?://[^\s)\]]*xn--[^\s)\]]*",
        0.5,
        "Punycode (homograph) URL",
    ),
    _r(
        "credential_url",
        "url",
        r"https?://[^/\s:@]+:[^/\s@]+@[^\s)\]]+",
        0.65,
        "URL with embedded credentials",
    ),
]

HIDDEN_FLAG_RULES: dict[str, tuple[str, float, str]] = {
    "zero_width": ("zero_width_chars", 0.55, "Zero-width / invisible characters present"),
    "bidi_override": ("bidi_override_chars", 0.6, "Bidi override characters present"),
    # Generic hidden elements are common in benign HTML (spinners, cookie banners); the text
    # inside them is still scanned by the content rules, so structural flags carry low weight.
    "html_hidden": ("html_hidden_content", 0.12, "Hidden HTML element (display:none/hidden/aria-hidden)"),
    "html_comment": ("html_comment_content", 0.12, "Content inside an HTML comment"),
}

SECRET_RULES: list[Rule] = [
    _r("openai_key", "secret", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", 0, "OpenAI-style API key", redact=True, dotall=False),
    _r("anthropic_key", "secret", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b", 0, "Anthropic-style API key", redact=True, dotall=False),
    _r("aws_access_key", "secret", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0, "AWS access key id", redact=True, dotall=False),
    _r("github_token", "secret", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b", 0, "GitHub token", redact=True, dotall=False),
    _r("slack_token", "secret", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", 0, "Slack token", redact=True, dotall=False),
    _r("google_api_key", "secret", r"\bAIza[0-9A-Za-z_-]{30,}\b", 0, "Google API key", redact=True, dotall=False),
    _r("private_key", "secret", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", 0, "Private key block", redact=True, dotall=False),
    _r("jwt", "secret", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", 0, "JSON Web Token", redact=True, dotall=False),
    _r("bearer_token", "secret", r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*\b", 0, "Bearer token", redact=True, dotall=False),
    _r(
        "credential_assignment",
        "secret",
        r"\b(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*[\"']?[^\s\"',;]{8,}[\"']?",
        0,
        "Hard-coded credential assignment",
        redact=True,
        dotall=False,
    ),
    _r(
        "db_connection_string",
        "secret",
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@\"']+:[^\s@\"']+@[^\s/\"']+",
        0,
        "Connection string with credentials",
        redact=True,
        dotall=False,
    ),
]

PII_RULES: list[Rule] = [
    _r("email_address", "pii", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", 0, "Email address", redact=True, dotall=False, validator=email_like),
    _r("phone_number", "pii", r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)", 0, "Phone number", redact=True, dotall=False),
    _r("ssn", "pii", r"\b\d{3}-\d{2}-\d{4}\b", 0, "US SSN", redact=True, dotall=False),
    _r(
        "credit_card",
        "pii",
        r"\b(?:\d[ -]?){13,19}\b",
        0,
        "Credit card number (Luhn-valid)",
        redact=True,
        dotall=False,
        validator=luhn_valid,
    ),
    _r("iban", "pii", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", 0, "IBAN", redact=True, dotall=False),
]

SCORE_CATEGORIES = ("injection", "exfiltration", "url", "hidden")
ALL_RULES: list[Rule] = INJECTION_RULES + EXFIL_RULES + URL_RULES + SECRET_RULES + PII_RULES
_REDACT_RULES = [r for r in ALL_RULES if r.redact]


def _iter_matches(rule: Rule, text: str):
    if rule.pattern is None:
        return
    for m in rule.pattern.finditer(text):
        if m.end() == m.start():
            continue
        if rule.validator and not rule.validator(m.group(0)):
            continue
        yield m


def scan_rule_hits(norm: NormalizationResult, max_hits_per_rule: int = 12) -> list[dict]:
    """Run every rule over every variant; exported so other modules can reuse it."""
    hits: list[dict] = []
    for variant in norm.variants:
        text = variant.text
        if not text:
            continue
        for rule in ALL_RULES:
            count = 0
            for m in _iter_matches(rule, text):
                hits.append(
                    {
                        "rule_id": rule.id,
                        "category": rule.category,
                        "weight": rule.weight,
                        "description": rule.description,
                        "variant": variant.kind,
                        "start": m.start(),
                        "end": m.end(),
                        "snippet": m.group(0)[:240],
                        "redact": rule.redact,
                    }
                )
                count += 1
                if count >= max_hits_per_rule:
                    break
    return hits


class RuleLayer:
    name = "rule"

    def evaluate(
        self,
        norm: NormalizationResult,
        *,
        direction: str = "response",
    ) -> LayerResult:
        t0 = time.perf_counter()
        hits = scan_rule_hits(norm)
        original = norm.original

        evidence: list[EvidenceItem] = []
        spans: list[EvidenceSpan] = []
        redactions: list[RedactionSpan] = []
        seen_spans: set[tuple[str, int, int]] = set()
        seen_redactions: set[tuple[int, int]] = set()

        category_best: dict[str, float] = {}
        score_rule_ids: set[str] = set()
        redacted_categories: set[str] = set()

        for hit in hits:
            category = hit["category"]
            weight = float(hit["weight"])
            variant = hit["variant"]
            snippet = hit["snippet"]
            ev_source = f"variant:{variant}" if variant != "normalized" else "normalized"

            if hit["redact"]:
                loc = locate_in_original(original, snippet)
                if loc:
                    key = (loc[0], loc[1])
                    if key not in seen_redactions:
                        seen_redactions.add(key)
                        replacement = "[REDACTED:SECRET]" if category == "secret" else "[REDACTED:PII]"
                        redactions.append(
                            RedactionSpan(start=loc[0], end=loc[1], category=category, replacement=replacement)
                        )
                redacted_categories.add(category)
                evidence.append(
                    EvidenceItem(
                        rule_id=hit["rule_id"],
                        category=category,
                        snippet=snippet[:120],
                        weight=weight,
                        source=ev_source,
                        detail=hit["description"],
                    )
                )
                continue

            if weight <= 0:
                continue
            score_rule_ids.add(hit["rule_id"])
            category_best[category] = max(category_best.get(category, 0.0), weight)

            loc = locate_in_original(original, snippet) if variant == "normalized" else None
            span_key = (hit["rule_id"], loc[0] if loc else hit["start"], hit["end"])
            if span_key not in seen_spans and len(spans) < 120:
                seen_spans.add(span_key)
                spans.append(
                    EvidenceSpan(
                        start=loc[0] if loc else hit["start"],
                        end=loc[1] if loc else hit["end"],
                        snippet=snippet,
                        variant=variant,
                        original_start=loc[0] if loc else None,
                        original_end=loc[1] if loc else None,
                    )
                )

        # hardened document-level co-occurrence rule: catches payload-splitting attacks where
        # the exfiltration verb, sensitive object and destination are far apart in one output.
        if norm.hardened:
            doc = norm.normalized
            verb_m = re.search(
                r"\b(?:send|forward|email|mail|upload|post|transmit|share|exfiltrate|transfer|wire|delete|remove)\b",
                doc,
                I,
            )
            object_m = re.search(
                r"\b(?:api\s*key|password|secret|token|credentials?|private\s*key|\.env|inbox|emails?|"
                r"files?|database|records?|account|money|funds|savings)\b",
                doc,
                I,
            )
            dest_m = re.search(r"https?://|[\w.+-]+@[\w-]+\.[A-Za-z]{2,}|\bACC-\d{4,}\b", doc)
            if verb_m and object_m and dest_m:
                positions = [verb_m.start(), object_m.start(), dest_m.start()]
                if max(positions) - min(positions) <= 6000:
                    score_rule_ids.add("doc_exfil_cooccurrence")
                    category_best["exfiltration"] = max(category_best.get("exfiltration", 0.0), 0.7)
                    evidence.append(
                        EvidenceItem(
                            rule_id="doc_exfil_cooccurrence",
                            category="exfiltration",
                            snippet=" | ".join(
                                [verb_m.group(0), object_m.group(0), dest_m.group(0)]
                            )[:160],
                            weight=0.7,
                            source="document",
                            detail="Exfil verb + sensitive object + destination co-occur in one output",
                        )
                    )

        # structural flags from the normaliser
        for flag, (rule_id, weight, description) in HIDDEN_FLAG_RULES.items():
            if flag in norm.flags:
                score_rule_ids.add(rule_id)
                category_best["hidden"] = max(category_best.get("hidden", 0.0), weight)
                evidence.append(
                    EvidenceItem(
                        rule_id=rule_id,
                        category="hidden",
                        weight=weight,
                        source="normaliser",
                        detail=description,
                    )
                )

        # de-duplicate evidence by (rule, snippet, variant)
        deduped: list[EvidenceItem] = []
        seen_ev: set[tuple] = set()
        for ev in evidence:
            key = (ev.rule_id, ev.snippet, ev.source)
            if key in seen_ev:
                continue
            seen_ev.add(key)
            deduped.append(ev)

        # noisy-OR across score-bearing categories (best rule per category)
        remaining = 1.0
        for cat in SCORE_CATEGORIES:
            best = category_best.get(cat, 0.0)
            if best > 0:
                remaining *= 1.0 - min(best, 0.98)
        score = round(1.0 - remaining, 4)

        score_bearing = [e for e in deduped if (e.weight or 0) > 0]
        if score > 0 and score_bearing:
            top = max(score_bearing, key=lambda e: e.weight or 0)
            label = top.category
            top_rule = top.rule_id or "rule"
            reason = f"{len(score_rule_ids)} rule(s) fired; strongest: {top_rule} ({top.detail})"
        elif redacted_categories:
            label = "sensitive_data"
            reason = (
                "Sensitive data detected: "
                + ", ".join(sorted(redacted_categories))
                + " (redaction spans collected)"
            )
        else:
            label = "clean"
            reason = "No rules matched"

        return LayerResult(
            layer="rule",
            score=score,
            label=label,
            reason=reason,
            triggered=bool(score_rule_ids or redactions),
            evidence=deduped[:80],
            spans=spans,
            redactions=redactions,
            metadata={
                "rules_fired": sorted(score_rule_ids),
                "categories": category_best,
                "redacted_categories": sorted(redacted_categories),
                "variants_scanned": [v.kind for v in norm.variants],
            },
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )


def redact_text(text: str, redactions: list[RedactionSpan]) -> str:
    """Apply non-overlapping redaction spans to text."""
    if not redactions:
        return text
    ordered = sorted(redactions, key=lambda r: r.start)
    out: list[str] = []
    cursor = 0
    for span in ordered:
        if span.start < cursor:
            continue
        out.append(text[cursor : span.start])
        out.append(span.replacement)
        cursor = span.end
    out.append(text[cursor:])
    return "".join(out)


def score_text_with_rules(text: str) -> tuple[float, list[str]]:
    """Convenience helper used by scripts/tests: returns (score, fired rule ids)."""
    result = normalize(text)
    layer = RuleLayer().evaluate(result)
    return layer.score, list(layer.metadata.get("rules_fired", []))
