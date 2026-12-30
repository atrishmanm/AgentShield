"""Plain-language explanations for decisions and effects (shared by API and UI)."""

from __future__ import annotations

from typing import Any

ACTION_LABELS = {
    "allow": "Allowed",
    "block": "Blocked",
    "ask": "Needs approval",
    "redact": "Redacted",
    "deny": "Denied",
}


def _layer(obj: Any, name: str) -> Any | None:
    if hasattr(obj, "layers"):
        for layer in obj.layers or []:
            if getattr(layer, "layer", None) == name:
                return layer
        return None
    return None


def _strip_score_tail(text: str) -> str:
    for marker in (" | Final score", " | Rules found", " | Sequence score", " | Lineage score"):
        if marker in text:
            text = text.split(marker, 1)[0]
    return text.strip()


def plain_reason(result: Any, action: str | None = None) -> str:
    """Turn a layered decision into one plain-English sentence a non-expert can read."""
    act = action or getattr(result, "action", None) or getattr(result, "final_action", None) or "block"
    layers = list(getattr(result, "layers", None) or [])
    by_name = {getattr(l, "layer", ""): l for l in layers}

    reasons: list[str] = []
    policy = by_name.get("policy")
    if policy is not None:
        text = _strip_score_tail(policy.reason or "")
        violations = (getattr(policy, "metadata", None) or {}).get("violations") or []
        if text and (policy.triggered or policy.label in ("block", "deny", "ask", "approval_required") or violations):
            reasons.append(text)
    lineage = by_name.get("lineage")
    if lineage is not None and (lineage.triggered or lineage.label in ("provenance_block", "approval_required")):
        text = _strip_score_tail(lineage.reason or "")
        if text:
            reasons.append(text)
    rule = by_name.get("rule")
    if rule is not None and rule.triggered:
        text = _strip_score_tail(rule.reason or "")
        if text and text not in reasons:
            reasons.append(f"Rule check: {text}")
    ml = by_name.get("ml")
    if ml is not None and ml.triggered and not reasons:
        reasons.append(f"AI classifier flagged this as {ml.label} (score {ml.score:.2f}).")
    if not reasons:
        explanation = getattr(result, "explanation", "") or ""
        text = _strip_score_tail(explanation)
        if text and not text.startswith(("ML score", "Rules score", "Final score", "Sequence score")):
            reasons.append(text)
        elif act != "allow":
            reasons.append("AgentShield flagged this content as suspicious.")

    if act == "allow":
        if by_name.get("policy") is not None and not reasons:
            return "Allowed by policy with no violations."
        return reasons[0] if reasons else "Allowed by policy with no violations."
    if act == "ask":
        body = "; ".join(reasons) if reasons else "this action needs a human decision."
        return f"Paused for human approval: {body}"
    if act == "redact":
        body = "; ".join(reasons) if reasons else "sensitive content was masked."
        return f"Sensitive content masked: {body}"
    body = "; ".join(reasons) if reasons else "it violated the security policy."
    return f"Blocked: {body}"


def plain_action(action: str | None) -> str:
    return ACTION_LABELS.get(action or "", (action or "").capitalize())


def plain_step(result: Any, *, tool: str | None = None, human_decision: str | None = None) -> dict[str, str]:
    """Plain-language action/reason/effect for one executed tool step."""
    if human_decision == "denied":
        return {
            "action": "Denied",
            "reason": "A human reviewer denied this tool call.",
            "effect": "Nothing happened: a human reviewer denied the call.",
        }
    effect = plain_effect(result, tool=tool, approved=human_decision == "approved")
    if result.executed and result.final_action in ("block", "ask"):
        source = getattr(result, "response", None) or getattr(result, "request", None)
        return {
            "action": "Ran, output withheld",
            "reason": (
                "The tool ran and changed the real system, but AgentShield withheld its output: "
                + plain_reason(source, result.final_action)
            ),
            "effect": effect,
        }
    response = getattr(result, "response", None)
    if response is not None and getattr(response, "action", "allow") in ("block", "ask", "redact"):
        source = response
    else:
        source = getattr(result, "request", None) or result
    return {
        "action": plain_action(result.final_action),
        "reason": plain_reason(source, result.final_action),
        "effect": effect,
    }


def plain_effect(result: Any, *, tool: str | None = None, approved: bool = False) -> str:
    """What really happened, in plain words, derived from execution facts only."""
    executed = bool(getattr(result, "executed", False))
    final_action = getattr(result, "final_action", None)
    effect = getattr(result, "effect", None)
    tool_error = getattr(result, "tool_error", None)
    if executed and effect:
        return effect
    if tool_error:
        return f"Nothing happened: the tool failed ({tool_error})."
    if final_action == "ask":
        return f"Nothing happened yet: {tool or 'the tool call'} is waiting for a human to approve or deny it."
    if final_action == "block":
        return f"Nothing happened: {tool or 'the tool call'} was stopped before it ran."
    return "Nothing happened." if not executed else "The tool ran."
