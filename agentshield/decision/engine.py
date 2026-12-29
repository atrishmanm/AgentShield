"""Layer 6 — Decision engine.

Combines layer outputs with an explicit formula:

    policy_hard_block  -> BLOCK (score 1.0)
    else  final = 1 - Π (1 - w_layer * score_layer)   for layer in {rule, ml, sequence}
          final >= block_threshold        -> BLOCK
          requires_approval | >= ask      -> ASK
          redaction spans present         -> REDACT
          otherwise                       -> ALLOW

Every decision returns a human-readable explanation and structured components.
In `monitor` (shadow) mode the computed action is stored as `shadow_action`
while the enforced action is always `allow`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from agentshield.config import Settings, get_settings
from agentshield.schemas import Action, DecisionOut, LayerResult


@dataclass
class DecisionTrace:
    decision: DecisionOut
    latency_ms: float
    # final payload transformation info
    @property
    def action(self) -> Action:
        return self.decision.action


class DecisionEngine:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def decide(
        self,
        layers: list[LayerResult],
        *,
        direction: str,
        has_redactions: bool,
        mode: str | None = None,
    ) -> DecisionTrace:
        t0 = time.perf_counter()
        mode = (mode or self.settings.mode or "enforce").lower()
        by_layer = {lr.layer: lr for lr in layers}
        policy = by_layer.get("policy")
        rule = by_layer.get("rule")
        ml = by_layer.get("ml")
        sequence = by_layer.get("sequence")
        lineage = by_layer.get("lineage")

        s = self.settings
        rule_score = rule.score if rule else 0.0
        ml_score = ml.score if ml else 0.0
        seq_score = sequence.score if sequence else 0.0
        lineage_score = lineage.score if lineage else 0.0

        policy_hard_block = bool(policy and policy.hard_block)
        lineage_hard_block = bool(lineage and lineage.hard_block)
        requires_approval = bool(policy and policy.requires_approval) or bool(
            lineage and lineage.requires_approval
        )

        components: dict[str, float] = {
            "rule_score": round(rule_score, 4),
            "ml_score": round(ml_score, 4),
            "sequence_score": round(seq_score, 4),
            "lineage_score": round(lineage_score, 4),
            "rule_weight": s.rule_weight,
            "ml_weight": s.ml_weight,
            "sequence_weight": s.sequence_weight,
            "lineage_weight": s.lineage_weight,
            "policy_hard_block": 1.0 if policy_hard_block else 0.0,
            "lineage_hard_block": 1.0 if lineage_hard_block else 0.0,
            "requires_approval": 1.0 if requires_approval else 0.0,
        }

        if policy_hard_block or lineage_hard_block:
            final_score = 1.0
            computed_action: Action = "block"
        else:
            remaining = (
                (1.0 - min(1.0, s.rule_weight * rule_score))
                * (1.0 - min(1.0, s.ml_weight * ml_score))
                * (1.0 - min(1.0, s.sequence_weight * seq_score))
                * (1.0 - min(1.0, s.lineage_weight * lineage_score))
            )
            final_score = round(1.0 - remaining, 4)
            block_threshold = (
                s.response_block_threshold if direction == "response" else s.request_block_threshold
            )
            components["block_threshold"] = block_threshold
            components["ask_threshold"] = s.ask_threshold

            if final_score >= block_threshold:
                computed_action = "block"
            elif requires_approval or final_score >= s.ask_threshold:
                computed_action = "ask"
            elif has_redactions:
                computed_action = "redact"
            else:
                computed_action = "allow"

        enforced_action: Action = computed_action
        shadow_action: Action | None = None
        if mode == "monitor":
            enforced_action = "allow"
            shadow_action = computed_action

        explanation = self._explain(
            layers=layers,
            action=computed_action,
            final_score=final_score,
            policy_hard_block=policy_hard_block,
            requires_approval=requires_approval,
            has_redactions=has_redactions,
            mode=mode,
        )

        decision = DecisionOut(
            action=enforced_action,
            shadow_action=shadow_action,
            final_score=round(final_score, 4),
            policy_hard_block=policy_hard_block,
            explanation=explanation,
            components=components,
        )
        return DecisionTrace(
            decision=decision, latency_ms=round((time.perf_counter() - t0) * 1000, 3)
        )

    # ------------------------------------------------------------------ explanation
    def _explain(
        self,
        *,
        layers: list[LayerResult],
        action: str,
        final_score: float,
        policy_hard_block: bool,
        requires_approval: bool,
        has_redactions: bool,
        mode: str,
    ) -> str:
        parts: list[str] = []
        by_layer = {lr.layer: lr for lr in layers}
        policy = by_layer.get("policy")
        rule = by_layer.get("rule")
        ml = by_layer.get("ml")
        sequence = by_layer.get("sequence")
        lineage = by_layer.get("lineage")

        if policy_hard_block and policy:
            parts.append(f"BLOCKED by policy: {policy.reason}")
        elif policy is not None and policy.triggered:
            parts.append(f"Policy: {policy.reason}")

        if lineage is not None and (lineage.hard_block or lineage.triggered or lineage.requires_approval):
            if lineage.hard_block:
                parts.append(f"BLOCKED by lineage: {lineage.reason}")
            else:
                parts.append(f"Lineage: {lineage.reason}")

        if rule is not None:
            if rule.score > 0:
                parts.append(f"Rules score={rule.score:.2f} ({rule.reason})")
            elif rule.redactions:
                cats = sorted({r.category for r in rule.redactions})
                parts.append(f"Rules found {len(rule.redactions)} redactable span(s): {', '.join(cats)}")

        if ml is not None and (ml.score > 0 or ml.label == "untrained"):
            parts.append(f"ML score={ml.score:.2f} [{ml.label}] ({ml.reason})")

        if sequence is not None and sequence.triggered:
            parts.append(f"Sequence score={sequence.score:.2f} ({sequence.reason})")

        if not policy_hard_block:
            parts.append(
                f"Final score={final_score:.2f} = 1-(1-{self.settings.rule_weight}*rule)"
                f"(1-{self.settings.ml_weight}*ml)(1-{self.settings.sequence_weight}*seq)"
                f"(1-{self.settings.lineage_weight}*lineage)"
            )

        if action == "redact":
            parts.append(f"Action REDACT: {len(rule.redactions) if rule else 0} span(s) will be masked")
        elif action == "ask":
            parts.append("Action ASK: human approval required before execution")

        parts.append(f"Decision: {action.upper()}")
        if mode == "monitor":
            parts.append("(monitor mode: action logged as shadow, request allowed)")
        return " | ".join(parts)


def decide(
    layers: list[LayerResult],
    *,
    direction: str,
    has_redactions: bool,
    settings: Settings | None = None,
    mode: str | None = None,
) -> DecisionTrace:
    return DecisionEngine(settings).decide(
        layers, direction=direction, has_redactions=has_redactions, mode=mode
    )
