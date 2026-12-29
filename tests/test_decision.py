from __future__ import annotations

from agentshield.config import Settings
from agentshield.decision.engine import DecisionEngine
from agentshield.schemas import LayerResult


def _layer(layer: str, score: float = 0.0, **kw) -> LayerResult:
    return LayerResult(layer=layer, score=score, **kw)


def test_policy_hard_block_wins():
    s = Settings()
    engine = DecisionEngine(s)
    trace = engine.decide(
        [
            _layer("rule", 0.0),
            _layer("ml", 0.0),
            _layer("policy", 1.0, hard_block=True, label="constraint_violation"),
            _layer("sequence", 0.0),
        ],
        direction="request",
        has_redactions=False,
    )
    d = trace.decision
    assert d.action == "block"
    assert d.final_score == 1.0
    assert d.policy_hard_block is True
    assert "BLOCKED by policy" in d.explanation


def test_noisy_or_formula_and_thresholds():
    s = Settings()
    engine = DecisionEngine(s)
    trace = engine.decide(
        [_layer("rule", 0.8), _layer("ml", 0.6), _layer("policy", 0.0)],
        direction="response",
        has_redactions=False,
    )
    d = trace.decision
    expected = round(1 - (1 - s.rule_weight * 0.8) * (1 - s.ml_weight * 0.6), 4)
    assert d.final_score == expected
    assert d.components["rule_score"] == 0.8
    assert d.components["ml_score"] == 0.6
    assert d.components["block_threshold"] == s.response_block_threshold
    assert d.action == "block"


def test_allow_when_scores_zero():
    d = DecisionEngine(Settings()).decide([_layer("rule"), _layer("ml")], direction="response", has_redactions=False).decision
    assert d.action == "allow"
    assert d.final_score == 0.0


def test_redact_when_only_redactions():
    d = DecisionEngine(Settings()).decide(
        [_layer("rule", 0.0, triggered=True, label="sensitive_data"), _layer("ml", 0.0)],
        direction="response",
        has_redactions=True,
    ).decision
    assert d.action == "redact"


def test_ask_on_approval_requirement():
    d = DecisionEngine(Settings()).decide(
        [_layer("rule", 0.0), _layer("ml", 0.0), _layer("policy", 0.5, requires_approval=True),
         _layer("sequence", 0.0)],
        direction="request",
        has_redactions=False,
    ).decision
    assert d.action == "ask"


def test_soft_signal_between_ask_and_block_thresholds_asks():
    s = Settings()
    # choose ml score so final is between ask_threshold and request block threshold
    target = (s.ask_threshold + s.request_block_threshold) / 2
    ml_score = target / s.ml_weight
    d = DecisionEngine(s).decide(
        [_layer("ml", min(1.0, ml_score)), _layer("policy")], direction="request", has_redactions=False
    ).decision
    assert d.action == "ask"


def test_monitor_mode_allows_but_records_shadow():
    s = Settings(mode="monitor")
    d = DecisionEngine(s).decide([_layer("rule", 1.0)], direction="response", has_redactions=False).decision
    assert d.action == "allow"
    assert d.shadow_action == "block"
    assert "monitor mode" in d.explanation
