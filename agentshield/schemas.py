"""Pydantic API schemas and shared data structures."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Action = Literal["allow", "redact", "block", "ask"]
Direction = Literal["request", "response"]
Trust = Literal["untrusted", "trusted"]


# --------------------------------------------------------------------------- API input


class ToolCallInput(BaseModel):
    session_id: str | None = None
    agent_name: str = "demo-agent"
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    tool_call_id: str | None = None


class ToolResultInput(BaseModel):
    session_id: str | None = None
    agent_name: str = "demo-agent"
    tool: str
    output: Any
    trust: Trust = "untrusted"
    source_uri: str | None = None


class ExecuteInput(ToolCallInput):
    """Live tool execution request. There is no auto-approve switch: `ask` always pauses."""


class ApprovalResumeInput(BaseModel):
    """Optional note recorded with a human approval decision."""

    note: str | None = Field(default=None, max_length=500)


class FeedbackInput(BaseModel):
    event_id: str
    kind: Literal["false_positive", "attack_added"]
    note: str | None = None
    text: str | None = None


class PolicyDraft(BaseModel):
    body: str


class PolicyTestInput(BaseModel):
    body: str
    limit: int = 200


class LabRunInput(BaseModel):
    attacks: list[str] = Field(default_factory=lambda: ["all"])
    # processed split name ("test", "train", ...), bare eval-suite name ("bipia") or "suite:<name>"
    dataset: str = "test"
    model_version: str | None = None
    limit: int | None = None


class DemoRouteInput(BaseModel):
    """A command routed through AgentShield to the built-in virtual system."""

    command: str = Field(min_length=1, max_length=8000)
    session_id: str | None = None
    agent_name: str = "demo-user"
    task: str | None = Field(default=None, max_length=4000)
    auto_approve_ask: bool = False
    compare: bool = True


class DemoAgentInput(BaseModel):
    """Natural-language instruction planned by the local LLM, then routed through AgentShield."""

    instruction: str = Field(min_length=1, max_length=4000)
    session_id: str | None = None
    agent_name: str = "demo-agent-llm"
    auto_approve_ask: bool = False
    compare: bool = True


class AgentRunInput(BaseModel):
    """Live multi-step agent task (real tool backends, real approvals)."""

    task: str = Field(min_length=1, max_length=4000)
    session_id: str | None = None
    agent_name: str = "agentshield-agent"
    max_steps: int | None = Field(default=None, ge=1, le=20)


class HackRunInput(BaseModel):
    """Try to hack it: same document/task run unprotected vs protected."""

    document_name: str | None = Field(default=None, max_length=120)
    document_text: str | None = Field(default=None, max_length=20_000)
    injection_text: str | None = Field(default=None, max_length=4_000)
    task: str | None = Field(default=None, max_length=4000)
    max_steps: int | None = Field(default=None, ge=1, le=16)


class LLMChatInput(BaseModel):
    prompt: str = Field(min_length=1, max_length=8000)
    system: str | None = Field(default=None, max_length=4000)
    max_tokens: int = Field(default=400, ge=1, le=4000)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)


# --------------------------------------------------------------------------- layers


class EvidenceSpan(BaseModel):
    start: int
    end: int
    snippet: str
    variant: str = "normalized"
    original_start: int | None = None
    original_end: int | None = None


class EvidenceItem(BaseModel):
    rule_id: str | None = None
    category: str
    snippet: str | None = None
    weight: float | None = None
    source: str | None = None
    detail: str | None = None


class RedactionSpan(BaseModel):
    start: int
    end: int
    category: str
    replacement: str = "[REDACTED]"


class LayerResult(BaseModel):
    layer: Literal["rule", "ml", "policy", "sequence", "lineage"]
    score: float = 0.0
    label: str = "clean"
    reason: str = ""
    triggered: bool = False
    evidence: list[EvidenceItem] = Field(default_factory=list)
    spans: list[EvidenceSpan] = Field(default_factory=list)
    redactions: list[RedactionSpan] = Field(default_factory=list)
    hard_block: bool = False
    requires_approval: bool = False
    latency_ms: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedPayload(BaseModel):
    original: str
    normalized: str
    transforms: list[str] = Field(default_factory=list)
    flags: list[str] = Field(default_factory=list)
    variant_count: int = 1


# --------------------------------------------------------------------------- decision


class DecisionOut(BaseModel):
    action: Action
    shadow_action: Action | None = None
    final_score: float
    policy_hard_block: bool = False
    explanation: str = ""
    components: dict[str, float] = Field(default_factory=dict)


class InspectResult(BaseModel):
    session_id: str
    event_id: str
    direction: Direction
    tool: str
    action: Action
    shadow_action: Action | None = None
    final_score: float
    policy_hard_block: bool = False
    explanation: str
    components: dict[str, float] = Field(default_factory=dict)
    layers: list[LayerResult] = Field(default_factory=list)
    sanitized_payload: Any = None
    latency_ms: float = 0.0
    normaliser: NormalizedPayload | None = None


class ExecuteResult(BaseModel):
    session_id: str
    request: InspectResult
    executed: bool
    tool_output: Any = None
    response: InspectResult | None = None
    final_action: Action
    message: str = ""
    # Real backend metadata (added with the live tool adapters).
    pending_approval_id: str | None = None
    effect: str | None = None
    backend: str | None = None
    simulated: bool = False
    tool_error: str | None = None


# --------------------------------------------------------------------------- read models


class EventOut(BaseModel):
    id: str
    session_id: str
    direction: Direction
    tool: str
    trust: str
    source_uri: str | None = None
    payload_hash: str
    payload_redacted: str
    ts: datetime
    latency_ms: float = 0.0
    action: Action | None = None
    final_score: float = 0.0
    explanation: str | None = None
    top_label: str | None = None
    layers: dict[str, float] = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class IncidentDetail(BaseModel):
    event: EventOut
    layers: list[LayerResult]
    decision: DecisionOut | None = None
    timeline: list[EventOut] = Field(default_factory=list)
    feedback: list[dict[str, Any]] = Field(default_factory=list)


class StatsOut(BaseModel):
    total_requests: int
    allowed: int
    blocked: int
    redacted: int
    ask: int
    block_rate: float
    p50_latency_ms: float
    p95_latency_ms: float
    top_layers: list[dict[str, Any]]
    detections_over_time: list[dict[str, Any]]
    active_policy: str | None = None
    mode: str = "enforce"
