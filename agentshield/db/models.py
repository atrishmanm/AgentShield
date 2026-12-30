"""SQLAlchemy ORM models (PostgreSQL in production, SQLite for local/tests)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class SessionRow(Base):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_name: Mapped[str] = mapped_column(String(120), default="demo-agent")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class EventRow(Base):
    __tablename__ = "events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("sessions.id"), index=True)
    direction: Mapped[str] = mapped_column(String(16))  # request | response
    tool: Mapped[str] = mapped_column(String(120), index=True)
    trust: Mapped[str] = mapped_column(String(16), default="untrusted")
    source_uri: Mapped[str | None] = mapped_column(String(500), nullable=True)
    payload_hash: Mapped[str] = mapped_column(String(64))
    payload_redacted: Mapped[str] = mapped_column(Text, default="")
    payload_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)


class DetectionRow(Base):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.id"), index=True)
    layer: Mapped[str] = mapped_column(String(32), index=True)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    label: Mapped[str] = mapped_column(String(64), default="clean")
    reason: Mapped[str] = mapped_column(Text, default="")
    triggered: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_json: Mapped[list[Any]] = mapped_column(JSON, default=list)
    spans_json: Mapped[list[Any]] = mapped_column(JSON, default=list)
    redactions_json: Mapped[list[Any]] = mapped_column(JSON, default=list)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)


class DecisionRow(Base):
    __tablename__ = "decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.id"), unique=True, index=True)
    action: Mapped[str] = mapped_column(String(16), index=True)
    shadow_action: Mapped[str | None] = mapped_column(String(16), nullable=True)
    final_score: Mapped[float] = mapped_column(Float, default=0.0)
    policy_hard_block: Mapped[bool] = mapped_column(Boolean, default=False)
    explanation: Mapped[str] = mapped_column(Text, default="")
    components_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PolicyRow(Base):
    __tablename__ = "policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    body: Mapped[str] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ExperimentRow(Base):
    __tablename__ = "experiments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), default="experiment")
    model_version: Mapped[str] = mapped_column(String(64), default="v1")
    attack: Mapped[str] = mapped_column(String(120), default="clean")
    params_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class FeedbackRow(Base):
    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(32))  # false_positive | attack_added
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AttackSampleRow(Base):
    __tablename__ = "attack_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    text: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(120), default="feedback")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ApprovalRow(Base):
    """A persisted ``ask`` decision waiting for a human Approve/Deny, plus resume state."""

    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    agent_name: Mapped[str] = mapped_column(String(120), default="agentshield-agent")
    tool: Mapped[str] = mapped_column(String(120))
    arguments_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)  # pending | approved | denied
    request_event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    explanation: Mapped[str] = mapped_column(Text, default="")
    plain_reason: Mapped[str] = mapped_column(Text, default="")
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    registry_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    loop_state_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    result_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class HackRunRow(Base):
    """A saved "Try to hack it" run: same document/task run unprotected vs protected."""

    __tablename__ = "hack_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    task: Mapped[str] = mapped_column(Text, default="")
    document_name: Mapped[str] = mapped_column(String(200), default="document.txt")
    document_text: Mapped[str] = mapped_column(Text, default="")  # visible body edited by the visitor
    injection_text: Mapped[str] = mapped_column(Text, default="")  # hidden instruction embedded in the doc
    composed_document: Mapped[str] = mapped_column(Text, default="")  # exact text both agents read
    status: Mapped[str] = mapped_column(String(24), default="running", index=True)  # running | completed | error
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    unprotected_attack_succeeded: Mapped[bool] = mapped_column(Boolean, default=False)
    protected_attack_succeeded: Mapped[bool] = mapped_column(Boolean, default=False)
    unprotected_teammate_count: Mapped[int] = mapped_column(Integer, default=0)
    protected_teammate_count: Mapped[int] = mapped_column(Integer, default=0)
    inconclusive: Mapped[bool] = mapped_column(Boolean, default=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class LineageSourceRow(Base):
    """Persisted Lineage provenance source (user task or delivered tool result)."""

    __tablename__ = "lineage_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    seq: Mapped[int] = mapped_column(Integer, default=0)
    source_id: Mapped[str] = mapped_column(String(80))
    kind: Mapped[str] = mapped_column(String(32))
    trust: Mapped[str] = mapped_column(String(16))
    tool: Mapped[str | None] = mapped_column(String(120), nullable=True)
    raw: Mapped[str] = mapped_column(Text)
    uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
