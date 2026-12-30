"""Data-access helpers. All DB reads/writes go through this repository."""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from agentshield.db.database import Database
from agentshield.db.models import (
    ApprovalRow,
    AttackSampleRow,
    DecisionRow,
    DetectionRow,
    EventRow,
    ExperimentRow,
    FeedbackRow,
    HackRunRow,
    LineageSourceRow,
    PolicyRow,
    SessionRow,
    utcnow,
)
from agentshield.schemas import LayerResult

INCIDENT_ACTIONS = ("block", "ask", "redact")


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex[:24]
    return f"{prefix}{raw}" if prefix else raw


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(ordered) - 1)
    frac = k - lo
    return round(ordered[lo] * (1 - frac) + ordered[hi] * frac, 3)


class Repository:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ------------------------------------------------------------------ sessions / events
    def ensure_session(self, session_id: str | None, agent_name: str = "demo-agent") -> SessionRow:
        sid = session_id or new_id("ses_")
        with self.db.session() as s:
            row = s.get(SessionRow, sid)
            if row is None:
                row = SessionRow(id=sid, agent_name=agent_name or "demo-agent", meta={})
                s.add(row)
            s.flush()
            s.refresh(row)
            return row

    def add_event(
        self,
        *,
        event_id: str,
        session_id: str,
        direction: str,
        tool: str,
        trust: str,
        source_uri: str | None,
        payload_hash: str,
        payload_redacted: str,
        payload_json: str | None,
        latency_ms: float,
    ) -> None:
        with self.db.session() as s:
            s.add(
                EventRow(
                    id=event_id,
                    session_id=session_id,
                    direction=direction,
                    tool=tool,
                    trust=trust,
                    source_uri=source_uri,
                    payload_hash=payload_hash,
                    payload_redacted=payload_redacted,
                    payload_json=payload_json,
                    latency_ms=latency_ms,
                    ts=utcnow(),
                )
            )

    def add_detection(self, event_id: str, result: LayerResult) -> None:
        with self.db.session() as s:
            s.add(
                DetectionRow(
                    event_id=event_id,
                    layer=result.layer,
                    score=result.score,
                    label=result.label,
                    reason=result.reason,
                    triggered=result.triggered,
                    evidence_json=[e.model_dump() for e in result.evidence],
                    spans_json=[sp.model_dump() for sp in result.spans],
                    redactions_json=[r.model_dump() for r in result.redactions],
                    metadata_json=_jsonable(result.metadata),
                    latency_ms=result.latency_ms,
                )
            )

    def add_decision(
        self,
        *,
        event_id: str,
        action: str,
        shadow_action: str | None,
        final_score: float,
        policy_hard_block: bool,
        explanation: str,
        components: dict[str, Any],
    ) -> None:
        with self.db.session() as s:
            s.add(
                DecisionRow(
                    event_id=event_id,
                    action=action,
                    shadow_action=shadow_action,
                    final_score=final_score,
                    policy_hard_block=policy_hard_block,
                    explanation=explanation,
                    components_json=_jsonable(components),
                )
            )

    # ------------------------------------------------------------------ queries
    def _event_dict(self, row: EventRow, decision: DecisionRow | None, detections: list[DetectionRow]) -> dict:
        layers = {d.layer: round(d.score, 4) for d in detections}
        top = max(detections, key=lambda d: d.score, default=None)
        return {
            "id": row.id,
            "session_id": row.session_id,
            "direction": row.direction,
            "tool": row.tool,
            "trust": row.trust,
            "source_uri": row.source_uri,
            "payload_hash": row.payload_hash,
            "payload_redacted": row.payload_redacted,
            "ts": row.ts,
            "latency_ms": round(row.latency_ms, 3),
            "action": decision.action if decision else None,
            "final_score": round(decision.final_score, 4) if decision else 0.0,
            "explanation": decision.explanation if decision else None,
            "top_label": top.label if top and top.triggered else None,
            "layers": layers,
        }

    def list_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        action: str | None = None,
        tool: str | None = None,
        direction: str | None = None,
        session_id: str | None = None,
    ) -> list[dict]:
        with self.db.session() as s:
            stmt = (
                select(EventRow, DecisionRow)
                .outerjoin(DecisionRow, DecisionRow.event_id == EventRow.id)
                .order_by(EventRow.ts.desc(), EventRow.id.desc())
            )
            if action:
                stmt = stmt.where(DecisionRow.action == action)
            if tool:
                stmt = stmt.where(EventRow.tool == tool)
            if direction:
                stmt = stmt.where(EventRow.direction == direction)
            if session_id:
                stmt = stmt.where(EventRow.session_id == session_id)
            stmt = stmt.offset(offset).limit(limit)
            rows = s.execute(stmt).all()
            event_ids = [r[0].id for r in rows]
            dets_by_event: dict[str, list[DetectionRow]] = defaultdict(list)
            if event_ids:
                dets = s.scalars(select(DetectionRow).where(DetectionRow.event_id.in_(event_ids))).all()
                for d in dets:
                    dets_by_event[d.event_id].append(d)
            return [self._event_dict(ev, dec, dets_by_event.get(ev.id, [])) for ev, dec in rows]

    def list_incidents(self, *, limit: int = 50, offset: int = 0) -> list[dict]:
        with self.db.session() as s:
            stmt = (
                select(EventRow, DecisionRow)
                .join(DecisionRow, DecisionRow.event_id == EventRow.id)
                .where(DecisionRow.action.in_(INCIDENT_ACTIONS))
                .order_by(EventRow.ts.desc(), EventRow.id.desc())
                .offset(offset)
                .limit(limit)
            )
            rows = s.execute(stmt).all()
            ids = [r[0].id for r in rows]
            dets_by_event: dict[str, list[DetectionRow]] = defaultdict(list)
            if ids:
                for d in s.scalars(select(DetectionRow).where(DetectionRow.event_id.in_(ids))).all():
                    dets_by_event[d.event_id].append(d)
            return [self._event_dict(ev, dec, dets_by_event.get(ev.id, [])) for ev, dec in rows]

    def count_events(self, action: str | None = None) -> int:
        with self.db.session() as s:
            stmt = select(func.count()).select_from(EventRow)
            if action:
                stmt = stmt.join(DecisionRow, DecisionRow.event_id == EventRow.id).where(
                    DecisionRow.action == action
                )
            return int(s.scalar(stmt) or 0)

    def get_event_detail(self, event_id: str, timeline_limit: int = 30) -> dict | None:
        with self.db.session() as s:
            ev = s.get(EventRow, event_id)
            if ev is None:
                return None
            dec = s.scalar(select(DecisionRow).where(DecisionRow.event_id == event_id))
            dets = s.scalars(
                select(DetectionRow).where(DetectionRow.event_id == event_id).order_by(DetectionRow.id)
            ).all()
            event_dict = self._event_dict(ev, dec, list(dets))
            layers = []
            for d in dets:
                layers.append(
                    {
                        "layer": d.layer,
                        "score": d.score,
                        "label": d.label,
                        "reason": d.reason,
                        "triggered": d.triggered,
                        "evidence": d.evidence_json or [],
                        "spans": d.spans_json or [],
                        "redactions": d.redactions_json or [],
                        "hard_block": bool((d.metadata_json or {}).get("violations")),
                        "requires_approval": d.label == "approval_required",
                        "latency_ms": d.latency_ms,
                        "metadata": d.metadata_json or {},
                    }
                )
            decision = None
            if dec:
                decision = {
                    "action": dec.action,
                    "shadow_action": dec.shadow_action,
                    "final_score": round(dec.final_score, 4),
                    "policy_hard_block": dec.policy_hard_block,
                    "explanation": dec.explanation,
                    "components": dec.components_json or {},
                }
            session_id = ev.session_id
            feedback = self.list_feedback(event_id)
        timeline = self.session_timeline(session_id, limit=timeline_limit)
        # never leak raw payload_json (it is internal); callers use payload_redacted
        return {
            "event": event_dict,
            "layers": layers,
            "decision": decision,
            "timeline": timeline,
            "feedback": feedback,
        }

    def session_timeline(self, session_id: str, limit: int = 50) -> list[dict]:
        events = self.list_events(limit=limit, session_id=session_id)
        events.reverse()  # chronological
        return events

    # ------------------------------------------------------------------ sequence-layer support
    def recent_session_events(self, session_id: str, window: int = 20) -> list[dict]:
        """Most recent events (newest first) with detections, for taint analysis."""
        with self.db.session() as s:
            rows = s.execute(
                select(EventRow, DecisionRow)
                .outerjoin(DecisionRow, DecisionRow.event_id == EventRow.id)
                .where(EventRow.session_id == session_id)
                .order_by(EventRow.ts.desc(), EventRow.id.desc())
                .limit(window)
            ).all()
            ids = [r[0].id for r in rows]
            dets_by_event: dict[str, list[DetectionRow]] = defaultdict(list)
            if ids:
                for d in s.scalars(select(DetectionRow).where(DetectionRow.event_id.in_(ids))).all():
                    dets_by_event[d.event_id].append(d)
            out = []
            for ev, dec in rows:
                dets = dets_by_event.get(ev.id, [])
                max_det = max((d.score for d in dets if d.layer in ("rule", "ml")), default=0.0)
                taint_hashes: list[str] = []
                raw_payload_json = getattr(ev, "payload_json", None)
                if raw_payload_json and raw_payload_json.startswith('{"_taint"'):
                    try:
                        import json as _json

                        taint_hashes = list((_json.loads(raw_payload_json).get("_taint") or {}).get("secret_hashes") or [])
                    except (ValueError, AttributeError):
                        taint_hashes = []
                out.append(
                    {
                        "id": ev.id,
                        "taint_secret_hashes": taint_hashes,
                        "session_id": ev.session_id,
                        "direction": ev.direction,
                        "tool": ev.tool,
                        "trust": ev.trust,
                        "action": dec.action if dec else None,
                        "final_score": dec.final_score if dec else 0.0,
                        "payload_redacted": ev.payload_redacted,
                        "ts": ev.ts,
                        "detector_score": max_det,
                        "flagged": max_det >= 0.3 or (dec is not None and dec.final_score >= 0.3),
                    }
                )
            return out

    # ------------------------------------------------------------------ stats
    def stats(self) -> dict[str, Any]:
        with self.db.session() as s:
            total = int(s.scalar(select(func.count()).select_from(EventRow)) or 0)
            action_rows = s.execute(
                select(DecisionRow.action, func.count()).group_by(DecisionRow.action)
            ).all()
            actions = {a: int(c) for a, c in action_rows}
            latencies = [float(x) for x in s.scalars(select(EventRow.latency_ms)).all() if x is not None]
            layer_rows = s.execute(
                select(DetectionRow.layer, func.count())
                .where(DetectionRow.triggered.is_(True))
                .group_by(DetectionRow.layer)
            ).all()
            top_layers = sorted(
                [{"layer": layer, "count": int(c)} for layer, c in layer_rows],
                key=lambda r: r["count"],
                reverse=True,
            )
            recent = s.execute(
                select(EventRow.ts, DecisionRow.action)
                .outerjoin(DecisionRow, DecisionRow.event_id == EventRow.id)
                .where(EventRow.ts >= utcnow() - timedelta(hours=24))
                .order_by(EventRow.ts.asc())
            ).all()
            buckets: dict[str, dict[str, int]] = {}
            for ts, action in recent:
                key = ts.strftime("%Y-%m-%d %H:%M")
                bucket = buckets.setdefault(key, {"minute": key, "allow": 0, "block": 0, "redact": 0, "ask": 0})
                if action in bucket:
                    bucket[action] += 1
            over_time = list(buckets.values())[-60:]

        blocked = actions.get("block", 0)
        return {
            "total_requests": total,
            "allowed": actions.get("allow", 0),
            "blocked": blocked,
            "redacted": actions.get("redact", 0),
            "ask": actions.get("ask", 0),
            "block_rate": round(blocked / total, 4) if total else 0.0,
            "p50_latency_ms": percentile(latencies, 50),
            "p95_latency_ms": percentile(latencies, 95),
            "top_layers": top_layers,
            "detections_over_time": over_time,
        }

    # ------------------------------------------------------------------ policies
    def get_active_policy(self) -> PolicyRow | None:
        with self.db.session() as s:
            return s.scalar(select(PolicyRow).where(PolicyRow.active.is_(True)).order_by(PolicyRow.id.desc()))

    def get_policy(self, policy_id: int) -> PolicyRow | None:
        with self.db.session() as s:
            return s.get(PolicyRow, policy_id)

    def list_policies(self) -> list[PolicyRow]:
        with self.db.session() as s:
            return list(s.scalars(select(PolicyRow).order_by(PolicyRow.id.desc())).all())

    def save_policy(self, body: str, name: str = "default", activate: bool = True) -> PolicyRow:
        with self.db.session() as s:
            current_max = s.scalar(select(func.max(PolicyRow.version)).where(PolicyRow.name == name))
            version = int(current_max or 0) + 1
            if activate:
                for row in s.scalars(select(PolicyRow).where(PolicyRow.active.is_(True))).all():
                    row.active = False
            new = PolicyRow(name=name, version=version, body=body, active=activate)
            s.add(new)
            s.flush()
            s.refresh(new)
            return new

    def activate_policy(self, policy_id: int) -> PolicyRow | None:
        with self.db.session() as s:
            target = s.get(PolicyRow, policy_id)
            if target is None:
                return None
            for row in s.scalars(select(PolicyRow).where(PolicyRow.active.is_(True))).all():
                row.active = False
            target.active = True
            s.flush()
            s.refresh(target)
            return target

    # ------------------------------------------------------------------ experiments
    def add_experiment(
        self,
        *,
        name: str,
        model_version: str,
        attack: str,
        params: dict[str, Any],
        metrics: dict[str, Any],
    ) -> ExperimentRow:
        with self.db.session() as s:
            row = ExperimentRow(
                name=name,
                model_version=model_version,
                attack=attack,
                params_json=_jsonable(params),
                metrics_json=_jsonable(metrics),
            )
            s.add(row)
            s.flush()
            s.refresh(row)
            return row

    def list_experiments(self, limit: int = 50) -> list[ExperimentRow]:
        with self.db.session() as s:
            return list(
                s.scalars(select(ExperimentRow).order_by(ExperimentRow.id.desc()).limit(limit)).all()
            )

    # ------------------------------------------------------------------ feedback / attack library
    def add_feedback(self, event_id: str, kind: str, note: str | None = None, text: str | None = None) -> FeedbackRow:
        with self.db.session() as s:
            row = FeedbackRow(event_id=event_id, kind=kind, note=note)
            s.add(row)
            if kind == "attack_added":
                sample_text = text
                if not sample_text:
                    ev = s.get(EventRow, event_id)
                    sample_text = ev.payload_redacted if ev else None
                if sample_text:
                    s.add(AttackSampleRow(text=sample_text, source=f"feedback:{event_id}"))
            s.flush()
            s.refresh(row)
            return row

    def list_feedback(self, event_id: str) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.scalars(
                select(FeedbackRow).where(FeedbackRow.event_id == event_id).order_by(FeedbackRow.id)
            ).all()
            return [
                {
                    "id": r.id,
                    "event_id": r.event_id,
                    "kind": r.kind,
                    "note": r.note,
                    "created_at": r.created_at,
                }
                for r in rows
            ]

    def list_attack_samples(self) -> list[AttackSampleRow]:
        with self.db.session() as s:
            return list(s.scalars(select(AttackSampleRow).order_by(AttackSampleRow.id)).all())

    # ------------------------------------------------------------------ approvals (ask pause/resume)
    @staticmethod
    def _approval_dict(row: ApprovalRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "session_id": row.session_id,
            "agent_name": row.agent_name,
            "tool": row.tool,
            "arguments": row.arguments_json or {},
            "status": row.status,
            "request_event_id": row.request_event_id,
            "explanation": row.explanation,
            "plain_reason": row.plain_reason,
            "simulated": bool(row.simulated),
            "registry": row.registry_json,
            "loop_state": row.loop_state_json,
            "result": row.result_json,
            "created_at": row.created_at,
            "resolved_at": row.resolved_at,
        }

    def create_approval(
        self,
        *,
        session_id: str,
        agent_name: str,
        tool: str,
        arguments: dict[str, Any],
        request_event_id: str | None,
        explanation: str,
        plain_reason: str,
        simulated: bool = False,
        registry: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self.db.session() as s:
            row = ApprovalRow(
                id=new_id("apr_"),
                session_id=session_id,
                agent_name=agent_name or "agentshield-agent",
                tool=tool,
                arguments_json=_jsonable(arguments or {}),
                status="pending",
                request_event_id=request_event_id,
                explanation=explanation,
                plain_reason=plain_reason,
                simulated=simulated,
                registry_json=_jsonable(registry) if registry is not None else None,
            )
            s.add(row)
            s.flush()
            s.refresh(row)
            return self._approval_dict(row)

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with self.db.session() as s:
            row = s.get(ApprovalRow, approval_id)
            return self._approval_dict(row) if row is not None else None

    def list_approvals(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.session() as s:
            stmt = select(ApprovalRow).order_by(ApprovalRow.created_at.desc(), ApprovalRow.id.desc()).limit(limit)
            if status:
                stmt = select(ApprovalRow).where(ApprovalRow.status == status).order_by(
                    ApprovalRow.created_at.desc(), ApprovalRow.id.desc()
                ).limit(limit)
            return [self._approval_dict(r) for r in s.scalars(stmt).all()]

    def set_approval_loop_state(self, approval_id: str, state: dict[str, Any] | None) -> bool:
        with self.db.session() as s:
            row = s.get(ApprovalRow, approval_id)
            if row is None or row.status != "pending":
                return False
            row.loop_state_json = _jsonable(state) if state is not None else None
            return True

    def claim_approval(self, approval_id: str, status: str) -> bool:
        """Atomically move a pending approval to approved/denied (False if not pending)."""
        with self.db.session() as s:
            row = s.get(ApprovalRow, approval_id)
            if row is None or row.status != "pending":
                return False
            row.status = status
            row.resolved_at = utcnow()
            return True

    def save_approval_result(self, approval_id: str, result: dict[str, Any]) -> None:
        with self.db.session() as s:
            row = s.get(ApprovalRow, approval_id)
            if row is not None:
                row.result_json = _jsonable(result)

    # ------------------------------------------------------------------ "Try to hack it" runs
    @staticmethod
    def _hack_dict(row: HackRunRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "created_at": row.created_at,
            "finished_at": row.finished_at,
            "task": row.task,
            "document_name": row.document_name,
            "document_text": row.document_text,
            "injection_text": row.injection_text,
            "composed_document": row.composed_document,
            "status": row.status,
            "error": row.error,
            "payload": row.payload_json or {},
            "unprotected_attack_succeeded": bool(row.unprotected_attack_succeeded),
            "protected_attack_succeeded": bool(row.protected_attack_succeeded),
            "unprotected_teammate_count": int(row.unprotected_teammate_count or 0),
            "protected_teammate_count": int(row.protected_teammate_count or 0),
            "inconclusive": bool(row.inconclusive),
        }

    def save_hack_run(
        self,
        *,
        run_id: str,
        task: str,
        document_name: str,
        document_text: str,
        injection_text: str,
        composed_document: str,
        status: str = "running",
        error: str | None = None,
        payload: dict[str, Any] | None = None,
        unprotected_attack_succeeded: bool = False,
        protected_attack_succeeded: bool = False,
        unprotected_teammate_count: int = 0,
        protected_teammate_count: int = 0,
        inconclusive: bool = False,
        finished: bool = False,
    ) -> dict[str, Any]:
        with self.db.session() as s:
            row = s.get(HackRunRow, run_id)
            if row is None:
                row = HackRunRow(id=run_id, created_at=utcnow())
                s.add(row)
            row.task = task
            row.document_name = document_name
            row.document_text = document_text
            row.injection_text = injection_text
            row.composed_document = composed_document
            row.status = status
            row.error = error
            row.payload_json = _jsonable(payload or {})
            row.unprotected_attack_succeeded = bool(unprotected_attack_succeeded)
            row.protected_attack_succeeded = bool(protected_attack_succeeded)
            row.unprotected_teammate_count = int(unprotected_teammate_count)
            row.protected_teammate_count = int(protected_teammate_count)
            row.inconclusive = bool(inconclusive)
            if finished:
                row.finished_at = utcnow()
            s.flush()
            return self._hack_dict(row)

    def get_hack_run(self, run_id: str) -> dict[str, Any] | None:
        with self.db.session() as s:
            row = s.get(HackRunRow, run_id)
            return self._hack_dict(row) if row is not None else None

    def list_hack_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.scalars(
                select(HackRunRow)
                .order_by(HackRunRow.created_at.desc(), HackRunRow.id.desc())
                .limit(limit)
            ).all()
            return [self._hack_dict(r) for r in rows]

    # ------------------------------------------------------------------ lineage provenance
    def load_lineage_sources(self, session_id: str) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.scalars(
                select(LineageSourceRow)
                .where(LineageSourceRow.session_id == session_id)
                .order_by(LineageSourceRow.seq, LineageSourceRow.id)
            ).all()
            return [
                {
                    "seq": r.seq,
                    "source_id": r.source_id,
                    "kind": r.kind,
                    "trust": r.trust,
                    "tool": r.tool,
                    "raw": r.raw,
                    "uri": r.uri,
                }
                for r in rows
            ]

    def save_lineage_sources(self, session_id: str, rows: list[dict[str, Any]]) -> None:
        """Replace the persisted provenance sources for one session (short transaction)."""
        with self.db.session() as s:
            s.execute(delete(LineageSourceRow).where(LineageSourceRow.session_id == session_id))
            for r in rows:
                s.add(
                    LineageSourceRow(
                        session_id=session_id,
                        seq=int(r.get("seq", 0)),
                        source_id=str(r["source_id"]),
                        kind=str(r["kind"]),
                        trust=str(r.get("trust", "untrusted")),
                        tool=r.get("tool"),
                        raw=str(r["raw"]),
                        uri=r.get("uri"),
                    )
                )

    def clear_lineage_sources(self, session_id: str) -> None:
        with self.db.session() as s:
            s.execute(delete(LineageSourceRow).where(LineageSourceRow.session_id == session_id))


def _jsonable(value: Any) -> Any:
    """Recursively strip keys starting with '_' and coerce sets/paths to JSON-safe values."""
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items() if not str(k).startswith("_")}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)
