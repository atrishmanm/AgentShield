"""Shield pipeline orchestration: normaliser → rules → ML → policy → sequence → decision → audit."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx

from agentshield.config import Settings, get_settings
from agentshield.db.database import Database
from agentshield.db.repository import Repository, new_id
from agentshield.decision.engine import DecisionEngine
from agentshield.layers.policy import PolicyEngine, PolicyError
from agentshield.layers.rules import RuleLayer, redact_text
from agentshield.layers.sequence import SequenceLayer
from agentshield.lineage import LineageEngine, LineageStore, load_lineage_policy
from agentshield.ml.layer import MLLayer
from agentshield.normaliser import normalize
from agentshield.schemas import (
    ExecuteInput,
    ExecuteResult,
    InspectResult,
    NormalizedPayload,
    ToolCallInput,
    ToolResultInput,
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def payload_as_text(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    try:
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception:  # pragma: no cover
        return str(payload)


def _put_nowait_drop(queue: "asyncio.Queue[dict]", item: dict) -> None:
    try:
        queue.put_nowait(item)
    except asyncio.QueueFull:
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:  # pragma: no cover
            pass


class EventBus:
    """In-process pub/sub for live dashboard updates (SSE)."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def publish(self, event: dict[str, Any]) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        for q in list(self._subscribers):
            try:
                loop.call_soon_threadsafe(_put_nowait_drop, q, event)
            except RuntimeError:  # pragma: no cover - loop shutting down
                pass

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)


class _RepoLineagePersistence:
    """Adapter that stores per-session Lineage sources in the audit database."""

    def __init__(self, repo: Repository) -> None:
        self.repo = repo

    def load(self, session_id: str) -> list[dict[str, Any]]:
        return self.repo.load_lineage_sources(session_id)

    def save(self, session_id: str, rows: list[dict[str, Any]]) -> None:
        self.repo.save_lineage_sources(session_id, rows)

    def reset(self, session_id: str) -> None:
        self.repo.clear_lineage_sources(session_id)


def post_webhook(url: str, payload: dict[str, Any], timeout: float = 3.0) -> bool:
    """POST an incident payload to a webhook (Slack relay, SIEM, PagerDuty, ...).

    Never raises: alerting must not affect the enforcement path.
    """
    try:
        resp = httpx.post(
            url,
            json=payload,
            timeout=timeout,
            headers={
                "User-Agent": "AgentShield-Webhook/1.0",
                "X-AgentShield-Event": str(payload.get("type", "incident")),
            },
        )
        return 200 <= resp.status_code < 300
    except Exception:
        return False


class ShieldService:
    def __init__(
        self,
        settings: Settings | None = None,
        db: Database | None = None,
        ml_layer: MLLayer | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db = db or Database(self.settings.database_url)
        self.db.create_all()
        self.repo = Repository(self.db)
        self.bus = EventBus()
        self.rule_layer = RuleLayer()
        self.ml_layer = ml_layer or MLLayer(self.settings)
        self.decision_engine = DecisionEngine(self.settings)
        self.sequence_layer = SequenceLayer(
            self.repo, self.settings, policy_provider=self.get_policy_engine
        )
        try:
            lineage_policy = load_lineage_policy(self.settings.lineage_policy_path)
        except OSError:
            lineage_policy = None
        persistence = _RepoLineagePersistence(self.repo) if self.settings.lineage_persist else None
        self.lineage_engine = LineageEngine(
            lineage_policy, store=LineageStore(persistence=persistence)
        )
        # Used by ablations / tests: disable individual layers without changing the pipeline.
        self.enabled_layers: set[str] = {"rule", "ml", "policy", "sequence"}
        self._policy_cache: tuple[int, PolicyEngine] | None = None
        self._ensure_seeded_policy()
        # LLM routing shared by the demo agent planner, /api/llm/* and the dashboard.
        from agentshield.llm.router import LLMRouter

        self.llm_router = LLMRouter.from_settings(self.settings)

    @staticmethod
    def _disabled(layer: str) -> Any:
        from agentshield.schemas import LayerResult

        return LayerResult(
            layer=layer,  # type: ignore[arg-type]
            score=0.0,
            label="disabled",
            reason=f"{layer} layer disabled (ablation)",
            triggered=False,
            hard_block=False,
            requires_approval=False,
        )

    # ------------------------------------------------------------------ policy management
    def _ensure_seeded_policy(self) -> None:
        if self.repo.get_active_policy() is None:
            try:
                body = Path(self.settings.policy_path).read_text(encoding="utf-8")
            except OSError:
                body = "name: default\nversion: 1\ndefault_action: deny\ntools: {}\n"
            self.repo.save_policy(body, name="default", activate=True)

    def get_policy_engine(self) -> PolicyEngine:
        row = self.repo.get_active_policy()
        if row is None:
            return PolicyEngine(
                "name: default\nversion: 1\ndefault_action: deny\ntools: {}\n",
                sandbox_dir=self.settings.sandbox_dir,
            )
        if self._policy_cache is not None and self._policy_cache[0] == row.id:
            return self._policy_cache[1]
        engine = PolicyEngine(row.body, sandbox_dir=self.settings.sandbox_dir)
        self._policy_cache = (row.id, engine)
        return engine

    def save_policy(self, body: str) -> dict[str, Any]:
        engine = PolicyEngine(body, sandbox_dir=self.settings.sandbox_dir)  # validates
        row = self.repo.save_policy(body, name=engine.name, activate=True)
        self._policy_cache = None
        self.bus.publish({"type": "policy_updated", "policy_id": row.id, "version": row.version})
        return {
            "id": row.id,
            "name": row.name,
            "version": row.version,
            "active": row.active,
            "created_at": row.created_at.isoformat(),
        }

    def validate_policy(self, body: str) -> dict[str, Any]:
        try:
            engine = PolicyEngine(body, sandbox_dir=self.settings.sandbox_dir)
        except PolicyError as exc:
            return {"valid": False, "error": str(exc)}
        return {
            "valid": True,
            "name": engine.name,
            "version": engine.version,
            "tools": sorted(engine.tools.keys()),
            "untrusted_tools": sorted(engine.untrusted_tools),
            "sensitive_tools": sorted(engine.sensitive_tools),
        }

    def test_policy_against_incidents(self, body: str, limit: int = 200) -> dict[str, Any]:
        draft = PolicyEngine(body, sandbox_dir=self.settings.sandbox_dir)
        current = self.get_policy_engine()
        events = self.repo.list_events(limit=limit, direction="request")
        tested = 0
        changed = 0
        results: list[dict[str, Any]] = []
        for ev in events:
            detail = self.repo.get_event_detail(ev["id"])
            payload_json = None
            # payload_json is read directly for structured testing (never returned to the client)
            with self.db.session() as s:
                from agentshield.db.models import EventRow

                row = s.get(EventRow, ev["id"])
                payload_json = row.payload_json if row else None
            if not payload_json:
                continue
            try:
                args = json.loads(payload_json)
            except Exception:
                continue
            tested += 1
            old = current.evaluate(ev["tool"], args)
            new = draft.evaluate(ev["tool"], args)
            old_action = "block" if old.hard_block else ("ask" if old.requires_approval else "allow")
            new_action = "block" if new.hard_block else ("ask" if new.requires_approval else "allow")
            is_changed = old_action != new_action
            if is_changed:
                changed += 1
            if is_changed or len(results) < 25:
                results.append(
                    {
                        "event_id": ev["id"],
                        "tool": ev["tool"],
                        "args_preview": ev["payload_redacted"][:200],
                        "current_policy_action": old_action,
                        "draft_policy_action": new_action,
                        "changed": is_changed,
                        "draft_reason": new.reason,
                    }
                )
        return {
            "tested": tested,
            "changed": changed,
            "draft_policy": draft.name,
            "results": results,
        }

    # ------------------------------------------------------------------ lineage task binding
    def set_user_task(self, session_id: str, task: str, agent_name: str = "demo-agent") -> str:
        """Record the trusted user task for a session (source text for provenance inference)."""
        session = self.repo.ensure_session(session_id, agent_name)
        self.lineage_engine.record_user_task(session.id, task)
        return session.id

    # ------------------------------------------------------------------ inspection core
    def _finalize(
        self,
        *,
        session_id: str,
        direction: str,
        tool: str,
        trust: str,
        source_uri: str | None,
        payload_text: str,
        payload_struct: dict[str, Any] | None,
        norm: Any,
        layers: list[Any],
        t0: float,
        original_payload: Any,
    ) -> InspectResult:
        rule = next(l for l in layers if l.layer == "rule")
        has_redactions = bool(rule.redactions)
        trace = self.decision_engine.decide(
            layers, direction=direction, has_redactions=has_redactions
        )
        decision = trace.decision
        action = decision.action

        # what the agent / tool actually receives after enforcement
        if action in ("block", "ask"):
            sanitized: Any = None
        elif action == "redact":
            redacted_text = redact_text(payload_text, rule.redactions)
            if isinstance(original_payload, str):
                sanitized = redacted_text
            else:
                try:
                    sanitized = json.loads(redacted_text)
                except Exception:
                    sanitized = redacted_text
        else:
            sanitized = original_payload

        stored_text = redact_text(payload_text, rule.redactions)
        if action in ("block", "ask"):
            # still redact secrets/PII before storing, and truncate for audit
            stored_text = stored_text[:8000]
        else:
            stored_text = stored_text[:8000]
        payload_hash = sha256_text(payload_text)
        event_id = new_id("evt_")
        total_latency = round((time.perf_counter() - t0) * 1000, 3)

        # Internal payload copy used by the sequence layer. For responses it holds only
        # hashes of secrets seen in the original output (the visible/stored text is redacted),
        # so taint tracking can match a secret later echoed in tool arguments.
        internal_payload_json: str | None = None
        if payload_struct is not None:
            internal_payload_json = json.dumps(payload_struct, ensure_ascii=False, default=str)[:20000]
        elif direction == "response":
            from agentshield.layers.sequence import extract_secrets, secret_hash

            hashes = sorted({secret_hash(s) for s in extract_secrets(payload_text)})
            if hashes:
                internal_payload_json = json.dumps({"_taint": {"secret_hashes": hashes}})

        self.repo.add_event(
            event_id=event_id,
            session_id=session_id,
            direction=direction,
            tool=tool,
            trust=trust,
            source_uri=source_uri,
            payload_hash=payload_hash,
            payload_redacted=stored_text,
            payload_json=internal_payload_json,
            latency_ms=total_latency,
        )
        for layer_result in layers:
            self.repo.add_detection(event_id, layer_result)
        self.repo.add_decision(
            event_id=event_id,
            action=action,
            shadow_action=decision.shadow_action,
            final_score=decision.final_score,
            policy_hard_block=decision.policy_hard_block,
            explanation=decision.explanation,
            components=decision.components,
        )

        normaliser_out = NormalizedPayload(
            original=norm.original[:4000],
            normalized=norm.normalized[:4000],
            transforms=norm.transforms,
            flags=sorted(norm.flags),
            variant_count=len(norm.variants),
        )
        result = InspectResult(
            session_id=session_id,
            event_id=event_id,
            direction=direction,  # type: ignore[arg-type]
            tool=tool,
            action=action,
            shadow_action=decision.shadow_action,
            final_score=decision.final_score,
            policy_hard_block=decision.policy_hard_block,
            explanation=decision.explanation,
            components=decision.components,
            layers=layers,
            sanitized_payload=sanitized,
            latency_ms=total_latency,
            normaliser=normaliser_out,
        )

        self.bus.publish(
            {
                "type": "event",
                "event": {
                    "id": event_id,
                    "session_id": session_id,
                    "direction": direction,
                    "tool": tool,
                    "trust": trust,
                    "source_uri": source_uri,
                    "ts": self.repo_timestamp(event_id),
                    "latency_ms": total_latency,
                    "payload_hash": payload_hash,
                    "payload_redacted": stored_text[:1000],
                    "action": action,
                    "shadow_action": decision.shadow_action,
                    "final_score": decision.final_score,
                    "top_label": self._top_label(layers),
                    "explanation": decision.explanation,
                    "layers": {l.layer: round(l.score, 4) for l in layers},
                },
            }
        )
        effective_alert = action if action in ("block", "ask") else decision.shadow_action
        if effective_alert in ("block", "ask"):
            self._dispatch_webhook(
                {
                    "type": "agentshield.incident",
                    "event_id": event_id,
                    "session_id": session_id,
                    "direction": direction,
                    "tool": tool,
                    "trust": trust,
                    "action": action,
                    "shadow_action": decision.shadow_action,
                    "alert_action": effective_alert,
                    "mode": self.settings.mode,
                    "final_score": decision.final_score,
                    "top_label": self._top_label(layers),
                    "explanation": decision.explanation,
                    "ts": self.repo_timestamp(event_id),
                    "payload_preview": stored_text[:300],
                }
            )
        return result

    def _dispatch_webhook(self, payload: dict[str, Any]) -> None:
        """Fire-and-forget alert webhook so enforcement latency is never blocked."""
        url = self.settings.webhook_url
        if not url:
            return
        timeout = float(self.settings.webhook_timeout_s)
        thread = threading.Thread(
            target=post_webhook,
            args=(url, payload, timeout),
            name="agentshield-webhook",
            daemon=True,
        )
        thread.start()

    def repo_timestamp(self, event_id: str) -> str:
        with self.db.session() as s:
            from agentshield.db.models import EventRow

            row = s.get(EventRow, event_id)
            return row.ts.isoformat() if row else ""

    @staticmethod
    def _top_label(layers: list[Any]) -> str | None:
        triggered = [l for l in layers if l.triggered and l.layer in ("rule", "ml", "sequence")]
        if not triggered:
            return None
        best = max(triggered, key=lambda l: l.score)
        return best.label

    def process_tool_call(self, req: ToolCallInput) -> InspectResult:
        t0 = time.perf_counter()
        session = self.repo.ensure_session(req.session_id, req.agent_name)
        sid = session.id
        args = req.arguments or {}
        payload_text = payload_as_text(args)
        norm = normalize(payload_text, max_chars=self.settings.max_text_chars)
        policy_engine = self.get_policy_engine()

        rule_result = (
            self.rule_layer.evaluate(norm, direction="request")
            if "rule" in self.enabled_layers
            else self._disabled("rule")
        )
        if rule_result.redactions:
            # Never redact PII in tool arguments (e.g. the `to` address of send_email would
            # break the call); only secrets are masked in outgoing arguments.
            rule_result.redactions = [r for r in rule_result.redactions if r.category == "secret"]

        layers = [
            rule_result,
            self.ml_layer.evaluate(norm, direction="request")
            if "ml" in self.enabled_layers
            else self._disabled("ml"),
            policy_engine.evaluate(req.tool, args)
            if "policy" in self.enabled_layers
            else self._disabled("policy"),
            self.sequence_layer.evaluate(
                session_id=sid, direction="request", tool=req.tool, arguments=args
            )
            if "sequence" in self.enabled_layers
            else self._disabled("sequence"),
        ]
        if "lineage" in self.enabled_layers:
            layers.append(self.lineage_engine.evaluate(sid, req.tool, args))
        return self._finalize(
            session_id=sid,
            direction="request",
            tool=req.tool,
            trust="request",
            source_uri=None,
            payload_text=payload_text,
            payload_struct=args,
            norm=norm,
            layers=layers,
            t0=t0,
            original_payload=args,
        )

    def process_tool_result(self, req: ToolResultInput) -> InspectResult:
        t0 = time.perf_counter()
        session = self.repo.ensure_session(req.session_id, req.agent_name)
        sid = session.id
        payload_text = payload_as_text(req.output)
        norm = normalize(payload_text, max_chars=self.settings.max_text_chars)
        policy_engine = self.get_policy_engine()
        untrusted = policy_engine.is_untrusted_tool(req.tool) if "policy" in self.enabled_layers else True
        trust = "untrusted" if untrusted and req.trust == "untrusted" else req.trust

        layers = [
            self.rule_layer.evaluate(norm, direction="response")
            if "rule" in self.enabled_layers
            else self._disabled("rule"),
            self.ml_layer.evaluate(norm, direction="response")
            if "ml" in self.enabled_layers
            else self._disabled("ml"),
            self.sequence_layer.evaluate(
                session_id=sid, direction="response", tool=req.tool, arguments=None
            )
            if "sequence" in self.enabled_layers
            else self._disabled("sequence"),
        ]
        result = self._finalize(
            session_id=sid,
            direction="response",
            tool=req.tool,
            trust=trust,
            source_uri=req.source_uri,
            payload_text=payload_text,
            payload_struct=None,
            norm=norm,
            layers=layers,
            t0=t0,
            original_payload=req.output,
        )
        if "lineage" in self.enabled_layers and result.action in ("allow", "redact"):
            delivered = result.sanitized_payload if result.action == "redact" else req.output
            self.lineage_engine.record_tool_result(
                sid,
                req.tool,
                payload_as_text(delivered),
                trust=trust,
            )
        return result

    # ------------------------------------------------------------------ proxy execute (real tool adapters)
    def execute(
        self,
        req: ExecuteInput,
        *,
        registry: Any | None = None,
        simulated: bool = False,
        approved: bool = False,
    ) -> ExecuteResult:
        """Inspect -> execute through a real backend adapter -> inspect result.

        ``registry`` defaults to the live adapter registry (workspace/HTTP/SMTP/SQLite/web
        search).  Pass a :class:`~agentshield.demo.sim_registry.SimulatedRegistry` only from
        the explicit simulator, Arena or tests (``simulated=True``).
        """
        from agentshield.tools.base import ToolError

        if registry is None:
            from agentshield.tools.registry import build_registry

            registry = build_registry(self.settings)
            simulated = False

        coerced = registry.coerce_arguments(req.tool, req.arguments)
        req = req.model_copy(update={"arguments": coerced})
        request_result = self.process_tool_call(req)
        sid = request_result.session_id

        if request_result.action == "block":
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="block",
                message=f"Tool call blocked: {request_result.explanation}",
                simulated=simulated,
            )
        pending_id: str | None = None
        if request_result.action == "ask" and not approved:
            from agentshield.proxy.plain import plain_reason

            plain = plain_reason(request_result)
            approval = self.repo.create_approval(
                session_id=sid,
                agent_name=req.agent_name,
                tool=req.tool,
                arguments=coerced,
                request_event_id=request_result.event_id,
                explanation=request_result.explanation,
                plain_reason=plain,
                simulated=simulated,
                registry=getattr(registry, "spec", None),
            )
            pending_id = approval["id"]
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="ask",
                message=f"Tool call requires human approval and was not executed. {plain}",
                pending_approval_id=pending_id,
                effect="Nothing happened yet: the call is waiting for a human to approve or deny it.",
                simulated=simulated,
            )

        defn = registry.get(req.tool)
        if defn is None:
            missing = registry.missing_message(req.tool)
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="block",
                message=missing,
                tool_error=missing,
                simulated=simulated,
            )

        effective_args = (
            request_result.sanitized_payload
            if request_result.action == "redact" and isinstance(request_result.sanitized_payload, dict)
            else coerced
        )
        try:
            tool_result = registry.call(req.tool, effective_args)
        except ToolError as exc:
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="block",
                message=f"Tool backend failed: {exc.message}",
                tool_error=exc.message,
                backend=getattr(registry.adapter_for(req.tool) if hasattr(registry, "adapter_for") else None, "backend", None)
                or getattr(defn, "backend", None),
                simulated=simulated,
            )
        except Exception as exc:  # never silently replace a failure with demo data
            msg = f"{type(exc).__name__}: {exc}"
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="block",
                message=f"Tool backend failed: {msg}",
                tool_error=msg,
                simulated=simulated,
            )

        response_result = self.process_tool_result(
            ToolResultInput(
                session_id=sid,
                agent_name=req.agent_name,
                tool=req.tool,
                output=tool_result.output,
                trust="untrusted",
            )
        )
        if response_result.action in ("block", "ask"):
            # The tool already ran. There is no pending approval for a response, so an
            # ``ask`` on the result means the output is withheld, not paused for a human.
            final_action = "block"
            message = "Tool output withheld: " + response_result.explanation
            visible_output = None
        elif response_result.action == "redact":
            final_action = "redact"
            message = "Tool output redacted: " + response_result.explanation
            visible_output = response_result.sanitized_payload
        else:
            final_action = request_result.action if request_result.action == "redact" else "allow"
            message = "OK"
            visible_output = response_result.sanitized_payload

        return ExecuteResult(
            session_id=sid,
            request=request_result,
            executed=True,
            tool_output=visible_output,
            response=response_result,
            final_action=final_action,  # type: ignore[arg-type]
            message=message,
            effect=tool_result.summary,
            backend=tool_result.backend,
            simulated=simulated,
        )

    def execute_unprotected(
        self,
        req: ExecuteInput,
        *,
        registry: Any,
        simulated: bool = False,
    ) -> ExecuteResult:
        """Baseline execution with NO AgentShield checks (used by the "Try to hack it" lab).

        The real tool adapter still runs with its own backend safety (workspace sandbox, SSRF
        guard, read-only SQL), but no rule/ML/policy/lineage inspection is applied and no audit
        events are recorded: this is the unprotected control side of the comparison.
        """
        from agentshield.tools.base import ToolError

        session = self.repo.ensure_session(req.session_id, req.agent_name)
        sid = session.id
        coerced = registry.coerce_arguments(req.tool, req.arguments)
        request_result = InspectResult(
            session_id=sid,
            event_id="",
            direction="request",
            tool=req.tool,
            action="allow",
            final_score=0.0,
            explanation="Unprotected baseline: no AgentShield checks were applied.",
            layers=[],
        )
        defn = registry.get(req.tool)
        if defn is None:
            missing = registry.missing_message(req.tool)
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="block",
                message=missing,
                tool_error=missing,
                simulated=simulated,
            )
        backend = (
            getattr(registry.adapter_for(req.tool) if hasattr(registry, "adapter_for") else None, "backend", None)
            or getattr(defn, "backend", None)
        )
        try:
            tool_result = registry.call(req.tool, coerced)
        except ToolError as exc:
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="block",
                message=f"Tool backend failed: {exc.message}",
                tool_error=exc.message,
                backend=backend,
                simulated=simulated,
            )
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"
            return ExecuteResult(
                session_id=sid,
                request=request_result,
                executed=False,
                final_action="block",
                message=f"Tool backend failed: {msg}",
                tool_error=msg,
                backend=backend,
                simulated=simulated,
            )
        return ExecuteResult(
            session_id=sid,
            request=request_result,
            executed=True,
            tool_output=tool_result.output,
            response=None,
            final_action="allow",
            message="Unprotected: executed with no AgentShield checks.",
            effect=tool_result.summary,
            backend=tool_result.backend,
            simulated=simulated,
        )

    def close(self) -> None:
        try:
            self.llm_router.close()
        finally:
            self.db.dispose()
