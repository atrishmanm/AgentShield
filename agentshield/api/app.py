"""FastAPI application: proxy API, audit/incident API, policy editor API, ModelGuard lab API, SSE."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse

from agentshield import __version__
from agentshield.config import Settings, get_settings
from agentshield.proxy.mcp import MCPAdapter
from agentshield.proxy.service import ShieldService
from agentshield.schemas import (
    AgentRunInput,
    ApprovalResumeInput,
    DemoAgentInput,
    DemoRouteInput,
    EventOut,
    ExecuteInput,
    ExecuteResult,
    FeedbackInput,
    HackRunInput,
    IncidentDetail,
    InspectResult,
    LabRunInput,
    LLMChatInput,
    PolicyDraft,
    PolicyTestInput,
    ToolCallInput,
    ToolResultInput,
)


def _iso(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def create_app(settings: Settings | None = None, service: ShieldService | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        svc = service or ShieldService(settings)
        app.state.service = svc
        svc.bus.bind_loop(asyncio.get_running_loop())
        try:
            yield
        finally:
            svc.close()

    app = FastAPI(title="AgentShield", version=__version__, lifespan=lifespan)

    # API-key auth is enforced by default and fails closed when no key is configured.
    # Registered BEFORE CORS so CORS remains the outermost layer and 401 responses still
    # carry CORS headers for browser clients.
    if settings.auth_enabled:
        valid_keys = settings.api_key_list
        public_paths = {"/api/health", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}

        @app.middleware("http")
        async def api_key_auth(request: Request, call_next):
            if request.method == "OPTIONS" or request.url.path in public_paths:
                return await call_next(request)
            if not valid_keys:
                return JSONResponse(
                    {
                        "detail": (
                            "API authentication is required but no API keys are configured. "
                            "Set AGENTSHIELD_API_KEYS on the API (and AGENTSHIELD_API_KEY on the "
                            "dashboard server), or explicitly set AGENTSHIELD_AUTH_REQUIRED=false "
                            "for a trusted local-only deployment."
                        )
                    },
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            supplied = (request.headers.get("x-api-key") or "").strip()
            if not supplied:
                auth_header = request.headers.get("authorization") or ""
                if auth_header.lower().startswith("bearer "):
                    supplied = auth_header[7:].strip()
            if not supplied or not any(secrets.compare_digest(supplied, key) for key in valid_keys):
                return JSONResponse(
                    {
                        "detail": "Missing or invalid API key. Send X-API-Key or Authorization: Bearer <key>."
                    },
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            return await call_next(request)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list or ["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def svc(request: Request) -> ShieldService:
        return request.app.state.service

    from agentshield.hack.lab import HackLab

    hack_lab = HackLab()
    app.state.hack_lab = hack_lab

    # ------------------------------------------------------------------ health
    @app.get("/api/health")
    def health(request: Request) -> dict[str, Any]:
        s = svc(request)
        policy_row = s.repo.get_active_policy()
        return {
            "status": "ok",
            "version": __version__,
            "mode": s.settings.mode,
            "ml_model_version": s.ml_layer.model_version_label,
            "policy": f"{policy_row.name} v{policy_row.version}" if policy_row else None,
            "auth_enabled": s.settings.auth_enabled,
            "auth_configured": s.settings.auth_configured,
            "webhook_configured": bool(s.settings.webhook_url),
            "llm": s.llm_router.summary(),
            "demo_allow_reset": s.settings.demo_allow_reset,
        }

    # ------------------------------------------------------------------ proxy API
    @app.post("/v1/tool-call", response_model=InspectResult)
    def tool_call(req: ToolCallInput, request: Request) -> InspectResult:
        return svc(request).process_tool_call(req)

    @app.post("/v1/tool-result", response_model=InspectResult)
    @app.post("/v1/inspect/response", response_model=InspectResult)
    def tool_result(req: ToolResultInput, request: Request) -> InspectResult:
        return svc(request).process_tool_result(req)

    @app.post("/v1/proxy/execute", response_model=ExecuteResult)
    def proxy_execute(req: ExecuteInput, request: Request) -> ExecuteResult:
        return svc(request).execute(req)

    # ------------------------------------------------------------------ live agent loop
    @app.post("/api/agent/run")
    def agent_run(req: AgentRunInput, request: Request) -> dict[str, Any]:
        from agentshield.agent.loop import AgentLoop
        from agentshield.llm.router import LLMRouterError

        s = svc(request)
        loop = AgentLoop(
            s,
            s.llm_router,
            agent_name=req.agent_name,
            max_steps=req.max_steps,
        )
        try:
            run = loop.run(req.task, session_id=req.session_id)
        except LLMRouterError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        run.pop("messages", None)
        run.pop("system_prompt", None)
        run.pop("loop_state", None)
        return run

    # ------------------------------------------------------------------ "Try to hack it" lab
    @app.get("/api/hack/config")
    def hack_config(request: Request) -> dict[str, Any]:
        s = svc(request)
        cfg = hack_lab.config(s.settings)
        cfg["llm"] = s.llm_router.summary()
        return cfg

    @app.post("/api/hack/runs")
    def hack_create(req: HackRunInput, request: Request) -> dict[str, Any]:
        s = svc(request)
        snap = hack_lab.start(
            s,
            document_name=req.document_name,
            document_text=req.document_text,
            injection_text=req.injection_text,
            task=req.task,
            max_steps=req.max_steps,
        )
        snap.pop("streaming", None)
        return snap

    @app.get("/api/hack/runs")
    def hack_runs(request: Request, limit: int = 50) -> dict[str, Any]:
        return hack_lab.list_runs(svc(request), limit=max(1, min(limit, 200)))

    @app.get("/api/hack/runs/{run_id}")
    def hack_run(run_id: str, request: Request) -> dict[str, Any]:
        snap = hack_lab.snapshot(svc(request), run_id)
        if snap is None:
            raise HTTPException(status_code=404, detail=f"hack run '{run_id}' not found")
        return snap

    @app.get("/api/hack/runs/{run_id}/stream")
    async def hack_stream(run_id: str, request: Request) -> StreamingResponse:
        s = svc(request)
        if hack_lab.snapshot(s, run_id) is None:
            raise HTTPException(status_code=404, detail=f"hack run '{run_id}' not found")

        async def events():
            last_seq: int | None = None
            while True:
                if await request.is_disconnected():
                    break
                snap = hack_lab.snapshot(s, run_id)
                if snap is None:
                    yield "event: error\ndata: {\"detail\": \"run disappeared\"}\n\n"
                    break
                seq = snap.get("seq")
                if seq != last_seq:
                    last_seq = seq
                    yield f"data: {json.dumps(snap, default=str)}\n\n"
                if not snap.get("streaming"):
                    break
                await asyncio.sleep(0.25)

        return StreamingResponse(
            events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # ------------------------------------------------------------------ approvals (ask -> Approve/Deny)
    @app.get("/api/approvals")
    def approvals_list(request: Request, status: str | None = None, limit: int = 100) -> dict[str, Any]:
        from agentshield.proxy.approvals import public_approval

        rows = svc(request).repo.list_approvals(status=status, limit=max(1, min(limit, 500)))
        return {"approvals": [public_approval(r) for r in rows]}

    @app.get("/api/approvals/{approval_id}")
    def approvals_get(approval_id: str, request: Request) -> dict[str, Any]:
        from agentshield.proxy.approvals import ApprovalNotFound, public_approval

        row = svc(request).repo.get_approval(approval_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"approval '{approval_id}' not found")
        return {"approval": public_approval(row)}

    @app.post("/api/approvals/{approval_id}/approve")
    def approvals_approve(
        approval_id: str, request: Request, req: ApprovalResumeInput | None = None
    ) -> dict[str, Any]:
        from agentshield.proxy.approvals import ApprovalConflict, ApprovalNotFound, approve

        try:
            return approve(svc(request), approval_id, note=(req.note if req else None))
        except ApprovalNotFound as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ApprovalConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/approvals/{approval_id}/deny")
    def approvals_deny(
        approval_id: str, request: Request, req: ApprovalResumeInput | None = None
    ) -> dict[str, Any]:
        from agentshield.proxy.approvals import ApprovalConflict, ApprovalNotFound, deny

        try:
            return deny(svc(request), approval_id, note=(req.note if req else None))
        except ApprovalNotFound as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ApprovalConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    # ------------------------------------------------------------------ MCP adapter
    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> Response:
        s = svc(request)
        adapter = MCPAdapter(s, upstream_url=s.settings.mcp_upstream_url)
        try:
            message = await request.json()
        except Exception:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        session_id = request.headers.get("x-agentshield-session") or request.headers.get("mcp-session-id")
        agent_name = request.headers.get("x-agentshield-agent", "mcp-client")

        async def handle_one(msg: dict[str, Any]) -> dict[str, Any] | None:
            return await asyncio.to_thread(adapter.handle, msg, session_id=session_id, agent_name=agent_name)

        if isinstance(message, list):
            out = [r for r in [await handle_one(m) for m in message if isinstance(m, dict)] if r is not None]
            return JSONResponse(out) if out else Response(status_code=202)
        if not isinstance(message, dict):
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
        result = await handle_one(message)
        if result is None:
            return Response(status_code=202)
        return JSONResponse(result)

    # ------------------------------------------------------------------ audit / incidents
    @app.get("/api/stats")
    def stats(request: Request) -> dict[str, Any]:
        s = svc(request)
        data = s.repo.stats()
        policy_row = s.repo.get_active_policy()
        data["active_policy"] = f"{policy_row.name} v{policy_row.version}" if policy_row else None
        data["mode"] = s.settings.mode
        return data

    @app.get("/api/events", response_model=list[EventOut])
    def events(
        request: Request,
        limit: int = 50,
        offset: int = 0,
        action: str | None = None,
        tool: str | None = None,
        direction: str | None = None,
        session_id: str | None = None,
    ) -> list[dict]:
        return svc(request).repo.list_events(
            limit=min(limit, 500),
            offset=offset,
            action=action,
            tool=tool,
            direction=direction,
            session_id=session_id,
        )

    @app.get("/api/incidents", response_model=list[EventOut])
    def incidents(request: Request, limit: int = 50, offset: int = 0) -> list[dict]:
        return svc(request).repo.list_incidents(limit=min(limit, 500), offset=offset)

    @app.get("/api/incidents/{event_id}", response_model=IncidentDetail)
    def incident_detail(event_id: str, request: Request) -> dict:
        detail = svc(request).repo.get_event_detail(event_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Event not found")
        return detail

    @app.get("/api/sessions/{session_id}/timeline", response_model=list[EventOut])
    def session_timeline(session_id: str, request: Request, limit: int = 100) -> list[dict]:
        return svc(request).repo.session_timeline(session_id, limit=min(limit, 500))

    @app.get("/api/export/events")
    def export_events(
        request: Request,
        format: str = "jsonl",
        limit: int = 1000,
        offset: int = 0,
        action: str | None = None,
        tool: str | None = None,
        direction: str | None = None,
        session_id: str | None = None,
    ) -> Response:
        """SIEM-friendly audit export: newline-delimited JSON or CSV of events/decisions."""
        fmt = format.lower()
        if fmt == "json":
            fmt = "jsonl"
        if fmt not in ("jsonl", "csv"):
            raise HTTPException(status_code=400, detail="format must be jsonl or csv")
        rows = svc(request).repo.list_events(
            limit=max(1, min(limit, 5000)),
            offset=max(0, offset),
            action=action,
            tool=tool,
            direction=direction,
            session_id=session_id,
        )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        if fmt == "jsonl":
            lines = [
                json.dumps({**r, "ts": _iso(r["ts"])}, ensure_ascii=False, default=str) for r in rows
            ]
            body = "\n".join(lines) + ("\n" if lines else "")
            return Response(
                content=body,
                media_type="application/x-ndjson; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="agentshield_events_{stamp}.jsonl"'},
            )
        columns = [
            "id",
            "ts",
            "session_id",
            "direction",
            "tool",
            "trust",
            "action",
            "final_score",
            "top_label",
            "explanation",
            "latency_ms",
            "source_uri",
            "payload_hash",
            "payload_redacted",
            "layers",
        ]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow(
                {
                    **r,
                    "ts": _iso(r["ts"]),
                    "layers": json.dumps(r.get("layers") or {}, sort_keys=True),
                }
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="agentshield_events_{stamp}.csv"'},
        )

    @app.post("/api/feedback")
    def feedback(req: FeedbackInput, request: Request) -> dict[str, Any]:
        s = svc(request)
        if s.repo.get_event_detail(req.event_id, timeline_limit=1) is None:
            raise HTTPException(status_code=404, detail="Event not found")
        row = s.repo.add_feedback(req.event_id, req.kind, req.note, req.text)
        if req.kind == "attack_added":
            s.ml_layer.reload()  # no-op unless artifacts changed; keeps hook explicit
        return {"id": row.id, "event_id": row.event_id, "kind": row.kind}

    # ------------------------------------------------------------------ policies
    @app.get("/api/policies")
    def list_policies(request: Request) -> list[dict[str, Any]]:
        rows = svc(request).repo.list_policies()
        return [
            {
                "id": r.id,
                "name": r.name,
                "version": r.version,
                "active": r.active,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/policies/active")
    def active_policy(request: Request) -> dict[str, Any]:
        row = svc(request).repo.get_active_policy()
        if row is None:
            raise HTTPException(status_code=404, detail="No active policy")
        return {
            "id": row.id,
            "name": row.name,
            "version": row.version,
            "active": row.active,
            "created_at": row.created_at.isoformat(),
            "body": row.body,
        }

    @app.get("/api/policies/{policy_id}")
    def get_policy(policy_id: int, request: Request) -> dict[str, Any]:
        row = svc(request).repo.get_policy(policy_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Policy not found")
        return {
            "id": row.id,
            "name": row.name,
            "version": row.version,
            "active": row.active,
            "created_at": row.created_at.isoformat(),
            "body": row.body,
        }

    @app.put("/api/policies/active")
    def save_policy(draft: PolicyDraft, request: Request) -> dict[str, Any]:
        from agentshield.layers.policy import PolicyError

        try:
            return svc(request).save_policy(draft.body)
        except PolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/policies/validate")
    def validate_policy(draft: PolicyDraft, request: Request) -> dict[str, Any]:
        return svc(request).validate_policy(draft.body)

    @app.post("/api/policies/test")
    def test_policy(req: PolicyTestInput, request: Request) -> dict[str, Any]:
        from agentshield.layers.policy import PolicyError

        try:
            return svc(request).test_policy_against_incidents(req.body, limit=min(req.limit, 500))
        except PolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # ------------------------------------------------------------------ ModelGuard lab
    @app.get("/api/lab/attacks")
    def lab_attacks() -> list[dict[str, str]]:
        from agentshield.lab.attacks import list_attacks

        return list_attacks()

    @app.get("/api/lab/models")
    def lab_models(request: Request) -> list[dict[str, Any]]:
        s = svc(request)
        model_dir = Path(s.settings.model_dir)
        out = []
        for p in sorted(model_dir.glob("classifier_*.joblib")):
            version = p.stem.replace("classifier_", "")
            meta_path = p.with_suffix(p.suffix + ".meta.json")
            meta: dict[str, Any] = {}
            if meta_path.exists():
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8")).get("metadata", {})
                except Exception:
                    meta = {}
            out.append({"version": version, "file": p.name, "metadata": meta})
        return out

    @app.get("/api/lab/datasets")
    def lab_datasets(request: Request) -> list[dict[str, Any]]:
        s = svc(request)
        processed = Path(s.settings.data_dir) / "processed"
        out = []
        if processed.exists():
            for p in sorted(processed.glob("*.jsonl")):
                count = sum(1 for line in p.read_text(encoding="utf-8").split("\n") if line.strip())
                out.append({"name": p.stem, "samples": count, "file": str(p)})
        # held-out Horizon-Labs evaluation suite splits, addressed as `suite:<name>`
        suite_dir = Path(s.settings.data_dir) / "raw" / "eval_suite"
        if suite_dir.exists():
            for p in sorted(suite_dir.glob("*.jsonl")):
                count = sum(1 for line in p.read_text(encoding="utf-8").split("\n") if line.strip())
                if count:
                    out.append({"name": f"suite:{p.stem}", "samples": count, "file": str(p)})
        return out

    @app.post("/api/lab/run")
    def lab_run(req: LabRunInput, request: Request) -> dict[str, Any]:
        from agentshield.lab.runner import run_lab

        s = svc(request)
        try:
            result = run_lab(
                s.settings,
                attacks=req.attacks,
                dataset=req.dataset,
                model_version=req.model_version,
                limit=req.limit,
            )
        except (FileNotFoundError, KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        s.repo.add_experiment(
            name="lab_run",
            model_version=result["model_version"],
            attack=",".join(result["attacks"]),
            params={"dataset": req.dataset, "limit": req.limit},
            metrics=result,
        )
        return result

    @app.get("/api/lab/experiments")
    def lab_experiments(request: Request, limit: int = 50) -> list[dict[str, Any]]:
        rows = svc(request).repo.list_experiments(limit=min(limit, 200))
        return [
            {
                "id": r.id,
                "name": r.name,
                "model_version": r.model_version,
                "attack": r.attack,
                "params": r.params_json,
                "metrics": r.metrics_json,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]

    @app.get("/api/lab/export")
    def lab_export(request: Request, format: str = "md") -> Response:
        from agentshield.lab.runner import experiments_to_markdown

        rows = svc(request).repo.list_experiments(limit=200)
        data = [
            {"id": r.id, "model_version": r.model_version, "attack": r.attack, "metrics": r.metrics_json, "created_at": r.created_at.isoformat()}
            for r in rows
        ]
        if format == "json":
            return JSONResponse(data)
        return PlainTextResponse(experiments_to_markdown(data), media_type="text/markdown")

    # ------------------------------------------------------------------ settings / integrations
    @app.get("/api/settings")
    def settings_info(request: Request) -> dict[str, Any]:
        s = svc(request)
        policy = s.get_policy_engine()
        return {
            "mode": s.settings.mode,
            "ml_model_version": s.ml_layer.model_version_label,
            "thresholds": {
                "response_block_threshold": s.settings.response_block_threshold,
                "request_block_threshold": s.settings.request_block_threshold,
                "ask_threshold": s.settings.ask_threshold,
                "rule_weight": s.settings.rule_weight,
                "ml_weight": s.settings.ml_weight,
                "sequence_weight": s.settings.sequence_weight,
            },
            "database": s.settings.database_url.split("://")[0],
            "mcp_upstream_configured": bool(s.settings.mcp_upstream_url),
            "auth_enabled": s.settings.auth_enabled,
            "auth_configured": s.settings.auth_configured,
            "webhook_configured": bool(s.settings.webhook_url),
            "lineage_persist": s.settings.lineage_persist,
            "demo_allow_reset": s.settings.demo_allow_reset,
            "llm": s.llm_router.summary(),
            "demo_tools": sorted(policy.tools.keys()),
            "untrusted_tools": sorted(policy.untrusted_tools),
            "sensitive_tools": sorted(policy.sensitive_tools),
            "integrations": {
                "http_proxy_endpoint": "/v1/proxy/execute",
                "mcp_endpoint": "/mcp",
                "mcp_stdio_command": "agentshield-mcp --url http://127.0.0.1:8000",
                "tool_call_endpoint": "/v1/tool-call",
                "tool_result_endpoint": "/v1/tool-result",
                "stream_endpoint": "/api/stream",
                "export_endpoint": "/api/export/events?format=jsonl",
                "demo_route_endpoint": "/api/demo/route",
                "agent_run_endpoint": "/api/agent/run",
                "approvals_endpoint": "/api/approvals",
                "llm_status_endpoint": "/api/llm/status",
                "integration_guide_endpoint": "/api/integrations/guide",
            },
        }

    # ------------------------------------------------------------------ LLM routing / integration guide
    @app.get("/api/llm/status")
    def llm_status(request: Request, force: bool = False) -> dict[str, Any]:
        return svc(request).llm_router.status(force=force)

    @app.post("/api/llm/chat")
    def llm_chat(req: LLMChatInput, request: Request) -> dict[str, Any]:
        from agentshield.llm.router import LLMRouterError

        messages: list[dict[str, str]] = []
        if req.system:
            messages.append({"role": "system", "content": req.system})
        messages.append({"role": "user", "content": req.prompt})
        try:
            res = svc(request).llm_router.chat(
                messages, temperature=req.temperature, max_tokens=req.max_tokens
            )
        except LLMRouterError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return res.to_dict()

    @app.get("/api/integrations/guide")
    def integrations_guide(request: Request) -> dict[str, Any]:
        from agentshield.api.guide import build_integration_guide

        s = svc(request)
        base = (s.settings.public_base_url or str(request.base_url)).rstrip("/")
        return build_integration_guide(
            base,
            auth_enabled=s.settings.auth_enabled,
            auth_configured=s.settings.auth_configured,
        )

    # ------------------------------------------------------------------ simulator (explicitly "Simulated", offline only)
    SIMULATED_LABEL = (
        "Simulated: deterministic offline sandbox. No real files, network, SMTP or databases "
        "are touched; use the live task runner for real tool effects."
    )

    @app.get("/api/demo/catalog")
    def demo_catalog(request: Request) -> dict[str, Any]:
        from agentshield.demo.virtual_system import (
            COMMAND_SYNTAX,
            PRESETS,
            SELF_TEST_COMMANDS,
            TOOL_SPECS,
            VirtualSystem,
        )

        s = svc(request)
        policy = s.get_policy_engine()
        tools = [
            {
                **spec,
                "enabled": spec["name"] in policy.tools,
                "risk": policy.risk_of(spec["name"]),
            }
            for spec in TOOL_SPECS
        ]
        return {
            "tools": tools,
            "presets": PRESETS,
            "command_syntax": COMMAND_SYNTAX,
            "self_test_count": len(SELF_TEST_COMMANDS),
            "demo_allow_reset": s.settings.demo_allow_reset,
            "virtual_system": VirtualSystem(s.settings).state(),
            "llm": s.llm_router.summary(),
            "simulated": True,
            "simulated_label": SIMULATED_LABEL,
        }

    @app.post("/api/demo/route")
    def demo_route(req: DemoRouteInput, request: Request) -> dict[str, Any]:
        from agentshield.demo.virtual_system import CommandParseError, route_command

        try:
            out = route_command(
                svc(request),
                command=req.command,
                session_id=req.session_id,
                agent_name=req.agent_name,
                task=req.task,
                auto_approve_ask=req.auto_approve_ask,
                compare=req.compare,
            )
            out["simulated"] = True
            out["simulated_label"] = SIMULATED_LABEL
            return out
        except CommandParseError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/demo/agent")
    def demo_agent(req: DemoAgentInput, request: Request) -> dict[str, Any]:
        from agentshield.demo.virtual_system import CommandParseError, run_demo_agent
        from agentshield.llm.router import LLMParseError, LLMRouterError

        s = svc(request)
        try:
            out = run_demo_agent(
                s,
                s.llm_router,
                instruction=req.instruction,
                session_id=req.session_id,
                agent_name=req.agent_name,
                auto_approve_ask=req.auto_approve_ask,
                compare=req.compare,
            )
            out["simulated"] = True
            out["simulated_label"] = SIMULATED_LABEL
            return out
        except LLMRouterError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except (LLMParseError, CommandParseError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/demo/verify")
    def demo_verify(request: Request) -> dict[str, Any]:
        from agentshield.demo.virtual_system import run_self_test

        out = run_self_test(svc(request))
        out["simulated"] = True
        out["simulated_label"] = SIMULATED_LABEL
        return out

    @app.get("/api/demo/state")
    def demo_state(request: Request) -> dict[str, Any]:
        from agentshield.demo.virtual_system import VirtualSystem

        state = VirtualSystem(svc(request).settings).state()
        state["simulated"] = True
        state["simulated_label"] = SIMULATED_LABEL
        return state

    @app.post("/api/demo/reset")
    def demo_reset(request: Request) -> dict[str, Any]:
        from agentshield.demo.virtual_system import VirtualSystem

        s = svc(request)
        if not s.settings.demo_allow_reset:
            raise HTTPException(status_code=403, detail="Demo reset is disabled on this deployment")
        state = VirtualSystem(s.settings).reset()
        return {"ok": True, "state": state, "simulated": True, "simulated_label": SIMULATED_LABEL}

    # ------------------------------------------------------------------ Arena / forensics results
    def _read_result_json(request: Request, relative: str) -> Any:
        path = Path(svc(request).settings.results_dir) / relative
        if not path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Result not found: {relative}. Run the matching scripts/run_*.py command first.",
            )
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=500, detail=f"Cannot read {relative}: {exc}") from exc

    @app.get("/api/arena/summary")
    def arena_summary(request: Request) -> Any:
        return _read_result_json(request, "arena/summary_latest.json")

    @app.get("/api/arena/ablation")
    def arena_ablation(request: Request) -> Any:
        return _read_result_json(request, "arena/ablation_latest.json")

    @app.get("/api/arena/pareto")
    def arena_pareto(request: Request) -> Response:
        path = Path(svc(request).settings.results_dir) / "arena" / "pareto.svg"
        if not path.exists():
            raise HTTPException(status_code=404, detail="pareto.svg not found; run scripts/run_arena.py first")
        return Response(content=path.read_text(encoding="utf-8"), media_type="image/svg+xml")

    @app.get("/api/attribution")
    def attribution(request: Request) -> Any:
        return _read_result_json(request, "attribution_latest.json")

    @app.get("/api/forensics/summary")
    def forensics_summary(request: Request) -> Any:
        return _read_result_json(request, "forensics/summary.json")

    @app.get("/api/forensics/reports")
    def forensics_reports(request: Request) -> Any:
        return _read_result_json(request, "forensics/reports.json")

    @app.get("/api/forensics/reports/{report_id}")
    def forensics_report(report_id: str, request: Request) -> Any:
        reports = _read_result_json(request, "forensics/reports.json")
        for report in reports:
            if report.get("id") == report_id:
                return report
        raise HTTPException(status_code=404, detail="Report not found")

    # ------------------------------------------------------------------ SSE
    @app.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        s = svc(request)

        async def gen():
            q = s.bus.subscribe()
            try:
                yield 'event: hello\ndata: {"ok": true}\n\n'
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        item = await asyncio.wait_for(q.get(), timeout=15.0)
                        yield f"data: {json.dumps(item, default=str)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                s.bus.unsubscribe(q)

        return StreamingResponse(
            gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    return app


app = create_app()
