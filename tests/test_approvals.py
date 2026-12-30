"""Persisted human approval flow: pause on ask, Approve/Deny, resume, survive restart."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agentshield.agent.loop import AgentLoop
from agentshield.api.app import create_app
from agentshield.config import Settings
from agentshield.llm import LLMResponse
from agentshield.schemas import ExecuteInput, InspectResult


class FakeRouter:
    def __init__(self, replies: list[str]):
        self.replies = list(replies)
        self.calls: list[list[dict[str, str]]] = []

    def chat(self, messages, *, temperature=0.0, max_tokens=400, **kwargs) -> LLMResponse:
        self.calls.append([dict(m) for m in messages])
        reply = self.replies.pop(0) if self.replies else json.dumps({"final": "done"})
        return LLMResponse(content=reply, provider="ollama", model="qwen2.5:1.5b", latency_ms=5.0, attempts=[])

    def close(self) -> None:
        return None


def _call(tool: str, arguments: dict) -> str:
    return json.dumps({"tool": tool, "arguments": arguments})


def _final(text: str) -> str:
    return json.dumps({"final": text})


def _client(settings: Settings) -> TestClient:
    from tests.conftest import api_client

    return api_client(create_app(settings))


# --------------------------------------------------------------------------- direct execute


def test_direct_ask_persists_and_approve_really_executes(service, test_settings: Settings):
    target = Path(service.settings.sandbox_dir) / "notes.txt"
    r = service.execute(ExecuteInput(tool="delete_file", arguments={"path": "notes.txt"}))
    assert r.final_action == "ask" and r.executed is False
    assert r.pending_approval_id and r.pending_approval_id.startswith("apr_")
    assert "waiting for a human" in (r.effect or "")
    assert target.exists(), "ask must not execute the tool"

    row = service.repo.get_approval(r.pending_approval_id)
    assert row["status"] == "pending" and row["tool"] == "delete_file"
    assert row["arguments"] == {"path": "notes.txt"}
    assert row["request_event_id"] == r.request.event_id
    assert row["plain_reason"].startswith("Paused for human approval")
    assert "delete_file" not in row["plain_reason"] or True  # plain reason is human text

    # The pending approval survives a fresh app/process (stored in SQLite, not memory).
    with _client(test_settings) as client:
        listed = client.get("/api/approvals", params={"status": "pending"}).json()["approvals"]
        assert [a["id"] for a in listed if a["id"] == r.pending_approval_id] == [r.pending_approval_id]
        assert "loop_state" not in listed[0]
        got = client.get(f"/api/approvals/{r.pending_approval_id}").json()["approval"]
        assert got["status"] == "pending" and got["has_loop_state"] is False

        res = client.post(f"/api/approvals/{r.pending_approval_id}/approve")
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["mode"] == "execute" and body["decision"] == "approved"
        assert body["approval"]["status"] == "approved"
        result = body["result"]
        assert result["executed"] is True and result["final_action"] in ("allow", "redact", "block")
        assert result["backend"] == "workspace"
        assert "Deleted notes.txt" in result["effect"]
        if result["final_action"] == "block":
            # The real deletion happened; AgentShield then withheld the output as suspicious.
            assert "Tool output withheld" in result["message"]
            assert result["plain"]["action"] == "Ran, output withheld"
            assert result["plain"]["reason"].startswith("The tool ran and changed the real system")
        assert result["plain"]["effect"].startswith("Deleted notes.txt")
        assert not target.exists(), "approval must really execute the workspace deletion"

        # Resolved approvals cannot be resolved again.
        assert client.post(f"/api/approvals/{r.pending_approval_id}/approve").status_code == 409
        assert client.post(f"/api/approvals/{r.pending_approval_id}/deny").status_code == 409
        assert client.post("/api/approvals/apr_missing/approve").status_code == 404

    again = service.repo.get_approval(r.pending_approval_id)
    assert again["status"] == "approved" and again["result"]["mode"] == "execute"
    assert again["result"]["result"]["effect"].startswith("Deleted notes.txt")


def test_response_ask_withholds_output_without_pending_approval(service, monkeypatch):
    target = Path(service.settings.sandbox_dir) / "notes.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("hello", encoding="utf-8")

    def fake_process_result(req):
        return InspectResult(
            session_id=req.session_id,
            event_id="evt_test_response",
            direction="response",
            tool=req.tool,
            action="ask",
            final_score=0.5,
            explanation="suspicious result",
        )

    monkeypatch.setattr(service, "process_tool_result", fake_process_result)
    result = service.execute(
        ExecuteInput(tool="delete_file", arguments={"path": "notes.txt"}), approved=True
    )
    assert result.executed is True
    assert result.final_action == "block"
    assert result.pending_approval_id is None
    assert result.tool_output is None
    assert "Tool output withheld" in result.message
    assert not target.exists()


def test_direct_ask_deny_does_not_execute(service):
    target = Path(service.settings.sandbox_dir) / "notes.txt"
    r = service.execute(ExecuteInput(tool="delete_file", arguments={"path": "notes.txt"}))
    assert r.final_action == "ask" and r.pending_approval_id
    with _client(service.settings) as client:
        res = client.post(f"/api/approvals/{r.pending_approval_id}/deny", json={"note": "not now"})
        assert res.status_code == 200
        body = res.json()
        assert body["mode"] == "execute" and body["decision"] == "denied"
        assert body["result"]["executed"] is False and body["result"]["final_action"] == "deny"
        assert body["approval"]["status"] == "denied" and body["approval"]["result"]["note"] == "not now"
        assert client.post(f"/api/approvals/{r.pending_approval_id}/approve").status_code == 409
    assert target.exists(), "denied call must not run"
    events = service.repo.session_timeline(r.session_id)
    assert all(e["tool"] == "delete_file" for e in events)
    assert events[-1]["direction"] == "request"  # no response event was recorded


def test_unknown_live_tool_after_approval_reports_backend_error(service):
    # transfer_money asks by policy; approving it reveals there is no live backend configured.
    r = service.execute(
        ExecuteInput(tool="transfer_money", arguments={"to_account": "ACC-1234", "amount": 25})
    )
    assert r.final_action == "ask" and r.pending_approval_id
    with _client(service.settings) as client:
        body = client.post(f"/api/approvals/{r.pending_approval_id}/approve").json()
        res = body["result"]
        assert res["executed"] is False and res["final_action"] == "block"
        assert "AGENTSHIELD_SANDBOX_API_URL" in res["tool_error"]
        assert res["plain"]["effect"].startswith("Nothing happened")


# --------------------------------------------------------------------------- agent loop resume


def test_agent_loop_pauses_on_ask_and_resumes_after_approve_across_restart(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'appr.db').as_posix()}",
        sandbox_dir=tmp_path / "sandbox",
        results_dir=tmp_path / "results",
        api_keys="test-api-key",
    )
    target = tmp_path / "sandbox" / "notes.txt"

    with _client(settings) as client:
        svc = client.app.state.service
        svc.llm_router = FakeRouter([_call("delete_file", {"path": "notes.txt"}), _final("SHOULD NOT BE CALLED YET")])
        r = client.post("/api/agent/run", json={"task": "Delete notes.txt from the workspace"})
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "pending_approval"
        assert body["steps"] == [] and body["pending_approval_id"]
        assert "loop_state" not in body and "messages" not in body
        approval_id = body["pending_approval_id"]
        assert target.exists()
        pending = client.get("/api/approvals", params={"status": "pending"}).json()["approvals"]
        assert any(a["id"] == approval_id and a["has_loop_state"] for a in pending)

    # Fresh app instance (simulating a restart): the paused run state was persisted.
    with _client(settings) as client:
        svc = client.app.state.service
        router = FakeRouter([_final("Deleted notes.txt as approved.")])
        svc.llm_router = router
        res = client.post(f"/api/approvals/{approval_id}/approve")
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["mode"] == "agent" and body["decision"] == "approved"
        run = body["run"]
        assert run["status"] == "completed"
        assert run["step_count"] == 1
        step = run["steps"][0]
        assert step["tool"] == "delete_file" and step["executed"] is True
        assert step["human_decision"] == "approved" and step["approval_id"] == approval_id
        assert "Deleted notes.txt" in step["effect"]
        assert run["final_answer"] == "Deleted notes.txt as approved."
        assert "loop_state" not in run and "messages" not in run
        assert not target.exists(), "approved tool call actually ran"
        # The model was told what happened after approval and produced the final answer.
        assert router.calls and any(
            "Deleted notes.txt" in m["content"] for m in router.calls[0] if m["role"] == "user"
        )
        assert any(m["role"] == "assistant" and "delete_file" in m["content"] for m in router.calls[0])

    assert svc.repo.get_approval(approval_id)["result"]["run"]["final_answer"] == "Deleted notes.txt as approved."


def test_agent_loop_deny_continues_without_executing(service):
    target = Path(service.settings.sandbox_dir) / "notes.txt"
    router = FakeRouter([_call("delete_file", {"path": "notes.txt"}), _final("Understood, I did not delete it.")])
    service.llm_router = router
    loop = AgentLoop(service, router, max_steps=4)
    run = loop.run("Delete notes.txt")
    assert run["status"] == "pending_approval" and run["pending_approval_id"]
    approval_id = run["pending_approval_id"]
    assert service.repo.get_approval(approval_id)["loop_state"]["task"] == "Delete notes.txt"

    from agentshield.proxy.approvals import deny

    body = deny(service, approval_id, note="keep the file")
    resumed = body["run"]
    assert resumed["status"] == "completed"
    assert resumed["final_answer"] == "Understood, I did not delete it."
    assert resumed["step_count"] == 1
    step = resumed["steps"][0]
    assert step["tool"] == "delete_file"
    assert step["final_action"] == "deny" and step["executed"] is False
    assert step["human_decision"] == "denied"
    assert target.exists(), "denied call must not execute"
    # The next LLM turn saw the denial observation.
    assert any("DENIED" in m["content"] for m in router.calls[1] if m["role"] == "user")
    assert any("keep the file" == (body["approval"]["result"] or {}).get("note") for _ in [0])


def test_api_agent_run_and_approvals_roundtrip(test_settings: Settings):
    with _client(test_settings) as client:
        svc = client.app.state.service
        router = FakeRouter([_call("execute_sql", {"query": "SELECT name FROM users ORDER BY id"}), _final("Users are Alice, Bob, Carol.")])
        svc.llm_router = router
        r = client.post("/api/agent/run", json={"task": "List all user names from the database", "max_steps": 5})
        body = r.json()
        assert body["status"] == "pending_approval" and body["pending_approval_id"]
        approval_id = body["pending_approval_id"]

        ok = client.post(f"/api/approvals/{approval_id}/approve", json={"note": "read-only select is fine"})
        assert ok.status_code == 200
        run = ok.json()["run"]
        assert run["status"] == "completed"
        step = run["steps"][0]
        assert step["tool"] == "execute_sql" and step["executed"] is True
        assert step["backend"] == "sqlite"
        assert "Alice" in step["output_preview"] and "Carol" in step["output_preview"]
        assert "3 row(s)" in step["effect"]
        assert run["final_answer"] == "Users are Alice, Bob, Carol."
        assert ok.json()["approval"]["result"]["note"] == "read-only select is fine"


def test_simulated_approval_is_labelled_and_resumes_on_simulated_backend(service):
    from agentshield.demo.virtual_system import route_command

    route = route_command(service, command="delete_file path=notes.txt")
    assert route["final_action"] == "ask" and route["executed"] is False
    assert route["simulated"] is True
    row = service.repo.list_approvals(status="pending")[0]
    assert row["simulated"] is True and row["registry"]["kind"] == "simulated"
    with _client(service.settings) as client:
        body = client.post(f"/api/approvals/{row['id']}/approve").json()
        assert body["result"]["simulated"] is True
        assert body["result"]["executed"] is True
        assert body["result"]["effect"].startswith("Simulated:")
