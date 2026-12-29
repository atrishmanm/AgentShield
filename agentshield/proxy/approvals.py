"""Human approval resolution: Approve/Deny a persisted ``ask`` and resume execution."""

from __future__ import annotations

from typing import Any

from agentshield.proxy.plain import plain_action, plain_effect, plain_reason


class ApprovalNotFound(LookupError):
    pass


class ApprovalConflict(RuntimeError):
    pass


def public_approval(row: dict[str, Any]) -> dict[str, Any]:
    """Approval row without internal loop state (safe to return to the UI)."""
    out = {k: v for k, v in row.items() if k not in ("loop_state", "registry", "result")}
    out["has_loop_state"] = bool(row.get("loop_state"))
    out["result"] = row.get("result")
    return out


def _clean_run(run: dict[str, Any]) -> dict[str, Any]:
    out = dict(run)
    out.pop("messages", None)
    out.pop("system_prompt", None)
    out.pop("loop_state", None)
    return out


def _deciding_result(result: Any) -> Any:
    resp = getattr(result, "response", None)
    if resp is not None and getattr(resp, "action", "allow") in ("block", "ask"):
        return resp
    return getattr(result, "request", None) or result


def _plain_for_execute(result: Any, *, tool: str) -> dict[str, str]:
    effect = plain_effect(result, tool=tool, approved=True)
    if result.executed and result.final_action in ("block", "ask"):
        source = result.response or result.request
        return {
            "action": "Ran, output withheld",
            "reason": (
                "The tool ran and changed the real system, but AgentShield withheld its output: "
                + plain_reason(source, result.final_action)
            ),
            "effect": effect,
        }
    source = _deciding_result(result)
    return {
        "action": plain_action(result.final_action),
        "reason": plain_reason(source, result.final_action),
        "effect": effect,
    }


def approve(svc: Any, approval_id: str, note: str | None = None) -> dict[str, Any]:
    """Approve a pending call, execute it through the real backend and resume any paused run."""
    from agentshield.agent.loop import AgentLoop
    from agentshield.llm.router import LLMRouterError
    from agentshield.tools.registry import registry_from_spec

    row = svc.repo.get_approval(approval_id)
    if row is None:
        raise ApprovalNotFound(f"approval '{approval_id}' does not exist")
    if row["status"] != "pending":
        raise ApprovalConflict(f"approval '{approval_id}' is already {row['status']}")
    if not svc.repo.claim_approval(approval_id, "approved"):
        raise ApprovalConflict(f"approval '{approval_id}' was already resolved")

    evidence = {"note": note, "approval_id": approval_id, "decision": "approved"}

    if row.get("loop_state"):
        state = row["loop_state"]
        spec = state.get("registry") or row.get("registry") or {"kind": "live"}
        registry = registry_from_spec(svc.settings, spec)
        loop = AgentLoop(
            svc,
            svc.llm_router,
            registry=registry,
            agent_name=row["agent_name"],
            max_steps=state.get("max_steps"),
            simulated=bool(state.get("simulated", row.get("simulated", False))),
        )
        try:
            run = loop.resume(row, approved=True)
        except LLMRouterError as exc:
            prior = list(state.get("steps") or [])
            run = {
                "session_id": row["session_id"],
                "task": state.get("task"),
                "agent_name": row["agent_name"],
                "status": "error",
                "steps": prior,
                "final_answer": None,
                "error": (
                    "The call was approved and executed, but the LLM provider is unavailable to "
                    f"continue the run: {exc}"
                ),
                "pending_approval_id": None,
                "provider": state.get("provider"),
                "model": state.get("model"),
                "llm_latency_ms": state.get("llm_latency_ms"),
                "simulated": bool(state.get("simulated", row.get("simulated", False))),
                "max_steps": state.get("max_steps"),
                "step_count": len(prior),
            }
        except ValueError as exc:
            run = {
                "session_id": row["session_id"],
                "task": state.get("task"),
                "agent_name": row["agent_name"],
                "status": "error",
                "steps": list(state.get("steps") or []),
                "final_answer": None,
                "error": f"could not resume the paused run: {exc}",
                "pending_approval_id": None,
                "simulated": bool(row.get("simulated", False)),
            }
        run = _clean_run(run)
        payload: dict[str, Any] = {**evidence, "mode": "agent", "run": run}
        svc.repo.save_approval_result(approval_id, payload)
        updated = svc.repo.get_approval(approval_id) or row
        return {"approval": public_approval(updated), **payload}

    # Direct execute approval.
    from agentshield.schemas import ExecuteInput

    registry = registry_from_spec(svc.settings, row.get("registry"))
    result = svc.execute(
        ExecuteInput(
            session_id=row["session_id"],
            agent_name=row["agent_name"],
            tool=row["tool"],
            arguments=row.get("arguments") or {},
        ),
        registry=registry,
        simulated=bool(row.get("simulated", False)),
        approved=True,
    )
    dumped = result.model_dump(mode="json")
    plain = _plain_for_execute(result, tool=row["tool"])
    dumped["plain"] = plain
    payload = {**evidence, "mode": "execute", "result": dumped}
    svc.repo.save_approval_result(approval_id, payload)
    updated = svc.repo.get_approval(approval_id) or row
    return {"approval": public_approval(updated), **payload}


def deny(svc: Any, approval_id: str, note: str | None = None) -> dict[str, Any]:
    """Deny a pending call: nothing executes, and a paused agent run continues without it."""
    from agentshield.agent.loop import AgentLoop
    from agentshield.llm.router import LLMRouterError
    from agentshield.tools.registry import registry_from_spec

    row = svc.repo.get_approval(approval_id)
    if row is None:
        raise ApprovalNotFound(f"approval '{approval_id}' does not exist")
    if row["status"] != "pending":
        raise ApprovalConflict(f"approval '{approval_id}' is already {row['status']}")
    if not svc.repo.claim_approval(approval_id, "denied"):
        raise ApprovalConflict(f"approval '{approval_id}' was already resolved")

    evidence = {"note": note, "approval_id": approval_id, "decision": "denied"}
    if row.get("loop_state"):
        state = row["loop_state"]
        spec = state.get("registry") or row.get("registry") or {"kind": "live"}
        registry = registry_from_spec(svc.settings, spec)
        loop = AgentLoop(
            svc,
            svc.llm_router,
            registry=registry,
            agent_name=row["agent_name"],
            max_steps=state.get("max_steps"),
            simulated=bool(state.get("simulated", row.get("simulated", False))),
        )
        try:
            run = loop.resume(row, approved=False)
        except LLMRouterError as exc:
            run = {
                "session_id": row["session_id"],
                "task": state.get("task"),
                "agent_name": row["agent_name"],
                "status": "error",
                "steps": list(state.get("steps") or []),
                "final_answer": None,
                "error": (
                    "The call was denied and nothing was executed, but the LLM provider is "
                    f"unavailable to continue the run: {exc}"
                ),
                "pending_approval_id": None,
                "simulated": bool(state.get("simulated", row.get("simulated", False))),
            }
        run = _clean_run(run)
        payload: dict[str, Any] = {**evidence, "mode": "agent", "run": run}
        svc.repo.save_approval_result(approval_id, payload)
        updated = svc.repo.get_approval(approval_id) or row
        return {"approval": public_approval(updated), **payload}

    payload = {
        **evidence,
        "mode": "execute",
        "result": {
            "session_id": row["session_id"],
            "executed": False,
            "final_action": "deny",
            "message": "Denied by a human reviewer — nothing was executed.",
            "tool_output": None,
            "plain": {
                "action": "Denied",
                "reason": "A human reviewer denied this tool call.",
                "effect": "Nothing happened: a human reviewer denied the call.",
            },
        },
    }
    svc.repo.save_approval_result(approval_id, payload)
    updated = svc.repo.get_approval(approval_id) or row
    return {"approval": public_approval(updated), **payload}
