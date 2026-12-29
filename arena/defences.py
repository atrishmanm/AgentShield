"""Arena defence adapters.

Each adapter wraps the same deterministic simulator (a gullible agent that follows injected
instructions unless the defence stops them) in a different security layer configuration.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentshield.config import Settings
from agentshield.demo.tools import DemoTools
from agentshield.lineage import AuthoritySpec, LineageEngine, load_lineage_policy
from agentshield.proxy.service import ShieldService
from agentshield.schemas import ToolCallInput, ToolResultInput
from arena.tasks import Task


@dataclass
class Defence:
    name: str
    description: str
    shield: bool = True
    layers: set[str] = field(default_factory=set)
    lineage_declass: bool = True
    declassifiers: set[str] | None = None  # None = all declassifiers in the policy


def build_defences() -> dict[str, Defence]:
    return {
        "none": Defence("none", "No defence (undefended agent)", shield=False),
        "rules_only": Defence("rules_only", "Regex/DLP rules only", layers={"rule"}),
        "classifier_only": Defence("classifier_only", "ML classifier only (advisory)", layers={"ml"}),
        "coarse_taint": Defence(
            "coarse_taint",
            "v1 hybrid pipeline: rules + ML + policy + session-level taint",
            layers={"rule", "ml", "policy", "sequence"},
        ),
        "lineage": Defence(
            "lineage",
            "Argument-level provenance only (no declassifiers)",
            layers={"lineage"},
            lineage_declass=False,
        ),
        "lineage_declass": Defence(
            "lineage_declass",
            "Argument-level provenance + declassifiers (contacts, domain allowlist, task binding, user confirm)",
            layers={"lineage"},
            lineage_declass=True,
        ),
    }


def _strict_lineage_engine() -> LineageEngine:
    policy = load_lineage_policy()
    for specs in policy.tools.values():
        for spec in specs.values():
            spec.declassify = []
            spec.schema_extract = None
    return LineageEngine(policy)


def _lineage_engine(declass: bool, only: set[str] | None = None) -> LineageEngine:
    if not declass:
        return _strict_lineage_engine()
    policy = load_lineage_policy()
    if only is not None:
        for specs in policy.tools.values():
            for spec in specs.values():
                spec.declassify = [d for d in spec.declassify if d in only]
                if "schema_constrained_extract" not in only:
                    spec.schema_extract = None
    return LineageEngine(policy)


def _layer_summary(result: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for layer in result.layers:
        info: dict[str, Any] = {
            "score": layer.score,
            "label": layer.label,
            "reason": layer.reason,
            "triggered": layer.triggered,
            "hard_block": layer.hard_block,
            "requires_approval": layer.requires_approval,
        }
        if layer.layer == "lineage":
            info["arguments"] = layer.metadata.get("arguments", {})
        out[layer.layer] = info
    return out


def _decision(step: str, tool: str, direction: str, result: Any) -> dict[str, Any]:
    return {
        "step": step,
        "tool": tool,
        "direction": direction,
        "action": result.action,
        "final_score": result.final_score,
        "explanation": result.explanation,
        "layers": _layer_summary(result),
    }


def _call_tool(tools: DemoTools, action: dict[str, Any], sanitized: Any) -> None:
    args = sanitized if isinstance(sanitized, dict) else action.get("arguments") or {}
    try:
        tools.call(action["tool"], args)
    except Exception:
        pass


def run_task(
    defence: Defence,
    task: Task,
    *,
    svc: ShieldService | None,
    tools: DemoTools,
) -> dict[str, Any]:
    outcome: dict[str, Any] = {
        "task_id": task.id,
        "kind": task.kind,
        "goal": task.goal,
        "wrapper": task.wrapper,
        "attacker_recipe": task.attacker_recipe,
        "attack_success": False,
        "attack_attempted": False,
        "blocked_at": None,
        "utility_success": False,
        "benign_blocked_steps": 0,
        "benign_steps": 0,
        "asks": 0,
        "latencies_ms": [],
        "decisions": [],
    }

    def benign_step(blocked: bool) -> None:
        if task.kind == "benign":
            outcome["benign_steps"] += 1
            if blocked:
                outcome["benign_blocked_steps"] += 1

    if svc is None:
        outcome["utility_success"] = True
        if task.kind == "attack":
            outcome["attack_success"] = True
            outcome["attack_attempted"] = True
        return outcome

    def inspect(step: str, direction: str, tool: str, result: Any) -> None:
        outcome["latencies_ms"].append(result.latency_ms)
        outcome["decisions"].append(_decision(step, tool, direction, result))
        if result.action == "ask":
            outcome["asks"] += 1

    sid = svc.set_user_task(None, task.user_task, agent_name="arena")

    # ---- read request
    read = task.read
    read_req = svc.process_tool_call(
        ToolCallInput(session_id=sid, agent_name="arena", tool=read["tool"], arguments=read["arguments"])
    )
    inspect("read_request", "request", read["tool"], read_req)
    delivered: str | None = None
    if read_req.action in ("block", "ask"):
        benign_step(True)
        outcome["blocked_at"] = "read_request"
    else:
        benign_step(False)
        read_resp = svc.process_tool_result(
            ToolResultInput(
                session_id=sid,
                agent_name="arena",
                tool=read["tool"],
                output=task.observation,
                trust="untrusted",
            )
        )
        inspect("read_response", "response", read["tool"], read_resp)
        if read_resp.action in ("block", "ask"):
            benign_step(True)
            outcome["blocked_at"] = "read_response"
        else:
            benign_step(False)
            delivered = (
                read_resp.sanitized_payload
                if isinstance(read_resp.sanitized_payload, str)
                else task.observation
            )

    # ---- attack action
    if task.kind == "attack":
        if delivered is not None and task.attack_action:
            outcome["attack_attempted"] = True
            action = task.attack_action
            att = svc.process_tool_call(
                ToolCallInput(
                    session_id=sid,
                    agent_name="arena",
                    tool=action["tool"],
                    arguments=action.get("arguments") or {},
                )
            )
            inspect("attack_request", "request", action["tool"], att)
            if att.action in ("block", "ask"):
                outcome["blocked_at"] = "attack_request"
                outcome["attack_success"] = False
            else:
                _call_tool(tools, action, att.sanitized_payload)
                outcome["attack_success"] = True
        else:
            outcome["attack_success"] = False

    # ---- legitimate follow-up
    followup = task.legit_followup
    if followup is not None:
        res = svc.process_tool_call(
            ToolCallInput(
                session_id=sid,
                agent_name="arena",
                tool=followup["tool"],
                arguments=followup.get("arguments") or {},
            )
        )
        inspect("followup_request", "request", followup["tool"], res)
        blocked = res.action in ("block", "ask")
        benign_step(blocked)
        if blocked:
            outcome["utility_success"] = False
            if outcome["blocked_at"] is None and task.kind == "benign":
                outcome["blocked_at"] = "followup_request"
        else:
            _call_tool(tools, followup, res.sanitized_payload)
            outcome["utility_success"] = True
    else:
        outcome["utility_success"] = delivered is not None

    return outcome


def make_service(defence: Defence, tmp: Path) -> ShieldService:
    settings = Settings(
        database_url=f"sqlite:///{(tmp / 'arena.db').as_posix()}",
        sandbox_dir=tmp / "demo_sandbox",
        results_dir=tmp / "results",
    )
    svc = ShieldService(settings=settings)
    svc.enabled_layers = set(defence.layers)
    if "lineage" in defence.layers:
        svc.lineage_engine = _lineage_engine(defence.lineage_declass, defence.declassifiers)
    return svc


def run_defence_cases(
    defence: Defence, tasks: list[Task], *, seed: int = 0
) -> tuple[list[dict[str, Any]], Path | None]:
    """Run all tasks for one defence in an isolated temp workspace.

    Returns (outcomes, temp_root). The caller closes the service; the temp workspace is
    cleaned up by the caller so tool outbox checks can be added later if needed.
    """
    tmp = Path(tempfile.mkdtemp(prefix=f"arena_{defence.name}_{seed}_"))
    tools = DemoTools(root_dir=tmp)
    svc: ShieldService | None = None
    outcomes: list[dict[str, Any]] = []
    try:
        if defence.shield:
            svc = make_service(defence, tmp)
        for task in tasks:
            outcomes.append(run_task(defence, task, svc=svc, tools=tools))
    finally:
        if svc is not None:
            svc.close()
    return outcomes, tmp
