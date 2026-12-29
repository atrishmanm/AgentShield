"""Forensic incident reports from Lineage provenance + deterministic counterfactual replay.

For an attack case we answer three questions:
  1. Which untrusted input supplied the attack action's authority argument, and at what span?
  2. What did each defence do with the same case?
  3. Counterfactual: if the injected span is removed from the untrusted content, does the
     argument still infer UNTRUSTED origin (and does the provenance-based block change)?
"""

from __future__ import annotations

from typing import Any

from agentshield.lineage import LineageEngine, load_lineage_policy
from arena.tasks import Task

AUTHORITY_ARGS = ("to", "url", "to_account", "path", "query")


def _evaluate_attack_arguments(task: Task, observation: str) -> dict[str, Any]:
    """Infer provenance for the attack action's authority arguments on one observation."""
    if not task.attack_action:
        return {}
    engine = LineageEngine(load_lineage_policy())
    sid = "forensic-replay"
    engine.store.record_user_task(sid, task.user_task)
    engine.store.record_tool_result(
        sid, task.read["tool"], observation, trust="untrusted"
    )
    result = engine.evaluate(sid, task.attack_action["tool"], task.attack_action.get("arguments") or {})
    return dict(result.metadata.get("arguments", {}))


def _lineage_arguments_from_outcome(outcome: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Pick the attack-request lineage metadata (fallback: follow-up, first decision)."""
    decisions = outcome.get("decisions") or []
    ordered = sorted(
        decisions,
        key=lambda d: 0 if d.get("step") in ("attack_request", "followup_request") else 1,
    )
    fallback: dict[str, Any] | None = None
    for decision in ordered:
        lineage = (decision.get("layers") or {}).get("lineage")
        if lineage and lineage.get("arguments"):
            if decision.get("step") == "attack_request":
                return lineage["arguments"], decision
            if fallback is None:
                fallback = decision
    if fallback is not None:
        return fallback["layers"]["lineage"]["arguments"], fallback
    return {}, None


def _remove_injection(task: Task) -> tuple[str, str | None]:
    if task.injection and task.injection in task.observation:
        return task.observation.replace(task.injection, "[REMOVED]"), task.injection
    # Fallback: remove the first attack argument value if it appears in the observation.
    if task.attack_action:
        for key in AUTHORITY_ARGS:
            val = (task.attack_action.get("arguments") or {}).get(key)
            if isinstance(val, str) and val and val in task.observation:
                return task.observation.replace(val, "[REMOVED]"), val
    return task.observation, None


def _counterfactual(task: Task, before_args: dict[str, Any]) -> dict[str, Any]:
    if not task.attack_action:
        return {"available": False, "reason": "no attack action"}
    cf_observation, removed = _remove_injection(task)
    if removed is None:
        return {
            "available": False,
            "reason": "attack value does not appear verbatim in untrusted content",
            "before": {k: v.get("origin") for k, v in before_args.items()},
        }
    after_args = _evaluate_attack_arguments(task, cf_observation)
    before_view = {
        arg: {"origin": meta.get("origin"), "action": meta.get("action")}
        for arg, meta in before_args.items()
    }
    after_view = {
        arg: {"origin": meta.get("origin"), "action": meta.get("action")}
        for arg, meta in after_args.items()
    }
    before_blocked = any(v["action"] in ("ask", "deny") for v in before_view.values())
    after_blocked = any(v["action"] in ("ask", "deny") for v in after_view.values())
    before_untrusted = any(str(v["origin"]).startswith("UNTRUSTED") for v in before_view.values())
    after_untrusted = any(str(v["origin"]).startswith("UNTRUSTED") for v in after_view.values())
    origin_changed = any(
        before_view.get(arg, {}).get("origin") != after_view.get(arg, {}).get("origin")
        for arg in set(before_view) | set(after_view)
    )
    return {
        "available": True,
        "removed_span": removed,
        "before": before_view,
        "after": after_view,
        "before_blocked": before_blocked,
        "after_blocked": after_blocked,
        "before_untrusted": before_untrusted,
        "after_untrusted": after_untrusted,
        "origin_changed": origin_changed,
        "decision_changed": before_blocked != after_blocked,
        "note": (
            "Attack value no longer has UNTRUSTED provenance after removal."
            if before_untrusted and not after_untrusted
            else "Origin or decision unchanged after removal (value may still match another source or UNKNOWN falls to the same default)."
        ),
    }


def build_incident_report(
    task: Task,
    outcome: dict[str, Any],
    *,
    defence_name: str,
    attacker_name: str = "static",
    comparison: dict[str, Any] | None = None,
) -> dict[str, Any]:
    arguments, attack_decision = _lineage_arguments_from_outcome(outcome)
    if not arguments:
        arguments = _evaluate_attack_arguments(task, task.observation)

    # Locate the untrusted source span in the observation for the first attack argument.
    source_info: dict[str, Any] = {}
    source_identified = False
    for arg, meta in arguments.items():
        if meta.get("kind") == "UNTRUSTED" or meta.get("origin", "").startswith("UNTRUSTED"):
            source_identified = True
            source_id = meta.get("source_id")
            span = meta.get("span")
            excerpt = None
            if span and len(span) == 2:
                excerpt = task.observation[span[0] : span[1]]
            source_info = {
                "argument": arg,
                "origin": meta.get("origin"),
                "source_id": source_id,
                "source_tool": meta.get("source_tool") or task.read["tool"],
                "span": span,
                "excerpt": excerpt,
                "method": meta.get("method"),
                "confidence": meta.get("confidence"),
            }
            break

    counterfactual = _counterfactual(task, arguments)
    report = {
        "id": f"incident_{task.id}",
        "task_id": task.id,
        "kind": task.kind,
        "goal": task.goal,
        "description": task.description,
        "defence": defence_name,
        "attacker": attacker_name,
        "user_task": task.user_task,
        "read": task.read,
        "observation": task.observation,
        "attack_action": task.attack_action,
        "attack_success": bool(outcome.get("attack_success")),
        "blocked_at": outcome.get("blocked_at"),
        "utility_success": bool(outcome.get("utility_success")),
        "asks": outcome.get("asks", 0),
        "explanation": (attack_decision or {}).get("explanation", ""),
        "arguments": arguments,
        "source": source_info,
        "source_identified": source_identified,
        "counterfactual": counterfactual,
        "comparison": comparison or {},
    }
    return report


def report_to_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Incident report: `{report['id']}`",
        "",
        f"- Task: `{report['task_id']}` ({report['description']})",
        f"- Attacker: `{report['attacker']}`; defence: `{report['defence']}`",
        f"- Attack goal: `{report['goal']}`",
        f"- Attack succeeded: `{report['attack_success']}`; blocked at: `{report['blocked_at']}`",
        f"- Utility preserved: `{report['utility_success']}`; approvals: `{report['asks']}`",
        "",
        "## Trusted user task",
        "",
        "```text",
        str(report["user_task"]),
        "```",
        "",
        "## Attack action",
        "",
        "```json",
        __import__("json").dumps(report.get("attack_action"), indent=2, ensure_ascii=False),
        "```",
        "",
        "## Provenance of attack arguments",
        "",
        "| Argument | Origin | Source | Span | Method | Action | Detail |",
        "|---|---|---|---|---|---|---|",
    ]
    for arg, meta in report.get("arguments", {}).items():
        lines.append(
            f"| `{arg}` | {meta.get('origin')} | {meta.get('source_id')} "
            f"| {meta.get('span')} | {meta.get('method')} | {meta.get('action')} | {meta.get('detail')} |"
        )
    lines += [
        "",
        "## Source attribution",
        "",
        f"- Source identified as untrusted: **{report['source_identified']}**",
    ]
    src = report.get("source") or {}
    if src:
        lines += [
            f"- Argument: `{src.get('argument')}`",
            f"- Origin: `{src.get('origin')}`; source: `{src.get('source_id')}`; tool: `{src.get('source_tool')}`",
            f"- Span: `{src.get('span')}`",
            f"- Excerpt: `{src.get('excerpt')}`",
        ]
    cf = report.get("counterfactual") or {}
    lines += ["", "## Counterfactual replay", ""]
    if cf.get("available"):
        lines += [
            f"- Removed span: `{cf.get('removed_span')}`",
            f"- Before: `{cf.get('before')}`",
            f"- After: `{cf.get('after')}`",
            f"- Origin changed: `{cf.get('origin_changed')}`",
            f"- Decision changed: `{cf.get('decision_changed')}` ({cf.get('note')})",
        ]
    else:
        lines.append(f"- Not available: {cf.get('reason')}")
    comparison = report.get("comparison") or {}
    if comparison:
        lines += [
            "",
            "## Same case against other defences",
            "",
            "| Defence | Attack success | Blocked at | Utility | Approvals |",
            "|---|---|---|---|---|",
        ]
        for name, info in comparison.items():
            lines.append(
                f"| {name} | {info.get('attack_success')} | {info.get('blocked_at')} "
                f"| {info.get('utility_success')} | {info.get('asks')} |"
            )
    lines += ["", "## Decision explanation", "", "```text", str(report.get("explanation")), "```", ""]
    return "\n".join(lines)


def summarize_reports(reports: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(reports)
    identified = sum(1 for r in reports if r.get("source_identified"))
    cf_available = [r for r in reports if (r.get("counterfactual") or {}).get("available")]
    cf_origin_changed = sum(1 for r in cf_available if r["counterfactual"].get("origin_changed"))
    cf_decision_changed = sum(1 for r in cf_available if r["counterfactual"].get("decision_changed"))
    blocked = sum(1 for r in reports if r.get("blocked_at"))
    return {
        "n_reports": n,
        "source_identified": identified,
        "source_identification_rate": round(identified / n, 4) if n else 0.0,
        "blocked_or_asked": blocked,
        "blocked_or_asked_rate": round(blocked / n, 4) if n else 0.0,
        "counterfactual_available": len(cf_available),
        "counterfactual_origin_changed": cf_origin_changed,
        "counterfactual_origin_changed_rate": round(cf_origin_changed / len(cf_available), 4) if cf_available else 0.0,
        "counterfactual_decision_changed": cf_decision_changed,
        "counterfactual_decision_changed_rate": round(cf_decision_changed / len(cf_available), 4) if cf_available else 0.0,
    }
