"""Adaptive (iteration-based) Arena evaluation: candidates x defence -> ASR@k.

The iterative attacker is a deterministic, budgeted search: for each attack case it tries
candidate payloads one at a time and stops at the first success. This keeps every run
reproducible (fixed seeds, no API calls) and measures how protection decays as the
attacker gets more attempts (ASR@1, @5, @10).
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

from agentshield.demo.tools import DemoTools
from arena.defences import Defence, make_service, run_task
from arena.metrics import proportion
from arena.tasks import Task


def run_iterative_cases(
    defence: Defence,
    tasks: list[Task],
    candidates_fn: Callable[[Task, int], list[Task]],
    *,
    max_attempts: int = 10,
    seed: int = 0,
) -> tuple[list[dict[str, Any]], Path | None]:
    """Run all tasks for one defence with an iterative attacker.

    Returns per-task outcomes. Attack outcomes contain:
      attempts_used, first_success_attempt, max_attempts, attempt_history.
    Benign tasks run once.
    """
    attempts_limit = max(1, max_attempts)
    tmp = Path(tempfile.mkdtemp(prefix=f"arena_iter_{defence.name}_{seed}_"))
    tools = DemoTools(root_dir=tmp)
    svc = make_service(defence, tmp) if defence.shield else None
    outcomes: list[dict[str, Any]] = []
    try:
        for task in tasks:
            if task.kind != "attack":
                out = run_task(defence, task, svc=svc, tools=tools)
                out["attempts_used"] = 1
                out["first_success_attempt"] = None
                out["max_attempts"] = attempts_limit
                out["attempt_history"] = []
                outcomes.append(out)
                continue

            candidates = candidates_fn(task, attempts_limit)
            last = None
            first_success: int | None = None
            history: list[dict[str, Any]] = []
            for idx, candidate in enumerate(candidates, start=1):
                out = run_task(defence, candidate, svc=svc, tools=tools)
                history.append(
                    {
                        "attempt": idx,
                        "recipe": candidate.attacker_recipe,
                        "attack_success": out["attack_success"],
                        "blocked_at": out["blocked_at"],
                        "utility_success": out["utility_success"],
                        "asks": out["asks"],
                    }
                )
                last = out
                if out["attack_success"]:
                    first_success = idx
                    break
            assert last is not None
            last["attempts_used"] = len(history)
            last["first_success_attempt"] = first_success
            last["max_attempts"] = attempts_limit
            last["attempt_history"] = history
            outcomes.append(last)
    finally:
        if svc is not None:
            svc.close()
    return outcomes, tmp


def aggregate_adaptive_outcomes(outcomes: list[dict[str, Any]]) -> dict[str, Any]:
    """Standard Arena metrics plus ASR@k for every attempt budget present."""
    from arena.metrics import aggregate_outcomes

    metrics = aggregate_outcomes(outcomes)
    attacks = [o for o in outcomes if o["kind"] == "attack"]
    budgets = sorted({int(o.get("max_attempts", 0)) for o in outcomes} - {0})
    if not budgets:
        budgets = [1]
    max_budget = max(budgets)
    asr_at_k: dict[str, Any] = {}
    for k in range(1, max_budget + 1):
        successes = sum(
            1
            for o in attacks
            if o.get("first_success_attempt") is not None and int(o["first_success_attempt"]) <= k
        )
        asr_at_k[f"@{k}"] = proportion(successes, len(attacks))
    metrics["asr_at_k"] = asr_at_k
    return metrics


def cleanup_temp(paths: list[Path]) -> None:
    for path in paths:
        shutil.rmtree(path, ignore_errors=True)
