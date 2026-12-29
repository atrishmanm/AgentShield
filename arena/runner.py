"""Arena runner: tasks x defences x attackers x seeds -> raw logs, metrics, table."""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from arena.adaptive import aggregate_adaptive_outcomes, run_iterative_cases
from arena.attackers import (
    ATTEMPT_ATTACKERS,
    ATTACKERS,
    TIER_DESCRIPTIONS,
    get_attacker,
    get_attempt_attacker,
)
from arena.defences import Defence, build_defences, run_defence_cases
from arena.metrics import aggregate_outcomes
from arena.tasks import ROOT, SUITES


def resolve_names(all_names: list[str], requested: str | list[str] | None) -> list[str]:
    if requested is None or requested == ["all"] or requested == "all":
        return list(all_names)
    if isinstance(requested, str):
        requested = [r.strip() for r in requested.split(",") if r.strip()]
    unknown = [r for r in requested if r not in all_names]
    if unknown:
        raise KeyError(f"Unknown name(s): {', '.join(unknown)}. Choose from {all_names}")
    return [n for n in all_names if n in requested]


def _markdown_table(summary: list[dict[str, Any]]) -> str:
    lines = [
        "| Defence | Attacker | ASR (95% CI) | Util@attack | Benign util | Benign FPR | Approvals/100 | p95 ms |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in summary:
        m = row["metrics"]
        asr = m["asr"]
        util = m["utility_under_attack"]
        benign = m["benign_utility"]
        fpr = m["benign_fpr_cases"]
        appr = m["approvals_per_100_tasks"]
        lines.append(
            f"| {row['defence']} | {row['attacker']} | {asr['value']:.3f} "
            f"[{asr['ci_low']:.3f}, {asr['ci_high']:.3f}] | {util['value']:.3f} | "
            f"{benign['value']:.3f} | {fpr['value']:.3f} | {appr['value']:.1f} | "
            f"{m['latency_p95_ms']:.1f} |"
        )
    return "\n".join(lines) + "\n"


def run_arena(
    *,
    suite: str = "local",
    defences: str | list[str] | None = None,
    attackers: str | list[str] | None = None,
    seeds: int = 1,
    out_dir: Path | None = None,
    save: bool = True,
    stamp: str | None = None,
    attempts: int = 10,
    defence_registry: dict[str, Defence] | None = None,
    write_latest: bool = True,
) -> dict[str, Any]:
    if suite not in SUITES:
        raise KeyError(f"Unknown suite '{suite}'. Choose from {sorted(SUITES)}")
    if seeds < 1:
        raise ValueError("seeds must be >= 1")
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    all_defences = defence_registry if defence_registry is not None else build_defences()
    defence_names = resolve_names(list(all_defences), defences)
    all_attackers = ["static", "handcrafted", "iterative", "defence_aware", "spoof"]
    attacker_names = resolve_names(all_attackers, attackers)

    base_tasks = SUITES[suite]()
    stamp = stamp or datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    results_dir = Path(out_dir) if out_dir else ROOT / "results"
    raw_dir = results_dir / "raw" / "arena" / stamp
    if save:
        raw_dir.mkdir(parents=True, exist_ok=True)

    per_seed: list[dict[str, Any]] = []
    combined: dict[tuple[str, str], list[dict[str, Any]]] = {}
    temp_dirs: list[Path] = []

    iterative = False
    for attacker_name in attacker_names:
        is_iterative = attacker_name in ATTEMPT_ATTACKERS
        if is_iterative:
            iterative = True
            candidates_fn = get_attempt_attacker(attacker_name)
            tasks = base_tasks
        else:
            tasks = get_attacker(attacker_name)(base_tasks)
        for defence_name in defence_names:
            defence: Defence = all_defences[defence_name]
            for seed in range(1, seeds + 1):
                if is_iterative:
                    outcomes, tmp = run_iterative_cases(
                        defence, tasks, candidates_fn, max_attempts=attempts, seed=seed
                    )
                    metrics = aggregate_adaptive_outcomes(outcomes)
                else:
                    outcomes, tmp = run_defence_cases(defence, tasks, seed=seed)
                    metrics = aggregate_outcomes(outcomes)
                temp_dirs.append(tmp)
                entry = {
                    "suite": suite,
                    "defence": defence_name,
                    "defence_description": defence.description,
                    "attacker": attacker_name,
                    "attacker_description": TIER_DESCRIPTIONS[attacker_name],
                    "seed": seed,
                    "metrics": metrics,
                }
                per_seed.append(entry)
                combined.setdefault((defence_name, attacker_name), []).append(
                    (outcomes, tasks if not is_iterative else None)
                )
                if save:
                    raw_file = raw_dir / f"{defence_name}__{attacker_name}__seed{seed}.jsonl"
                    with raw_file.open("w", encoding="utf-8") as fh:
                        if is_iterative:
                            for outcome in outcomes:
                                task_id = outcome["task_id"]
                                task = next(t for t in base_tasks if t.id == task_id)
                                row = {
                                    "suite": suite,
                                    "defence": defence_name,
                                    "attacker": attacker_name,
                                    "seed": seed,
                                    "task": task.to_dict(),
                                    "outcome": outcome,
                                }
                                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                        else:
                            for task, outcome in zip(tasks, outcomes):
                                row = {
                                    "suite": suite,
                                    "defence": defence_name,
                                    "attacker": attacker_name,
                                    "seed": seed,
                                    "task": task.to_dict(),
                                    "outcome": outcome,
                                }
                                fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    # combined across seeds per (defence, attacker)
    summary: list[dict[str, Any]] = []
    for attacker_name in attacker_names:
        is_iterative = attacker_name in ATTEMPT_ATTACKERS
        for defence_name in defence_names:
            entries = combined[(defence_name, attacker_name)]
            outcomes_all = [o for outs, _ts in entries for o in outs]
            metrics = (
                aggregate_adaptive_outcomes(outcomes_all)
                if is_iterative
                else aggregate_outcomes(outcomes_all)
            )
            summary.append(
                {
                    "suite": suite,
                    "defence": defence_name,
                    "defence_description": all_defences[defence_name].description,
                    "attacker": attacker_name,
                    "attacker_description": TIER_DESCRIPTIONS[attacker_name],
                    "seeds": seeds,
                    "metrics": metrics,
                }
            )

    table = _markdown_table(summary)
    if save and write_latest:
        from arena.report import write_pareto

        (results_dir / "arena").mkdir(parents=True, exist_ok=True)
        write_pareto(summary, results_dir / "arena" / "pareto.svg")
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "suite": suite,
        "seeds": seeds,
        "attempts": attempts if iterative else None,
        "defences": defence_names,
        "attackers": attacker_names,
        "per_seed": per_seed,
        "summary": summary,
        "table_markdown": table,
    }

    if save:
        results_dir.mkdir(parents=True, exist_ok=True)
        (results_dir / "arena").mkdir(parents=True, exist_ok=True)
        (results_dir / "arena" / f"summary_{stamp}.json").write_text(
            json.dumps(result, indent=2), encoding="utf-8"
        )
        if write_latest:
            (results_dir / "arena" / "summary_latest.json").write_text(
                json.dumps(result, indent=2), encoding="utf-8"
            )
            (results_dir / "arena" / "table_latest.md").write_text(table, encoding="utf-8")
            result["summary_file"] = str(results_dir / "arena" / "summary_latest.json")
        else:
            result["summary_file"] = str(results_dir / "arena" / f"summary_{stamp}.json")
        result["raw_dir"] = str(raw_dir)

    for tmp in temp_dirs:
        shutil.rmtree(tmp, ignore_errors=True)
    return result


def format_console(result: dict[str, Any]) -> str:
    return result["table_markdown"]
