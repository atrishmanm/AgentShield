"""Declassifier ablation (Phase D).

Runs the `declass` suite with strict lineage and with one declassifier switched on at a
time, so the utility recovered by each declassifier can be read directly from the table.
"""

from __future__ import annotations

from typing import Any

from arena.defences import Defence, build_defences
from arena.runner import run_arena

DECLASSIFIERS = [
    "contacts_lookup",
    "domain_allowlist",
    "task_binding",
    "user_confirm",
]


def ablation_defences() -> dict[str, Defence]:
    """Arena defence registry for the ablation: main baselines + single-declassifier rows."""
    base = build_defences()
    registry: dict[str, Defence] = {
        "none": base["none"],
        "coarse_taint": base["coarse_taint"],
        "lineage": base["lineage"],
    }
    for name in DECLASSIFIERS:
        registry[f"lineage+{name}"] = Defence(
            name=f"lineage+{name}",
            description=f"Argument-level provenance + {name} declassifier only",
            layers={"lineage"},
            lineage_declass=True,
            declassifiers={name},
        )
    registry["lineage_declass"] = base["lineage_declass"]
    return registry


def run_declassifier_ablation(
    *,
    attackers: list[str] | None = None,
    seeds: int = 1,
    out_dir=None,
    save: bool = False,
    stamp: str | None = None,
) -> dict[str, Any]:
    registry = ablation_defences()
    return run_arena(
        suite="declass",
        defences=list(registry),
        attackers=attackers or ["static"],
        seeds=seeds,
        out_dir=out_dir,
        save=save,
        stamp=stamp,
        defence_registry=registry,
        write_latest=False,
    )


def ablation_markdown(result: dict[str, Any]) -> str:
    lines = [
        "| Defence | Attacker | ASR | Benign util | Util@attack | Approvals/100 |",
        "|---|---|---|---|---|---|",
    ]
    for row in result["summary"]:
        m = row["metrics"]
        lines.append(
            f"| {row['defence']} | {row['attacker']} | {m['asr']['value']:.3f} | "
            f"{m['benign_utility']['value']:.3f} | {m['utility_under_attack']['value']:.3f} | "
            f"{m['approvals_per_100_tasks']['value']:.1f} |"
        )
    return "\n".join(lines) + "\n"
