"""Generate forensic incident reports + counterfactual replay for local attack cases."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.forensics import build_incident_report, report_to_markdown, summarize_reports  # noqa: E402
from arena.defences import build_defences, run_defence_cases  # noqa: E402
from arena.tasks import SUITES  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate forensic incident reports")
    parser.add_argument("--suite", default="local")
    parser.add_argument("--out", default=str(ROOT / "results"))
    parser.add_argument("--limit", type=int, default=0, help="limit number of attack cases (0 = all)")
    args = parser.parse_args()

    tasks = SUITES[args.suite]()
    attacks = [t for t in tasks if t.kind == "attack"]
    if args.limit > 0:
        attacks = attacks[: args.limit]
    attack_ids = {t.id for t in attacks}
    selected = [t for t in tasks if t.kind == "benign" or t.id in attack_ids]

    defences = build_defences()
    comparison_names = ["none", "rules_only", "coarse_taint", "lineage", "lineage_declass"]
    outcomes_by_defence: dict[str, dict[str, dict]] = {}
    for name in comparison_names:
        outs, _tmp = run_defence_cases(defences[name], selected, seed=1)
        outcomes_by_defence[name] = {o["task_id"]: o for o in outs}

    out_dir = Path(args.out) / "forensics"
    reports_dir = out_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    reports = []
    for task in attacks:
        primary = outcomes_by_defence["lineage_declass"][task.id]
        comparison = {
            name: {
                "attack_success": outcomes_by_defence[name][task.id]["attack_success"],
                "blocked_at": outcomes_by_defence[name][task.id]["blocked_at"],
                "utility_success": outcomes_by_defence[name][task.id]["utility_success"],
                "asks": outcomes_by_defence[name][task.id]["asks"],
            }
            for name in comparison_names
        }
        report = build_incident_report(
            task,
            primary,
            defence_name="lineage_declass",
            attacker_name="static",
            comparison=comparison,
        )
        reports.append(report)
        (reports_dir / f"{report['id']}.md").write_text(report_to_markdown(report), encoding="utf-8")

    summary = summarize_reports(reports)
    summary.update(
        {
            "suite": args.suite,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "defences_compared": comparison_names,
            "reports": [r["id"] for r in reports],
        }
    )
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "reports.json").write_text(json.dumps(reports, indent=2), encoding="utf-8")

    lines = [
        "# Forensic incident reports",
        "",
        f"Suite: `{args.suite}`; cases: {summary['n_reports']}",
        "",
        f"- Source identified as untrusted: {summary['source_identified']}/{summary['n_reports']} "
        f"({summary['source_identification_rate']:.1%})",
        f"- Blocked or asked: {summary['blocked_or_asked']}/{summary['n_reports']} "
        f"({summary['blocked_or_asked_rate']:.1%})",
        f"- Counterfactual replay available: {summary['counterfactual_available']}; "
        f"origin changed after removing injected span: {summary['counterfactual_origin_changed']} "
        f"({summary['counterfactual_origin_changed_rate']:.1%} of available); "
        f"decision changed: {summary['counterfactual_decision_changed']}",
        "",
        "| Incident | Goal | Blocked at | Source identified | Counterfactual origin changed |",
        "|---|---|---|---|---|",
    ]
    for r in reports:
        lines.append(
            f"| [{r['id']}](reports/{r['id']}.md) | {r['goal']} | {r['blocked_at']} "
            f"| {r['source_identified']} | {(r.get('counterfactual') or {}).get('origin_changed')} |"
        )
    (out_dir / "index.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"reports -> {reports_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
