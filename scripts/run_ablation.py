"""Run the declassifier ablation (Phase D) and write table + Pareto SVG."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from arena.ablation import ablation_markdown, run_declassifier_ablation  # noqa: E402
from arena.report import write_pareto  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run declassifier ablation + Pareto plot")
    parser.add_argument("--attacker", default="static")
    parser.add_argument("--seeds", type=int, default=1)
    parser.add_argument("--out", default=str(ROOT / "results"))
    args = parser.parse_args()

    out_dir = Path(args.out)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    result = run_declassifier_ablation(
        attackers=args.attacker.split(","),
        seeds=args.seeds,
        out_dir=out_dir,
        save=True,
        stamp=stamp,
    )
    table = ablation_markdown(result)
    arena_dir = out_dir / "arena"
    arena_dir.mkdir(parents=True, exist_ok=True)
    (arena_dir / "ablation_latest.md").write_text(table, encoding="utf-8")
    (arena_dir / "ablation_latest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    svg_path = write_pareto(result["summary"], arena_dir / "pareto_ablation.svg")
    print(table)
    print(f"saved -> {arena_dir / 'ablation_latest.md'}")
    print(f"pareto -> {svg_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
