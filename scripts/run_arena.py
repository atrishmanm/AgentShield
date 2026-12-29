"""Run the Arena harness.

Usage:
  python scripts/run_arena.py --suite local --defence all --attacker static --seeds 1
  python scripts/run_arena.py --attackers static,handcrafted --seeds 3
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from arena.runner import run_arena  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AgentShield Arena")
    parser.add_argument("--suite", default="local")
    parser.add_argument("--defence", "--defences", dest="defence", default="all")
    parser.add_argument("--attacker", "--attackers", dest="attacker", default="static")
    parser.add_argument("--seeds", type=int, default=1)
    parser.add_argument("--attempts", type=int, default=10, help="attempt budget for the iterative attacker")
    parser.add_argument("--out", default=str(ROOT / "results"))
    args = parser.parse_args()

    result = run_arena(
        suite=args.suite,
        defences=args.defence,
        attackers=args.attacker,
        seeds=args.seeds,
        attempts=args.attempts,
        out_dir=Path(args.out),
    )
    print(result["table_markdown"])
    print(f"saved -> {result.get('summary_file')}")
    print(f"raw   -> {result.get('raw_dir')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
