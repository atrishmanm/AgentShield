"""Run the local AgentShield benchmark with ablations and save results.

Usage:
  python scripts/run_eval.py                       # all configs
  python scripts/run_eval.py --configs off,hybrid  # subset
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.benchmark import run_benchmark  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--configs", default=None, help="comma-separated: off,monitor,rule,ml,policy,sequence,hybrid")
    parser.add_argument("--out", default=str(ROOT / "results"))
    args = parser.parse_args()
    configs = [c.strip() for c in args.configs.split(",")] if args.configs else None

    results = run_benchmark(configs=configs)
    results["timestamp"] = datetime.now(timezone.utc).isoformat()
    results["benchmark"] = "local-agentdojo-style (simulated gullible agent, deterministic)"

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    (out_dir / f"benchmark_{stamp}.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out_dir / "benchmark_latest.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    # raw per-case logs (reproducibility): one JSONL line per config x case
    raw_dir = out_dir / "raw" / "baseline"
    raw_dir.mkdir(parents=True, exist_ok=True)
    with (raw_dir / f"baseline_{stamp}.jsonl").open("w", encoding="utf-8") as fh:
        for config, res in results["configs"].items():
            for outcome in res.get("outcomes", []):
                fh.write(
                    json.dumps({"config": config, "seed": 0, **outcome}, ensure_ascii=False)
                    + "\n"
                )
    print(f"saved -> {out_dir / 'benchmark_latest.json'}")
    print(f"raw   -> {raw_dir / f'baseline_{stamp}.jsonl'}")


if __name__ == "__main__":
    main()
