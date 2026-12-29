"""Measure Lineage attribution precision/recall on the local Arena suite (Phase C)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from arena.attribution import measure_attribution  # noqa: E402
from arena.tasks import SUITES  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure Lineage attribution accuracy")
    parser.add_argument("--suite", default="local")
    parser.add_argument("--out", default=str(ROOT / "results"))
    args = parser.parse_args()

    tasks = SUITES[args.suite]()
    results = {}
    for defence in ("lineage", "lineage_declass"):
        results[defence] = measure_attribution(tasks, defence_name=defence)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "attribution_latest.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    lines = [
        "# Lineage attribution accuracy",
        "",
        "| Defence | Labeled args | TP | FP | FN | TN | Precision | Recall | F1 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, r in results.items():
        lines.append(
            f"| {name} | {r['n_labeled']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} "
            f"| {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} |"
        )
    lines += ["", "## Errors", ""]
    for name, r in results.items():
        if not r["errors"]:
            lines.append(f"- `{name}`: none")
            continue
        for err in r["errors"][:20]:
            lines.append(
                f"- `{name}` {err['task_id']} {err['tool']}.{err['arg']}: expected {err['expected']}, "
                f"predicted {err['predicted']}"
            )
    text = "\n".join(lines) + "\n"
    (out_dir / "attribution_latest.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
