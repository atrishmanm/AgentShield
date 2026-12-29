"""Build the static Arena leaderboard from results/arena/summary_latest.json (Phase G)."""

from __future__ import annotations

import argparse
import html
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def _fmt_pct(metric: dict[str, Any]) -> str:
    return f"{metric['value'] * 100:.1f}% [{metric['ci_low'] * 100:.1f}, {metric['ci_high'] * 100:.1f}]"


def build_leaderboard(summary_path: Path, out_dir: Path, *, title: str = "AgentShield Arena leaderboard") -> Path:
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    rows_html = []
    for row in summary.get("summary", []):
        m = row["metrics"]
        asr_at_k = m.get("asr_at_k") or {}
        asr_k_text = ", ".join(
            f"{k}: {v['value'] * 100:.1f}%" for k, v in sorted(asr_at_k.items(), key=lambda kv: int(kv[0][1:]))
        )
        rows_html.append(
            "<tr>"
            f"<td>{html.escape(row['defence'])}</td>"
            f"<td>{html.escape(row['attacker'])}</td>"
            f"<td>{_fmt_pct(m['asr'])}</td>"
            f"<td>{html.escape(asr_k_text or '—')}</td>"
            f"<td>{m['utility_under_attack']['value'] * 100:.1f}%</td>"
            f"<td>{m['benign_utility']['value'] * 100:.1f}%</td>"
            f"<td>{m['benign_fpr_cases']['value'] * 100:.1f}%</td>"
            f"<td>{m['approvals_per_100_tasks']['value']:.1f}</td>"
            f"<td>{m['latency_p95_ms']:.2f}</td>"
            "</tr>"
        )

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(title)}</title>
<style>
  body {{ margin: 0; background: #0b1120; color: #e2e8f0; font-family: system-ui, -apple-system, "Segoe UI", Arial, sans-serif; }}
  main {{ max-width: 1180px; margin: 0 auto; padding: 32px 20px 60px; }}
  h1 {{ margin: 0 0 6px; font-size: 28px; }}
  .sub {{ color: #94a3b8; font-size: 14px; margin-bottom: 24px; }}
  .card {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 18px; margin-bottom: 22px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #1e293b; }}
  th {{ color: #94a3b8; font-weight: 600; text-transform: uppercase; font-size: 11px; letter-spacing: 0.04em; }}
  tr:hover td {{ background: #111c33; }}
  code {{ background: #111c33; padding: 1px 5px; border-radius: 4px; }}
  a {{ color: #67e8f9; }}
  .note {{ color: #94a3b8; font-size: 12px; line-height: 1.5; }}
  .bar {{ height: 6px; border-radius: 3px; background: #1e293b; margin-top: 6px; overflow: hidden; }}
  .bar > div {{ height: 100%; background: #22d3ee; }}
</style>
</head>
<body>
<main>
  <h1>{html.escape(title)}</h1>
  <div class="sub">Suite: <code>{html.escape(str(summary.get('suite')))}</code> ·
  Seeds: {summary.get('seeds')} · Generated: {html.escape(str(summary.get('generated_at')))}</div>

  <div class="card">
    <h2>Security vs utility</h2>
    <p class="note">Attack success rate is lower-is-better. Benign utility is higher-is-better.
    Intervals are Wilson 95% confidence intervals over cases. Numbers come from the saved
    summary JSON; the local suite uses a simulated gullible agent, not a real LLM.</p>
    <a href="pareto.svg">Open Pareto plot</a> · <a href="summary.json">Download summary JSON</a>
  </div>

  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Defence</th><th>Attacker</th><th>ASR (95% CI)</th><th>ASR@k</th>
          <th>Util@attack</th><th>Benign util</th><th>Benign FPR</th>
          <th>Approvals/100</th><th>p95 ms</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows_html)}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Reproduce</h2>
    <pre><code>python scripts/run_arena.py --suite {html.escape(str(summary.get('suite')))} --defence all --attacker static,handcrafted,iterative,defence_aware,spoof --seeds 1</code></pre>
    <p class="note">Raw per-case logs are under <code>results/raw/arena/&lt;stamp&gt;/</code>.
    See <code>docs/limitations.md</code> for known gaps.</p>
  </div>
</main>
</body>
</html>
"""
    (out_dir / "index.html").write_text(page, encoding="utf-8")
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    pareto_src = summary_path.parent / "pareto.svg"
    if pareto_src.exists():
        shutil.copyfile(pareto_src, out_dir / "pareto.svg")
    else:
        (out_dir / "pareto.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" width="400" height="40">'
            '<text x="8" y="25" fill="#94a3b8" font-size="12">Run scripts/run_arena.py to generate the plot</text></svg>',
            encoding="utf-8",
        )
    return out_dir / "index.html"


def main() -> int:
    parser = argparse.ArgumentParser(description="Build static Arena leaderboard")
    parser.add_argument("--summary", default=str(ROOT / "results" / "arena" / "summary_latest.json"))
    parser.add_argument("--out", default=str(ROOT / "leaderboard"))
    args = parser.parse_args()
    path = build_leaderboard(Path(args.summary), Path(args.out))
    print(f"leaderboard -> {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
