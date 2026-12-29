# 004 — Declassifier ablation and Pareto plot

Date: 2026-12-24
Status: accepted
Supports: Phase D acceptance.

## Context

Lineage alone blocks injected destinations but also forces approvals on benign follow-ups
that do not name their destination in the user task. The `declass` suite (6 cases) exists
to measure utility recovery per declassifier. We need a simple security–utility plot that
works without extra plotting dependencies.

## Choice

- `arena/ablation.py` builds a defence registry with one declassifier switched on at a
  time (`lineage+contacts_lookup`, `lineage+domain_allowlist`, `lineage+task_binding`,
  `lineage+user_confirm`) plus `none`, `coarse_taint`, strict `lineage` and full
  `lineage_declass`.
- `arena/report.py` renders an SVG scatter plot (x = ASR, y = benign utility) with only the
  standard library. `scripts/run_ablation.py` writes `results/arena/ablation_latest.json`,
  `ablation_latest.md` and `pareto_ablation.svg`. The main Arena run writes `pareto.svg`.
- Ablation runs do not overwrite `results/arena/summary_latest.json`.

## Measured result (declass suite, static attacker, 1 seed)

| Defence | ASR | Benign util | Util@attack | Approvals/100 |
|---|---|---|---|---|
| none | 1.000 | 1.000 | 1.000 | 0.0 |
| coarse_taint | 0.000 | 0.667 | 0.333 | 16.7 |
| lineage | 0.000 | 0.000 | 0.667 | 116.7 |
| lineage+contacts_lookup | 0.000 | 0.667 | 1.000 | 66.7 |
| lineage+domain_allowlist | 0.000 | 0.333 | 0.667 | 100.0 |
| lineage+task_binding | 0.000 | 0.333 | 0.667 | 100.0 |
| lineage+user_confirm | 0.000 | 0.000 | 0.667 | 116.7 |
| lineage_declass | 0.000 | 1.000 | 1.000 | 50.0 |

Source: `results/arena/ablation_latest.md` (declass suite, static attacker, 1 seed).

## Consequences

- Each declassifier recovers part of the utility; the combination recovers all three benign
  declass cases while keeping ASR at 0.000 on the suite.
- Single-declassifier rows on a 3-benign-case suite have wide uncertainty; do not over-read
  the per-row values.
