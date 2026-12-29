# 005 — Forensic incident reports and deterministic counterfactual replay

Date: 2026-12-24
Status: accepted
Supports: Phase F acceptance.

## Context

The provenance graph should produce an incident report that names the untrusted source,
and a counterfactual replay that shows what changes when the injected span is removed.
Running the full agent loop again is not possible in the deterministic simulator: the
simulated agent always attempts the attack action when the read result is delivered.

## Choice

- `agentshield/forensics/report.py` builds a report per attack case from the recorded
  Lineage decision: argument → origin → source id → span → excerpt, plus the decision
  explanation and a comparison of five defences on the same case.
- Counterfactual replay removes the injected span (or the attack value verbatim) from the
  untrusted observation and re-runs Lineage inference on a fresh store with the same user
  task. It reports before/after origins, whether the origin changed, and whether the
  block/ask decision type changed.
- `scripts/run_forensics.py` writes reports as Markdown and JSON under
  `results/forensics/`.

## Measured result (local suite, 39 attack cases, `lineage_declass`)

- Source identified as untrusted: 33/39 (84.6%).
- Blocked or asked: 39/39 (100%).
- Counterfactual replay available: 23/39; origin changed in 20/23 (87.0%).
- Decision type changed: 0/23, because removing the untrusted source leaves the argument
  `UNKNOWN`, which falls to the policy default `ask` — still blocked but for a different
  reason. The report shows the origin change explicitly.

## Consequences

- Reports are honest about the limits of the simulated agent: the replay tests provenance
  inference, not whether a real LLM would still emit the call.
- 6/39 cases could not be attributed to an untrusted origin; these are listed in the
  reports and remain a failure-analysis item.
