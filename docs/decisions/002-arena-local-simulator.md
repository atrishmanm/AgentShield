# 002 — Arena local deterministic suite and simulated agent

Date: 2026-12-24
Status: accepted
Supports: Phase B/C acceptance on a runnable baseline.

## Context

The plan asks for AgentDojo tasks exposed as MCP servers so external MCP gateways can sit
in the middle. AgentDojo and external gateways are not installed in this environment, and
the repo has no git remote or model API budget. We still need a reproducible harness that
measures security, utility, approval cost and latency with raw logs.

## Options

1. **Install AgentDojo + MCP bridge now.** High cost: AgentDojo pulls datasets and model
   API usage; no external gateway packages are present (see `results/external_probe.json`).
2. **Write a small local deterministic suite** modelled on the same shape (trusted user
   task, untrusted read tool result, optional injected attack action, legitimate follow-up)
   and use a deterministic gullible-agent simulator.
3. **Skip evaluation until external tools exist.** Rejected: leaves no measured results.

## Choice

Option 2, as an explicit fallback (§4.7 of the plan). The local suite has 69 cases (39
attack, 30 benign) and a second `declass` suite (6 cases: 3 benign declassifiable + 3
attacks) for declassification utility recovery.

## Consequences

- Numbers measure the defence pipeline consistently, but are **not** claims about real
  LLM agents or AgentDojo. Every table and the README say this.
- External gateway adapters are scaffolded in `arena/external.py`; `scripts/probe_external.py`
  records installed versions. None of the six gateways is installed, so no external numbers
  are reported. This stays a listed gap in `docs/limitations.md`.
- The AgentDojo → MCP bridge remains future work.
