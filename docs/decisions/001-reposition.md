# 001 — Reposition: Arena-first, Lineage as reference baseline

Date: 2026-12-24
Status: accepted
Supports: `NextPhase_Differentiation.md` Phase A gate.

## Context

Phase A requires a re-run of the competitive search before continuing, and defines a kill
criterion: if someone already ships argument-level provenance for MCP, Arena becomes the lead
contribution and Lineage becomes a baseline we compare against.

The search (December 2026) found a much more crowded space than the plan assumed:

| Finding | Source |
|---|---|
| **AgentTaint** — "provenance-aware firewall for MCP tool calls" returning ALLOW / CONFIRM / BLOCK based on where sensitive arguments (recipient, URL, path, command) came from. PyPI `agenttaint` 1.0.2, Dec 2026 | pypi.org/project/agenttaint |
| **TaintGate / taintgate-mcp** — deterministic IFC and taint-tracking firewall for MCP, provenance tracking, approvals, benchmark | pypi.org/project/taintgate-mcp, github.com/Sigmoid1723/TaintGate |
| **taintline** — red-team harness for agents/MCP with canary-leak scoring and confidence intervals | pypi.org/project/taintline |
| **taintmcp** — MCP gateway with output tainting, provenance tracking, policy engine | github.com/khs28/taintmcp |
| **GuardrailBench** — vendor-neutral benchmark of agent guardrails, attack + benign-twin pair scoring, checkpoints | github.com/Jagga-tech/guardrailbench |
| **AgentShield Benchmark** — name already used by an existing commercial benchmark (also shows the working name "AgentShield" is taken) | github.com/doronp/agentshield-benchmark |
| Other comparative suites: Agent Egress Bench, AgentDefense-Bench, firewall-defenses.github.io, AltayBench | search results |
| Candidate names "Provenant", "Cordon", "Kestrel", "Taintline", "Linewatch" are all already used by other projects | PyPI / GitHub |

## Options

1. **Keep the original positioning** (Lineage + Arena) and claim novelty for argument-level
   provenance. Rejected: AgentTaint and TaintGate already ship this, and the name space is taken.
2. **Drop the project.** Rejected: there is still an open gap the plan identified — an
   *adaptive*, *utility-aware*, reproducible evaluation of open-source agent firewalls with
   confidence intervals and raw logs. Existing suites are static or vendor-run; GuardrailBench
   is pair-scored but the search found no public adaptive-attack loop with utility Pareto in it.
3. **Pivot to Arena-first.** Arena becomes the lead contribution. Lineage is implemented as a
   serious reference defence (our own argument-level provenance engine with declassifiers) and
   is evaluated as one more adapter in the same harness, next to coarse taint and the ML
   baselines. Rejected names: keep package name `agentshield` for now to avoid a risky
   monorepo-wide rename; pick a public name in Phase G after a fresh availability check.

## Choice

Option 3. Concretely:

- Build `arena/` as a separate package with tasks, defences, attackers, metrics (Wilson 95%
  intervals), raw JSONL logs, and one-command runs.
- Build `agentshield/lineage/` as the reference provenance enforcer (canonicalisation, value
  matching, authority-argument policy, declassifiers) with unit tests.
- Keep v1 components and tests working. ML stays as an Arena baseline and is advisory only
  in the new decision path.
- Do not claim "first", "state of the art" or "unbreakable". Report measured numbers only.
- Rename the project is **deferred** to packaging (Phase G); document the collision and pick a
  verified free name then.

## Go / no-go note

**Go**, narrowed scope:

- Novelty of argument-level provenance itself: **no** (AgentTaint/TaintGate exist).
- Novelty of a vendor-neutral guardrail benchmark with benign twins: **no** (GuardrailBench
  exists).
- Remainder we can still own: an open, reproducible **adaptive** attacker loop (static →
  handcrafted → iterative / defence-aware / provenance-spoofing) that scores every defence on
  **security *and* utility *and* human-approval cost** with confidence intervals and saved raw
  logs. This is a narrower claim; state it that way in every write-up.
- Constraints: this repo has no `.git`, so results are on disk only. AgentDojo and external
  gateway adapters (agenttaint, taintgate, mcp-policyproxy) still need to be installed and
  bridged; local deterministic tasks are used first so every phase has a runnable baseline.

## Consequences

- Lineage is no longer sold as the headline; it is our reference adapter/baseline.
- The `arena/` package and `Makefile` become the main entry points.
- Phase B/C acceptance can be met on the local suite before the AgentDojo/MCP bridge is done;
  the bridge stays a known gap in `docs/limitations.md`.
