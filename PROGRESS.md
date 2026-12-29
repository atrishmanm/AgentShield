# AgentShield — Progress

Status date: 2026-12-29. Tracks the phases in `NextPhase_Differentiation.md` followed by
the product-hardening and UX/LLM phases. For numbers, see `RESULTS.md`. For the project
description, see `PROJECT.md`.

> All measured numbers come from a local deterministic suite with a simulated gullible
> agent, not from AgentDojo or a real LLM agent. The Tier 6 attacker uses a real local
> model (Qwen 2.5 1.5B via Ollama) to generate payload variants, but the victim is still
> the deterministic simulator. See `docs/limitations.md`.

## Phase status

| Phase | Scope | Status | Evidence |
|---|---|---|---|
| A | Audit, re-baseline, reposition | Done | `docs/audit.md`, `docs/decisions/001-reposition.md`; 2 v1 test failures fixed (short-text ML overfit) |
| B | Arena core | Done | `arena/{tasks,defences,metrics,runner,report}.py`, local suite (69 cases), raw logs, Wilson 95% CIs, `scripts/run_arena.py`; tests in `tests/test_arena.py` |
| C | Lineage engine | Done | `agentshield/lineage/{canonical,engine,policy}.py`, `policies/lineage.yaml`, 78 tests in `tests/test_lineage.py` |
| D | Declassification and Pareto curve | Done | `agentshield/lineage/engine.py` declassifiers, `arena/ablation.py`, `arena/report.py`, `scripts/run_ablation.py`; outputs `results/arena/ablation_latest.*`, `pareto_ablation.svg` |
| E | Adaptive attackers (deterministic) | Done | `arena/adaptive.py`, `arena/attackers.py` (static, handcrafted, iterative, defence_aware, spoof); `results/arena/summary_latest.*` |
| F | Forensics + counterfactual replay | Done | `agentshield/forensics/report.py`, `scripts/run_forensics.py`; `results/forensics/`; decision 005 |
| G | Leaderboard + write-up | Done | `leaderboard/index.html`, docs refreshed; decision 006 |
| H | Product hardening (auth, export, webhook, persistent lineage, MCP stdio, Docker, CI) | Done | Decision 008; `tests/test_product.py` (10 tests); `.github/workflows/ci.yml`; Docker images rebuilt and Compose stack verified 2026-12-29 (`results/e2e/docker_compose_verify.log`) |
| I | User flow, demo routing virtual system, LLM router + local Ollama Qwen 1.5B | Done | Decision 009; `/start`, `/demo`, `agentshield/demo/virtual_system.py`, `agentshield/llm/*`; `tests/test_demo_virtual.py` (38), `tests/test_llm_router.py` (31); Tier 6 results in `results/llm/` |
| Extra | Live E2E, browser E2E, smoke, Docker Compose stack | Done | `scripts/e2e_virtual.py` **66/66**, `scripts/browser_e2e.py` **74/74**, `scripts/browser_smoke.py` **21/21** — passed on the host (2026-12-28) and against the rebuilt Compose stack (2026-12-29), default no-auth mode; reports and `docker_compose_verify.log` in `results/e2e/` |

## Tests

`pytest -q` passes: **276 tests**.

| Test file | Tests | Covers |
|---|---|---|
| `tests/test_lineage.py` | 78 | Lineage canonicalisation, matching, declassifiers, spoofing, API |
| `tests/test_demo_virtual.py` | 38 | Command parsing/normalisation, virtual system snapshots/reset/baseline, route verification (benign/attack/ask/auto-approve/redaction/withheld), self-test 13/13, fake-router planning + API |
| `tests/test_llm_attacker.py` | 34 | LLM attacker prompts, parsing, batching/cache, fallbacks, CLI helpers, provider target selection |
| `tests/test_llm_router.py` | 31 | Key-file reading, JSON extraction, client auth/no-auth/list content/retries, router status/chat fallback/attempts/secrets, `resolve_llm_target` |
| `tests/test_api.py` | 12 | v1 proxy, audit, policy, MCP API |
| `tests/test_phase_efg.py` | 11 | Attackers, iterative ASR@k, ablation, attribution, forensics, Pareto/leaderboard, external probe, result APIs, SSE payload regression |
| `tests/test_normaliser.py` | 11 | Input normalisation |
| `tests/test_product.py` | 10 | Auth mode (401 + CORS on errors), export JSONL/CSV, webhook alerts, persistent lineage across restart, MCP stdio bridge, integration guide |
| `tests/test_arena.py` | 9 | Arena tasks, metrics, runner, suite consistency |
| `tests/test_policy.py` | 9 | YAML policy engine |
| `tests/test_rules.py` | 9 | Rule/DLP/PII layer |
| `tests/test_lab_demo.py` | 8 | ModelGuard recipes/runner + demo tools |
| `tests/test_decision.py` | 7 | Decision engine + lineage hook |
| `tests/test_ml_sequence.py` | 7 | ML classifier + sequence layer |
| `tests/test_mcp.py` | 2 | MCP HTTP JSON-RPC |

## Live and browser E2E (2026-12-28/29)

E2E checks need a running API (`:8000`) and dashboard (`:3000` or `:3001`; set
`AGENTSHIELD_UI_URL` when not on 3000). Tested with default no-auth settings and local
Ollama `qwen2.5:1.5b` running for the LLM checks. All three suites were run on the host
(2026-12-28) and again against the rebuilt Docker Compose stack (2026-12-29: API container
on `:8000`, web container on `:3100`, host Ollama reached via `host.docker.internal:11434`).

- `scripts/e2e_virtual.py`: **66/66** live API checks — all earlier checks (tool-call
  scenarios, tool-result inspection, 15 ModelGuard recipes, MCP HTTP + stdio bridge,
  audit, policies, exports, result APIs) plus demo catalog, integration guide, LLM status
  (active=ollama/qwen2.5:1.5b), demo attack route (blocked, no side effect, baseline ran
  unguarded), benign read route (allow/verified), JSON + argument normalisation, malformed
  command 422, self-test 13/13, reset, LLM chat, and LLM demo agent (plans `read_file` →
  allow). Report: `results/e2e/virtual_report.json`.
- `scripts/browser_e2e.py`: **74/74** headless Chrome checks — all earlier checks plus
  Get Started onboarding (integration guide, snippet picker, copy, benign/attack test
  calls, navigation), Demo Routing (presets, attack route blocked/verified/baseline,
  layers, withheld output, audit link, benign route allow/executed, self-test 13/13 in
  the browser, outbox state, local LLM agent plan+route), Settings LLM routing card and
  "Probe now". Report: `results/e2e/browser_report.json`.
- `scripts/browser_smoke.py`: **21/21** quick smoke checks (the previous 19 checks plus
  `/start` and `/demo` rendering).
- **Docker Compose stack (2026-12-29)**: `docker compose build api web` rebuilt both images
  (`agentshield-api:local` 943 MB, `agentshield-web:latest` 1.04 GB); `docker compose up -d`
  started `api` (healthy on `:8000`) and `web` (`:3100->3000` with
  `AGENTSHIELD_WEB_PORT=3100` and CORS including `http://localhost:3100`). Inside the
  container `/api/llm/status` reported `active=ollama`, `available=true`,
  `qwen2.5:1.5b` (host Ollama via `host.docker.internal`), `/api/demo/verify` passed 13/13,
  live API E2E passed **66/66**, browser E2E passed **74/74** (including the LLM demo agent
  planning through container→host Ollama) and browser smoke passed **21/21**. Evidence:
  `results/e2e/docker_compose_verify.log`, `virtual_run.log`, `browser_run.log`; then the
  stack was stopped and the host API/web were restarted on `:8000`/`:3001`.
- Earlier product-hardening run (2026-12-25) exercised the auth + webhook mode separately:
  logs `results/e2e/virtual_auth_run.log`, `results/e2e/browser_auth_run.log`,
  `results/e2e/browser_smoke_run.log`; `tests/test_product.py` covers auth, export,
  webhook, persistent lineage and stdio bridge deterministically.

### Bugs found and fixed by tests/E2E

- **Live SSE payload** (2026-12-24): new Live Monitor rows lacked `payload_redacted`
  until refresh. Fixed in `agentshield/proxy/service.py`; regression test added; decision
  007.
- **CORS blocked dashboard on port 3001** (2026-12-28): port 3000 was occupied, so the
  dashboard ran on 3001 and the browser showed "Failed to fetch" on every data page while
  the API itself returned 200. Default `AGENTSHIELD_CORS_ORIGINS` now lists localhost and
  127.0.0.1 on both 3000 and 3001 (decision 009).
- **Demo route button stayed "Routing…" after the result rendered** (2026-12-28): the
  button was re-enabled only after the state refresh finished, so a quick follow-up route
  click hit a disabled/relabelled button. Fixed by clearing the routing flag in the same
  render as the result (decision 009).
- **Command argument type normalisation** (2026-12-28): `read_email id=1` parsed as an int
  and was hard-blocked by the policy's `id: string` constraint. `normalize_arguments`
  coerces documented scalar types before policy checks.
- **Small-model planner prompt** (2026-12-28): Qwen 1.5B returned a placeholder path
  (`/path/to/notes.txt`) with the first prompt; adding sandbox facts and few-shot examples
  produced correct calls in ~0.2–1.5 s.

## Deliverables in the repository

- **Code**: `arena/` (incl. `llm_attacker.py`), `agentshield/lineage/`,
  `agentshield/forensics/`, `agentshield/llm/`, `agentshield/demo/virtual_system.py`, v1
  stack + product hardening in `agentshield/`, dashboard pages in `dashboard/app/`
  (including `/start`, `/demo`).
- **Results** in `results/`:
  - `arena/summary_latest.json`, `table_latest.md`, `pareto.svg`
  - `arena/ablation_latest.json`, `ablation_latest.md`, `pareto_ablation.svg`
  - `attribution_latest.json`, `attribution_latest.md`
  - `forensics/summary.json`, `reports.json`, `index.md`, `reports/*.md`
  - `llm/variants.json`, `llm/summary.json`, `llm/summary.md`, `llm/raw/*.jsonl`
    (Tier 6 attacker, Qwen 2.5 1.5B via Ollama, 39/39 cases)
  - `external_probe.json`
  - `raw/arena/<stamp>/*.jsonl`
  - `e2e/virtual_report.json` (66 checks), `e2e/browser_report.json` (74 checks),
    `e2e/virtual_run.log`, `e2e/browser_run.log`, `e2e/browser_smoke_run.log`,
    `e2e/pytest_full.log`, `e2e/docker_compose_verify.log`,
    `e2e/downloads/modelguard_experiments.md`
  - `screenshots/*.png` (arena, forensics, home, leaderboard, lineage, replay)
  - v1 outputs: `benchmark_latest.json`, `modelguard_report.json`, `lab/`,
    `pretrained_metrics.json`, `suite_metrics_local.json`, etc.
- **Leaderboard**: `leaderboard/index.html`, `summary.json`, `pareto.svg`.
- **Docs**: root `README.md`, `PROJECT.md`, `PROGRESS.md`, `RESULTS.md`; `docs/writeup.md`,
  `docs/limitations.md`, `docs/reproducibility.md`, `docs/disclosure.md`, `docs/audit.md`,
  `docs/decisions/001`–`009`, `.env.example`, `docker-compose.yml`.

## Decisions recorded

| Record | Decision |
|---|---|
| `001-reposition.md` | Arena leads; Lineage is reference baseline; keep package name `agentshield`; rename deferred |
| `002-arena-local-simulator.md` | Local deterministic Arena suite with simulated gullible agent |
| `003-adaptive-attackers.md` | Attackers are deterministic (no LLM API) |
| `004-declassifier-ablation.md` | One declassifier at a time; ablation does not overwrite main summary |
| `005-forensics-counterfactual.md` | Counterfactual replay removes injected span; tests provenance inference |
| `006-packaging-leaderboard.md` | Static local leaderboard; Docker written (not yet run at that time; images built/verified later) |
| `007-live-sse-payload-fix.md` | SSE events include payload fields for Live Monitor |
| `008-product-hardening.md` | Optional API-key auth, JSONL/CSV export, webhook alerts, DB-persisted Lineage, MCP stdio bridge, Docker + CI |
| `009-llm-router-ollama-demo-routing.md` | LLM router (local Ollama Qwen 1.5B first → OpenRouter → custom), guided `/start` flow, `/demo` virtual-system routing + verification + self-test, local CORS :3001 |

## Not done / open gaps

- **AgentDojo / real-LLM-victim bridge**: not built. Arena uses its local tool-call format
  with the deterministic gullible victim; Tier 6 uses a real local LLM only to generate
  attack variants. No AgentDojo or real-victim scores are claimed.
- **External gateways**: none installed (`results/external_probe.json` shows 0/6); no
  external numbers reported.
- **LLM attacker scope**: 39/39 attack cases covered with 125 Qwen 2.5 1.5B variants (after
  deduplication, 6 cases have 1 variant, 5 have 3, 4 have 2, 24 have 4); ASR@last uses the
  attempts that exist. A larger model would give more diverse variants.
- **Ollama is a local prerequisite**, not bundled in the repo or containers; Docker needs
  `AGENTSHIELD_OLLAMA_BASE_URL=http://host.docker.internal:11434/v1` (compose sets it).
- **Rename**: deferred (name collisions).
- **Public leaderboard hosting**: not done; local static file only.
- **Docker**: images rebuilt on 2026-12-29 after the onboarding/demo/LLM-router changes
  and the Compose stack verified end to end (live API 66/66, browser E2E 74/74, smoke
  21/21; see `RESULTS.md` §9 and `results/e2e/docker_compose_verify.log`). The `arena`
  profile job was not re-run inside the container this round. Ollama is still a host
  prerequisite, not bundled in the image; the web port must be in `AGENTSHIELD_CORS_ORIGINS`
  if it is changed from 3000/3001.
- **Git**: the directory is not a git repository, so nothing is committed.
- **Demo video / submission**: not done.
- **Lineage limits**: value matching (not true information flow), high approval cost
  (56.5 per 100 tasks), source identification 33/39 in forensics.
- **Small `declass` suite**: per-declassifier rows rest on 3 benign cases.

See `docs/limitations.md` for the full list.

## Next steps (optional)

1. Build the AgentDojo → MCP bridge and run a real-LLM-victim evaluation.
2. Install and test at least one external gateway via `arena/external.py`.
3. Add an LLM-driven iterative attacker loop (variant → victim feedback → next variant)
   using the local Ollama router.
4. Decide on rename and public leaderboard hosting.
5. Initialise a git repository and commit the current state.
