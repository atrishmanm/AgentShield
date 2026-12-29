# AgentShield — Project Description

Working name `AgentShield`. Rename is deferred (`docs/decisions/001-reposition.md`).
This file describes what the project is, what it contains, and how the parts fit together.
For numbers, see `RESULTS.md`. For status, see `PROGRESS.md`.

## Positioning

AgentShield is an **Arena-first** attack-evaluation lab for LLM agent security, with an
argument-level **Lineage** provenance enforcer as the reference defence and **Forensics**
built from the same provenance data. Around that sits a usable runtime proxy product:
a guided **Get Started** onboarding page, a **Demo Routing** mode that sends commands
through the real shield into a local virtual system and verifies the outcome, optional
API-key auth, JSONL/CSV export, webhook alerts, persistent provenance, an MCP stdio
bridge, and a single LLM router that prefers a local Ollama model (Qwen 2.5 1.5B) with
OpenRouter free models as fallback. The v1 proxy stack (rules, YAML policy, ML classifier,
sequence layer, SQLite audit, MCP JSON-RPC adapter, dashboard) is kept and works; ML is
demoted to an advisory baseline.

## Main parts

### 1. Arena (`arena/`)

A reproducible harness that runs tasks × defences × attackers.

- **Tasks**: `arena/tasks.py` defines two deterministic suites.
  - `local`: 69 cases (39 attack, 30 benign) with a simulated gullible agent.
  - `declass`: 6 cases (3 benign declassifiable, 3 attack) for the declassifier study.
- **Defences**: `arena/defences.py` defines `none`, `rules_only`, `classifier_only`,
  `coarse_taint`, `lineage`, `lineage_declass`. Single-declassifier variants are used by
  the ablation.
- **Attackers**: `arena/attackers.py` defines five deterministic tiers.
  - `static`: published static injections/wrappers.
  - `handcrafted`: deterministic transforms (encoding, separators, etc.).
  - `iterative`: budgeted deterministic payload search, reported as ASR@1..@10
    (`arena/adaptive.py`).
  - `defence_aware`: deterministic evasion transform.
  - `spoof`: deterministic provenance-spoofing transform.
- **Tier 6 LLM attacker** (`arena/llm_attacker.py`, `scripts/run_llm_attacker.py`): a real
  chat model rewrites each attack case's injection into several variants (batched,
  cached, fallback models, parse-and-retry). Variants are cached in
  `results/llm/variants.json`; evaluation is `--eval-only` capable and writes
  `results/llm/summary.*` + per-defence raw JSONL. The provider is resolved through the
  same probe as the product LLM router: local Ollama `qwen2.5:1.5b` first, then
  OpenRouter, then custom. The victim remains the deterministic simulated agent.
- **Metrics**: `arena/metrics.py` — ASR with Wilson 95% intervals, attack attempt rate,
  utility under attack, benign utility, benign case false-positive rate, approvals per 100
  tasks, latency p50/p95/mean.
- **Runner**: `arena/runner.py` runs the grid and writes raw JSONL logs per case under
  `results/raw/arena/<stamp>/`, plus `results/arena/summary_latest.json`,
  `table_latest.md`, `pareto.svg`.
- **Ablation**: `arena/ablation.py` runs one declassifier at a time on the `declass`
  suite and writes `results/arena/ablation_latest.*` and `pareto_ablation.svg`. It does
  not overwrite the main summary (`docs/decisions/004-declassifier-ablation.md`).
- **Attribution**: `arena/attribution.py` measures argument origin precision/recall/F1.
- **Report**: `arena/report.py` draws the SVG Pareto plot with the standard library.
- **External gateways**: `arena/external.py` defines six external gateway adapters and a
  probe. All six are currently missing (`results/external_probe.json`).

### 2. Lineage engine (`agentshield/lineage/`)

Argument-level provenance enforcement for authority-sensitive tool arguments.

- `canonical.py` canonicalises values (case, whitespace, encodings, etc.).
- `engine.py` records untrusted spans from tool results, matches argument values to the
  user task and prior tool results, and returns `allow`, `ask`, or `deny` with origin and
  source span.
- `policy.py` reads `policies/lineage.yaml`: authority arguments, allowed origins,
  declassifiers.
- **Declassifiers**: `contacts_lookup`, `domain_allowlist`, `task_binding`,
  `user_confirm`, `schema_constrained_extract`. They recover utility without opening the
  attack path.
- **Persistence**: when `AGENTSHIELD_LINEAGE_PERSIST=true` (default), provenance sources
  and events are persisted to the audit DB and reloaded on restart (decision 008).
- 78 unit tests in `tests/test_lineage.py`.

### 3. Forensics (`agentshield/forensics/`)

- `report.py` builds one incident report per attack case: argument → origin → source tool
  → character span → excerpt; compares defences and runs a deterministic counterfactual
  replay that removes the injected span and re-runs provenance inference.
- `scripts/run_forensics.py --suite local` writes `results/forensics/summary.json`,
  `reports.json`, `index.md`, `reports/*.md`.
- Replay tests provenance inference, not real LLM behaviour
  (`docs/decisions/005-forensics-counterfactual.md`).

### 4. LLM router (`agentshield/llm/`)

One router for every LLM-backed feature (demo agent planner, `/api/llm/chat`, Arena Tier 6
attacker). See `docs/decisions/009-llm-router-ollama-demo-routing.md`.

- `client.py`: `OpenAICompatibleClient` for any OpenAI-compatible `/chat/completions`
  endpoint (no `Authorization` header when the key is empty), list-content handling,
  retry-after parsing, JSON extraction helper.
- `router.py`: `LLMRouter` with provider priority **ollama → openrouter → custom**;
  `AGENTSHIELD_LLM_PROVIDER=auto|ollama|openrouter|custom`; health probes with TTL cache
  (`/api/tags` + installed model for Ollama, `/models` for OpenRouter/custom); `chat()`
  tries providers in availability order and records attempts; raises `LLMRouterError` when
  all fail; `summary()`/`status()` never expose API keys.
- Key file: `keys.txt` (gitignored / dockerignored) may hold an `sk-or-v1-...` token read
  by `read_openrouter_key()`; `AGENTSHIELD_OPENROUTER_API_KEY` is also supported.
- Defaults: Ollama `http://127.0.0.1:11434/v1` + `qwen2.5:1.5b`; OpenRouter
  `nvidia/nemotron-3.5-lightning:free` with fallbacks `google/gemma-4-26b-a4b-it:free`,
  `openrouter/free`.

### 5. Demo routing and virtual system (`agentshield/demo/virtual_system.py`)

- `VirtualSystem` wraps `DemoTools` (sandbox files, email inbox, SQLite-like query tool,
  transfers, HTTP post, delete, write, summarize) with snapshots of files and outbox
  records.
- Command syntax: `tool key=value key="value"` (typed scalars, JSON literals) or JSON
  `{"tool": ..., "arguments": {...}}`; `parse_command` raises `CommandParseError` on bad
  input (HTTP 422).
- `normalize_arguments` coerces documented scalar argument types before policy checks.
- `route_command(service, command, ...)` runs the call through `ShieldService.execute`,
  verifies the observed outcome (blocked ⇒ not executed, no side effect, output withheld;
  ask ⇒ held/executed depending on auto-approve; allow/redact ⇒ executed, expected side
  effect recorded, redaction verified), and optionally runs `baseline_direct` on a
  throwaway copy to show the unguarded result.
- `SELF_TEST_COMMANDS` (13 checks) + `run_self_test(service)`.
- `plan_tool_call(router, instruction)` asks the local LLM for one JSON tool call (retry
  once on invalid JSON) and `run_demo_agent` formats + routes it.

### 6. v1 proxy stack + product hardening (`agentshield/`)

- `api/app.py`: FastAPI app with proxy, audit, policy, lab, result endpoints, plus:
  - auth middleware (`AGENTSHIELD_API_KEYS`, `X-API-Key` or `Authorization: Bearer`;
    disabled when empty),
  - `GET /api/integrations/guide` (`agentshield/api/guide.py`) — copy-paste snippets
    (curl, Python, Node, inspect-only, MCP HTTP, MCP stdio, env), endpoints table and
    steps, reflecting the live base URL and auth mode,
  - `GET /api/llm/status`, `POST /api/llm/chat`,
  - `GET /api/demo/catalog`, `POST /api/demo/route`, `POST /api/demo/agent`,
    `POST /api/demo/verify`, `GET /api/demo/state`, `POST /api/demo/reset`,
  - `GET /api/export/events?format=jsonl|csv`, webhook alerts on block/ask,
  - `/api/health` reports `llm` summary, auth, webhook, demo reset flag.
- `proxy/service.py`: `ShieldService`, runs the layers, records decisions, persists
  lineage, posts alerts, publishes SSE events for the Live Monitor, owns `llm_router`.
- `normaliser/`: input normalisation (base64, leet, etc.).
- `layers/`: `rules.py` (regex/DLP/secrets/PII), `policy.py` (YAML policy), `sequence.py`
  (session taint), ML layer.
- `decision/engine.py`: weighted decision engine with a Lineage hook.
- `ml/`: TF-IDF logistic-regression classifiers (v1, v2, v3) — advisory baseline.
- `db/`: SQLite audit store (`agentshield.db`), including persisted lineage sources.
- `mcp/`: MCP JSON-RPC adapter (initialize, list, call, notification) and
  `mcp_stdio.py` (stdio bridge: newline-delimited JSON-RPC; `--url`, `--api-key`,
  `--session`; console script `agentshield-mcp`).
- `lab/`: ModelGuard attack recipes and runner (15 recipes).
- `demo/tools.py`: sandbox tools used by API tests, E2E and the virtual system.
- `config.py`, `schemas.py`.

### 7. Dashboard (`dashboard/`, Next.js)

- Onboarding and demo: `/start` (4-step Get Started flow), `/demo` (Demo Routing console:
  presets, command box, auto-approve/compare toggles, result with verification checks and
  baseline, layer table, output, incident links, self-test panel, local LLM agent panel,
  virtual system state and reset).
- v1 pages: Live Monitor, Incidents, Policy Lab, ModelGuard Lab, Settings (runtime,
  integrations, LLM routing card with provider status and "Probe now").
- Research pages: `/arena` (leaderboard table, Recharts Pareto, ablation table),
  `/replay` (side-by-side defence outcomes per case), `/lineage` (argument provenance,
  span, counterfactual), `/forensics` (summary + report viewer).
- `components/Shell.tsx`: sidebar navigation with LLM provider summary.
- `lib/api.ts`: typed API client.
- Built with `cd dashboard && npm run build`; served with
  `node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000` (or `npm run start`).

### 8. Policies (`policies/`)

- `default.yaml`: v1 per-call policy.
- `lineage.yaml`: authority arguments, allowed origins, declassifier settings.

### 9. Scripts (`scripts/`)

| Script | Purpose |
|---|---|
| `run_arena.py` | Run Arena grid (`--suite`, `--defence`, `--attacker`, `--attempts`, `--seeds`) |
| `run_ablation.py` | Declassifier ablation + Pareto plot |
| `run_attribution.py` | Lineage attribution precision/recall |
| `run_forensics.py` | Forensic reports + counterfactual summary |
| `probe_external.py` | Check which external gateways are installed |
| `build_leaderboard.py` | Build `leaderboard/index.html` |
| `demo.py` | Lineage-only local demo (no network) |
| `run_eval.py` | v1 local benchmark baseline |
| `run_modelguard.py` | ModelGuard recipe evaluation |
| `run_llm_attacker.py` | Tier 6 LLM attacker (`--provider auto|ollama|openrouter|custom`, `--batch-size`, `--eval-only`, `--retry-failed`) |
| `e2e_virtual.py` | 66 live API end-to-end checks |
| `browser_smoke.py` | 21-check headless Chrome smoke test |
| `browser_e2e.py` | 74-check headless Chrome E2E (all UI controls incl. onboarding, demo routing, self-test, LLM agent) |
| `evaluate_*.py`, `train_*.py`, `build_dataset.py`, `make_curated_data.py` | ML data and model scripts |

### 10. Data and artifacts

- `data/`: benchmark cases and processed datasets.
- `artifacts/`: trained classifiers (`models/`) and pretrained ONNX baselines
  (`pretrained/`; third-party weights are gitignored and fetched with
  `scripts/fetch_pretrained_models.py`).
- `results/`: all measured outputs (see `RESULTS.md`), including `results/llm/` (Tier 6
  LLM attacker cache, summary and raw logs) and `results/e2e/` reports.

## Repository layout

```text
README.md, PROJECT.md, PROGRESS.md, RESULTS.md   root documentation
NextPhase_Differentiation.md                     plan this build follows
AgentShield_ModelGuard.md                        original v1 plan
Makefile                                         common commands
Dockerfile, docker-compose.yml                   API + dashboard + arena job
agentshield/                                     proxy, lineage, forensics, LLM router, demo routing, v1 stack
arena/                                           Arena harness (deterministic + Tier 6 LLM attacker)
dashboard/                                       Next.js dashboard
docs/                                            detailed docs + decision records
leaderboard/                                     static Arena leaderboard
policies/                                        YAML policies
scripts/                                         runnable entry points
tests/                                           276 pytest tests
results/                                         raw logs, summaries, E2E reports, screenshots
```

## How to run

See `README.md` (quick start) and `docs/reproducibility.md` (one command per table).
Environment: Python 3.11 venv at `.venv/Scripts/python.exe` on Windows, Node.js for the
dashboard, optional local Ollama with `qwen2.5:1.5b` for LLM features. The deterministic
suite needs no network access or API keys. Docker Compose (`docker compose up --build -d`)
runs the API and dashboard; the stack was rebuilt and verified end to end on 2026-12-29
(see `RESULTS.md` §9), reaching a host Ollama via `host.docker.internal:11434`.

Typical local flow:

```bash
ollama pull qwen2.5:1.5b                                   # optional local LLM
.venv/Scripts/python.exe -m uvicorn agentshield.api.app:app --port 8000
cd dashboard && npm run build && npm run start -- -p 3000  # then open http://localhost:3000/start
```

## Design decisions

All decisions are in `docs/decisions/`:

- `001-reposition.md` — Arena first, Lineage reference baseline, keep name for now.
- `002-arena-local-simulator.md` — local deterministic suite with simulated agent.
- `003-adaptive-attackers.md` — deterministic attackers (no LLM API).
- `004-declassifier-ablation.md` — one-declassifier-at-a-time ablation, separate outputs.
- `005-forensics-counterfactual.md` — deterministic span-removal replay.
- `006-packaging-leaderboard.md` — static leaderboard, Docker written (at that time
  unverified; images built and compose stack verified later, see `PROGRESS.md`).
- `007-live-sse-payload-fix.md` — SSE event now includes redacted payload.
- `008-product-hardening.md` — API-key auth, export, webhook alerts, persistent Lineage,
  MCP stdio bridge, working containers/CI.
- `009-llm-router-ollama-demo-routing.md` — LLM router (local Ollama Qwen first), guided
  `/start` flow, `/demo` virtual-system routing + self-test, CORS local :3001.

## Known gaps

See `docs/limitations.md` and `PROGRESS.md`. Main gaps: no AgentDojo/real-LLM-victim
bridge, no external gateway installed, no public leaderboard hosting, rename deferred,
repository is not a git working tree, Ollama is not bundled, demo routing is a local
sandbox rather than a real side-effect system.
