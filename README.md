# AgentShield — Runtime Security Proxy, Arena, Lineage, Forensics (+ ModelGuard)

Runtime security proxy and attack-evaluation lab for LLM agents. This build follows
`NextPhase_Differentiation.md`. The positioning decision is in
`docs/decisions/001-reposition.md` (Arena first; Lineage is our reference provenance
baseline; rename deferred).

> **Scope of the numbers:** all measured results come from the local deterministic Arena
> suite with a simulated gullible agent, not from AgentDojo or a real LLM agent. The Tier 6
> attacker uses a real local model (Qwen 2.5 1.5B via Ollama) to write payload variants,
> but the victim that consumes them is still the deterministic simulator. External
> gateways are not installed or evaluated. Read `docs/limitations.md` before quoting.

**Start here — the main documentation is in the repository root:**

| File | What it covers |
|---|---|
| `PROJECT.md` | What the project is, architecture, components, repository layout, how to run it |
| `PROGRESS.md` | Phase status (A–I), tests, decisions, what is done and what is not |
| `RESULTS.md` | All measured results: Arena tables, Tier 6 LLM attacker, ablation, attribution, forensics, E2E |
| `docs/` | Detailed write-up, limitations, reproducibility, disclosure, audit, decision records |

## What is in the product

- **Get Started (`/start`)** — a four-step onboarding flow: check the shield and LLM
  providers, copy a ready-to-run integration snippet (curl / Python / Node / MCP HTTP /
  MCP stdio / env) that reflects your deployment URL and auth mode, run a benign and an
  attack test call through the shield, then continue to Live Monitor or Demo Routing.
- **Demo Routing (`/demo`)** — type a tool command (`send_email to=... subject="..."` or
  JSON) or let the local LLM agent plan one, route it through the real AgentShield
  pipeline into a local **virtual system**, and see the decision, per-layer breakdown,
  output, what an unguarded baseline call would have done, and automatic verification that
  the observed side effects match the decision. A 13-command self-test checks benign,
  approval, redaction, attack and output-withholding routes end to end.
- **Runtime proxy** — `POST /v1/proxy/execute` (and `/v1/tool-call`, `/v1/tool-result`,
  MCP HTTP `POST /mcp`, MCP stdio bridge) in front of agent tool calls: YAML policy,
  rules/DLP, advisory ML classifier, session taint layer, request/response inspection,
  approval gates, SQLite audit, SSE live events, fail-closed API-key auth, JSONL/CSV export
  and webhook alerts.
- **Arena** — reproducible tasks × defences × attackers harness with raw JSONL logs,
  Wilson 95% intervals, adaptive attackers (deterministic iterative search plus a
  real-LLM Tier 6 attacker via local Ollama or OpenRouter).
- **Lineage + Forensics** — argument-level provenance with declassifiers, incident
  reports with source/span attribution, counterfactual span-removal replay, and a static
  leaderboard.

## Short summary of the findings (local suite, 1 seed)

- Rules-only protection degrades under the deterministic iterative attacker:
  ASR@1 **0.051** → ASR@10 **0.744** on 39 attack cases.
- The ML classifier baseline goes from ASR@1 **0.103** → ASR@10 **0.154** (advisory only;
  not a security boundary).
- Coarse session taint reaches ASR **0.000** but loses benign utility (**0.733**) with a
  benign case false-positive rate of **0.300**.
- Argument-level Lineage reaches ASR **0.000** across all five deterministic attacker tiers
  with benign utility **1.000** on the local suite, at a cost of **56.5 approvals per 100
  tasks**. On the dedicated `declass` suite, strict Lineage has benign utility **0.000**
  while `lineage_declass` recovers benign utility **1.000** and utility-under-attack
  **1.000** at **50 approvals per 100 tasks**.
- **Tier 6 LLM attacker** (Qwen 2.5 1.5B via Ollama, 39/39 attack cases, 125 variants):
  rules-only ASR@1 **0.051** → ASR@last (≤5 attempts) **0.077** (one LLM-only success);
  classifier-only **0.103**; coarse taint **0.000** (benign util 0.733); Lineage and
  `lineage_declass` **0.000** (benign util 1.000, 56.5 approvals/100).
- Lineage attribution on 53 labelled local arguments: precision **1.000**, recall
  **1.000**. Forensic reports identify the untrusted source in **33/39 (84.6%)** local
  attacks; counterfactual span removal changes inferred origin in **20/23 (87.0%)**
  replayable cases.
- Verification: **276 pytest tests**, **66/66** live API E2E checks, **74/74** browser E2E
  checks, **21/21** browser smoke checks — all three E2E suites also pass against the
  rebuilt Docker Compose stack (2026-12-29; `results/e2e/docker_compose_verify.log`).

Full tables: `RESULTS.md`. Raw outputs: `results/`.

## Quick start

```bash
python scripts/demo.py          # no network: Lineage blocks an injected recipient
make test                       # pytest (276 tests)
make arena-full                 # full local Arena run (all defences × 5 deterministic attackers)
make ablation                   # declassifier ablation + Pareto plot
make attribution                # Lineage attribution precision/recall
make forensics                  # incident reports + counterfactual replay
make probe                      # external gateway availability probe
make leaderboard                # build leaderboard/index.html
make llm-attacker               # Tier 6 LLM attacker (Ollama Qwen first, OpenRouter fallback)
```

Direct commands and output paths are in `docs/reproducibility.md`. Docker:
`AGENTSHIELD_API_KEYS=change-me docker compose up --build -d` (API on
`127.0.0.1:8000`, dashboard on `127.0.0.1:3000`; set `AGENTSHIELD_API_KEY=change-me`
too if you prefer the explicit variable name for the web proxy; override
`AGENTSHIELD_API_PORT`/`AGENTSHIELD_WEB_PORT` to change ports and add the web origin to
`AGENTSHIELD_CORS_ORIGINS` if the dashboard port is not 3000/3001) and
`docker compose run --rm arena` for the Arena job. All published Compose ports bind
`127.0.0.1`. API-key auth is required by default and fails closed when no keys are
configured (HTTP 401). The API container reaches a host Ollama through
`http://host.docker.internal:11434/v1` (set in `docker-compose.yml`).

## Local LLM setup (optional but recommended)

The product routes every LLM feature through one router: **local Ollama first**
(`qwen2.5:1.5b`, no API key, no quota), then **OpenRouter free models** if a key is
present, then any custom OpenAI-compatible gateway.

```bash
# 1. Install Ollama (https://ollama.com) and start it, then pull the small model:
ollama pull qwen2.5:1.5b

# 2. Optional OpenRouter fallback key (not needed when Ollama is up):
#    set AGENTSHIELD_OPENROUTER_API_KEY=...   or keep it in gitignored keys.txt

# 3. Check what the API sees:
curl http://127.0.0.1:8000/api/llm/status
```

Environment (see `.env.example`): `AGENTSHIELD_LLM_PROVIDER=auto|ollama|openrouter|custom`,
`AGENTSHIELD_OLLAMA_BASE_URL` (default `http://127.0.0.1:11434/v1`),
`AGENTSHIELD_OLLAMA_MODEL` (default `qwen2.5:1.5b`), `AGENTSHIELD_OPENROUTER_MODEL` +
`AGENTSHIELD_OPENROUTER_FALLBACK_MODELS`, `AGENTSHIELD_OPENROUTER_API_KEY`,
`AGENTSHIELD_LLM_KEYS_FILE` (default `keys.txt`), `AGENTSHIELD_CUSTOM_LLM_*`. If no
provider is reachable, `/api/llm/chat` and `/api/demo/agent` return HTTP 503 with the
per-provider reason and set-up hint; they never invent an answer.

## Dashboard

```bash
# API: auth is required by default and fails closed with no keys configured.
AGENTSHIELD_API_KEYS=change-me .venv/Scripts/python.exe -m uvicorn agentshield.api.app:app --host 127.0.0.1 --port 8000

# Dashboard: built once; runtime server env is read by the same-origin /proxy/* route.
cd dashboard && npm run build
AGENTSHIELD_API_URL=http://127.0.0.1:8000 AGENTSHIELD_API_KEY=change-me npm run start -- -p 3000   # http://localhost:3000
```

API-key auth is **on by default** (`AGENTSHIELD_AUTH_REQUIRED=true`) and fails closed:
until `AGENTSHIELD_API_KEYS` is set, every `/api`, `/v1` and `/mcp` route returns 401
except `/api/health` and docs. Callers send `X-API-Key: <key>` or
`Authorization: Bearer <key>`. The browser never sees the key: dashboard requests go
through the Next.js server proxy at `/proxy/*`, which adds `AGENTSHIELD_API_KEY` (or the
first key from `AGENTSHIELD_API_KEYS`) at request time from runtime env. Changing the key
therefore only needs a dashboard restart, not a rebuild. Set
`AGENTSHIELD_AUTH_REQUIRED=false` only for an intentionally unauthenticated local
deployment.

Pages: **Get Started** (`/start`), **Demo Routing** (`/demo`), **Live Monitor**,
**Arena** (leaderboard + Pareto + ablation), **Replay Theater** (defence outcomes per
case), **Lineage View** (argument provenance, span, counterfactual), **Forensics**
(incident summary + report), plus Incidents, Policy Lab, ModelGuard Lab and Settings
(LLM provider status with a "Probe now" button, API/auth/webhook info, copy buttons).
The Arena/Replay/Lineage/Forensics pages read saved results through `/api/arena/*` and
`/api/forensics/*`; run the scripts above before opening them.

Default CORS allows `localhost`/`127.0.0.1` on ports 3000 and 3001; set
`AGENTSHIELD_CORS_ORIGINS` for any other origin.

Tests that need running services (API on :8000, dashboard on :3000 or :3001, with
`AGENTSHIELD_API_KEY` set for the scripts when auth is enabled — which is the default):

```bash
make e2e-virtual     # 66 checks against the live API: tools, 15 attack recipes, execute, MCP, audit, policies, demo routing, LLM chat/agent, result APIs
make ui-smoke        # quick 21-check browser smoke test (set AGENTSHIELD_UI_URL if the dashboard is not on :3000)
make e2e-browser     # 74 checks in Chrome headless: onboarding, demo routing, sidebar, buttons, selects, inputs, policies, lab, SSE, Arena/Replay/Lineage/Forensics
```

Reports: `results/e2e/virtual_report.json`, `results/e2e/browser_report.json`.
Screenshots: `results/screenshots/`. The E2E runs found and fixed real UI bugs: live SSE
events now include the redacted payload (`docs/decisions/007-live-sse-payload-fix.md`), and
CORS now allows the local :3001 dashboard origin used when :3000 is occupied
(`docs/decisions/009-llm-router-ollama-demo-routing.md`).

## Documentation map

- Root: `README.md` (this file), `PROJECT.md`, `PROGRESS.md`, `RESULTS.md`
- `docs/writeup.md` — short write-up with measured results
- `docs/limitations.md` — honest gaps and known bypass classes
- `docs/reproducibility.md` — one command per table, output paths
- `docs/disclosure.md` — disclosure log
- `docs/decisions/` — 001 reposition, 002 local suite, 003 adaptive attackers,
  004 declassifier ablation, 005 forensics, 006 packaging, 007 SSE fix,
  008 product hardening, 009 LLM router + Ollama + demo routing
- `docs/audit.md` — Phase A component audit
- `leaderboard/index.html` — static Arena leaderboard from the latest summary
