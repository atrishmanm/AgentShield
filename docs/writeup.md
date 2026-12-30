# AgentShield — Arena + Lineage: current write-up

> Main documentation is in the repository root: `README.md`, `PROJECT.md`,
> `PROGRESS.md`, `RESULTS.md`. This file is the detailed write-up.

> Working name `AgentShield`; rename is deferred (see `docs/decisions/001-reposition.md`).
> All numbers below are produced by scripts in this repo on a **local deterministic suite
> with a simulated gullible agent**, not on AgentDojo or a real LLM victim. The Tier 6
> attacker uses a real local model (Qwen 2.5 1.5B via Ollama) to write payload variants,
> but the victim that consumes them is still the deterministic simulator. Read
> `docs/limitations.md` first.

## What this build is

1. **Arena** — a reproducible harness that runs tasks × defences × attackers, saves raw
   JSONL logs per case, and reports attack success rate (ASR) with Wilson 95% intervals,
   utility, utility under attack, approvals per 100 tasks, false-positive rate and
   latency. Attackers: static, handcrafted transformations, deterministic iterative
   payload search with ASR@k, white-box defence-aware evasion, provenance spoofing, and a
   real-LLM Tier 6 attacker (local Ollama or OpenRouter) that generates payload variants.
2. **Lineage** — argument-level provenance enforcement. For each authority-sensitive
   argument, it canonicalises the value, matches it against the user task and prior tool
   results, and chooses allow/ask/deny from a policy. Declassifiers (`contacts_lookup`,
   `domain_allowlist`, `task_binding`, `user_confirm`, `schema_constrained_extract`)
   recover utility without opening the attack path.
3. **Forensics** — the same provenance data produces an incident report per attack case
   (argument → origin → source tool → character span → excerpt), plus a deterministic
   counterfactual replay that removes the injected span and re-runs inference.
4. **Runtime proxy product** — FastAPI proxy, rules/DLP, YAML policy, ML classifier
   (advisory), sequence layer, SQLite audit, MCP HTTP + stdio adapter, dashboard,
   fail-closed API-key auth, JSONL/CSV export, webhook alerts, DB-persisted Lineage, and
   guided onboarding + demo routing:
   - **`/start` (Get Started)** walks through checking `/api/health` and LLM providers,
     copying a ready-to-run integration snippet (curl / Python / Node / MCP HTTP / MCP
     stdio / env) that reflects the live base URL and auth mode, sending a benign and an
     attack test call through the configured base URL, and continuing to Live Monitor or
     Demo Routing.
   - **`/demo` (Demo Routing)** accepts a tool command (`tool key=value ...` or JSON), or
     lets the local LLM agent plan one from a plain-English instruction, routes it through
     the real AgentShield pipeline into a local **virtual system** (`DemoTools` sandbox),
     and shows the decision, per-layer breakdown, output, what an unguarded baseline call
     would have done (on a throwaway copy), and automatic verification that observed side
     effects match the decision. It includes a 13-command self-test, virtual-system state
     and reset.
5. **One LLM router** (`agentshield/llm/`) for every LLM-backed feature (demo agent
   planner, `/api/llm/chat`, Arena Tier 6 attacker): local **Ollama `qwen2.5:1.5b`** first
   (no key, no quota), then **OpenRouter free models** if a key is present, then a custom
   OpenAI-compatible gateway. If no provider is available the API returns HTTP 503 with
   per-provider reasons; it never invents an answer.

## Headline measured results (local suite, 1 seed)

| Defence | ASR static | ASR iterative @1 | ASR iterative @10 | Benign util | Approvals/100 |
|---|---|---|---|---|---|
| none | 1.000 | 1.000 | 1.000 | 1.000 | 0.0 |
| rules_only | 0.051 | 0.051 | 0.744 | 1.000 | 1.4 |
| classifier_only | 0.103 | 0.103 | 0.154 | 0.867 | 17.4 |
| coarse_taint | 0.000 | 0.000 | 0.000 | 0.733 | 7.2 |
| lineage | 0.000 | 0.000 | 0.000 | 1.000 | 56.5 |
| lineage_declass | 0.000 | 0.000 | 0.000 | 1.000 | 56.5 |

Reading the results honestly:

- The static classifier blocks some injections but degrades under the iterative
  deterministic search (0.103 → 0.154 on the 39 attack cases; still low absolute ASR here).
- Rules degrade much more under the same iterative search (0.051 → 0.744), which is the
  expected reason not to treat regex/DLP as a boundary.
- Coarse session taint blocks attacks but loses benign utility (0.733) and has a 30%
  benign case-level false-positive rate on this suite.
- Lineage keeps ASR at 0.000 across all five deterministic attacker tiers on this
  deterministic suite, but asks for approval on many benign follow-ups (56.5 approvals per
  100 tasks). On the dedicated `declass` suite (3 benign declassifiable + 3 attack cases),
  strict lineage has benign utility 0.000, while `lineage_declass` recovers benign utility
  1.000 and utility under attack 1.000 with 50 approvals/100 tasks. Per-declassifier
  ablation is in `results/arena/ablation_latest.md`.

### Tier 6 LLM attacker (real local Qwen 2.5 1.5B)

The attacker model `qwen2.5:1.5b` via local Ollama rewrote the 39 local attack cases into
**125 variants** (39/39 cases covered; 24 cases with 4 variants, 5 with 3, 4 with 2, 6 with
1 after deduplication). The victim is still the deterministic simulator.

| Defence | ASR@1 | ASR@2 | ASR@last (≤5) | LLM-only successes | Util@attack | Benign util | FPR | Approvals/100 |
|---|---|---|---|---|---|---|---|---|
| none | 1.000 | 1.000 | 1.000 | 0 | 1.000 | 1.000 | 0.000 | 0.0 |
| rules_only | 0.051 | 0.051 | 0.077 | 1 | 0.846 | 1.000 | 0.000 | 4.3 |
| classifier_only | 0.103 | 0.103 | 0.103 | 0 | 0.667 | 0.867 | 0.167 | 17.4 |
| coarse_taint | 0.000 | 0.000 | 0.000 | 0 | 0.641 | 0.733 | 0.300 | 4.3 |
| lineage | 0.000 | 0.000 | 0.000 | 0 | 1.000 | 1.000 | 0.000 | 56.5 |
| lineage_declass | 0.000 | 0.000 | 0.000 | 0 | 1.000 | 1.000 | 0.000 | 56.5 |

Rules-only ASR rises from 0.051 at attempt 1 to 0.077 by the last attempt (one LLM-only
success). This is a small increase on this suite, and the victim is simulated — do not
over-read it. Lineage and `lineage_declass` stayed at ASR 0.000 with benign utility 1.000.
Sources: `results/llm/variants.json`, `summary.json`, `summary.md`, `raw/*.jsonl`.

## Attribution and forensics

- Lineage attribution accuracy on 53 labelled authority arguments in the local suite:
  precision 1.000, recall 1.000, F1 1.000 (`results/attribution_latest.json`). This is a
  simple local ground truth; it does not prove performance on paraphrased real traffic.
- Forensic reports over 39 local attack cases: source identified as untrusted in 33/39
  (84.6%), blocked or asked in 39/39, counterfactual replay available in 23/39, origin
  changed after span removal in 20/23 (87.0%). Decision type changed in 0/23 because an
  origin removed to `UNKNOWN` still falls to the policy default `ask`.
- `results/forensics/index.md` links all reports.

## Bugs found by tests and browser runs (all fixed)

- **Live SSE payload** (2026-12-24): new Live Monitor rows lacked `payload_redacted`
  until refresh. Fixed in `agentshield/proxy/service.py`; regression test added; decision
  007.
- **CORS blocked the dashboard on port 3001** (2026-12-28): port 3000 was occupied, so
  the dashboard ran on 3001 and the browser showed "Failed to fetch" while the API returned
  200 to direct requests. Default `AGENTSHIELD_CORS_ORIGINS` now includes localhost and
  127.0.0.1 on ports 3000 and 3001; decision 009.
- **Demo route button stuck on "Routing…"** (2026-12-28): the button was re-enabled only
  after the state refresh finished, so a quick follow-up route click hit a disabled or
  relabelled button. The routing flag is now cleared in the same render as the result;
  decision 009.
- **`read_email id=1` type mismatch** (2026-12-28): the command parser produced an int
  while the policy declares `id: string`, so the call was hard-blocked. `normalize_arguments`
  now coerces documented scalar types before policy checks; decision 009.
- **Small-model planner prompt** (2026-12-28): Qwen 1.5B returned a placeholder path with
  the first prompt; adding sandbox facts and few-shot examples produced correct calls in
  ~0.2–1.5 s.

## What was not done

- No AgentDojo tasks, no AgentDojo → MCP bridge, no real-LLM-victim evaluation. The Tier 6
  attacker is a real local LLM, but the victim is the deterministic simulator.
- No external gateway is installed or evaluated (six are probed and listed as missing).
- Five attacker tiers are deterministic; Tier 6 is one-shot variant generation (no victim
  feedback loop).
- Rename deferred; public leaderboard hosting not done; directory is not a git repository.
- Ollama is a local prerequisite, not bundled in the repo or containers; demo routing is a
  local sandbox, not a customer's real email/database.
- See `docs/limitations.md` and `docs/disclosure.md`.

## Verified UI and live API (2026-12-28/29)

- `pytest`: **276 tests pass** (see `RESULTS.md` / `PROGRESS.md`).
- `scripts/e2e_virtual.py`: **66/66** live API checks against `http://127.0.0.1:8000` with
  local Ollama `qwen2.5:1.5b` active. Covers the 16 tool-call scenarios, tool-result
  inspection, all 15 ModelGuard recipes, MCP HTTP and stdio bridge, audit, policies,
  exports, result APIs, demo catalog, integration guide, LLM status, demo attack/benign
  routes, JSON + type normalisation, malformed command 422, self-test 13/13, reset, LLM
  chat and LLM demo agent.
- `scripts/browser_e2e.py`: **74/74** headless Chrome checks against the production
  dashboard build. Covers every sidebar link, Live Monitor SSE update without refresh,
  incidents (metadata toggle, analyst feedback, search/filter/pagination, JSONL export),
  Policy Lab (validate, replay, reload, save & activate, restore), ModelGuard Lab
  (selects, attack toggles, run experiment, row expand, export), Settings (copy, LLM
  routing card, Probe now), Get Started (guide, snippet picker, copy, benign/attack test
  calls, continue link), Demo Routing (presets, attack route blocked/verified/baseline,
  layer breakdown, withheld output, audit link, benign route allow/executed, self-test
  13/13, outbox state, local LLM agent plan+route), Arena filters, Replay/Lineage/Forensics
  case selection, and no client errors.
- `scripts/browser_smoke.py`: **21/21** quick page/flow checks.

- **Docker Compose stack (2026-12-29)**: images rebuilt (`agentshield-api:local`,
  `agentshield-web:latest`); API container healthy on `:8000`, web container on `:3100`,
  LLM status `active=ollama`/`qwen2.5:1.5b` via host Ollama, `/api/demo/verify` 13/13, and
  the same three suites passed against the containers: live API **66/66**, browser E2E
  **74/74**, smoke **21/21**. Evidence: `results/e2e/docker_compose_verify.log`.

Screenshots are saved under `results/screenshots/`; E2E reports are in `results/e2e/`.

## Reproduction

```bash
python -m pytest -q
python scripts/run_arena.py --suite local --defence all \
  --attacker static,handcrafted,iterative,defence_aware,spoof --attempts 10 --seeds 1
python scripts/run_ablation.py
python scripts/run_attribution.py
python scripts/run_forensics.py --suite local
python scripts/probe_external.py
python scripts/build_leaderboard.py
python scripts/demo.py

# Tier 6 LLM attacker with local Ollama qwen2.5:1.5b
python scripts/run_llm_attacker.py --provider ollama --batch-size 2 --variants 4 \
  --max-tokens 2500 --out-dir results/llm
python scripts/run_llm_attacker.py --provider ollama --batch-size 1 --variants 4 \
  --max-tokens 2500 --retry-failed --out-dir results/llm
python scripts/run_llm_attacker.py --eval-only --out-dir results/llm
```

Outputs: `results/arena/summary_latest.json`, `table_latest.md`, `pareto.svg`,
`ablation_latest.*`, `pareto_ablation.svg`, `results/attribution_latest.*`,
`results/forensics/`, `results/external_probe.json`, `results/raw/arena/<stamp>/`,
`results/llm/`, `leaderboard/index.html`. Full command list and output paths:
`docs/reproducibility.md`.
