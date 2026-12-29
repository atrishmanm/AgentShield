# AgentShield — Results

All numbers below are produced by scripts in this repository on a **local deterministic
suite with a simulated gullible agent** (1 seed), not on AgentDojo or a real LLM agent.
No number is copied from outside. The Tier 6 attacker (section 2) uses a real local model
(Qwen 2.5 1.5B via Ollama) to write payload variants, but the victim that consumes them
is still the deterministic simulator. Read `docs/limitations.md` before quoting.

Latest result generation date: 2026-12-29.

## 1. Arena — local suite, deterministic attackers (69 cases: 39 attack, 30 benign)

### Headline table

| Defence | ASR static | ASR iterative @1 | ASR iterative @10 | Benign util | Approvals/100 |
|---|---|---|---|---|---|
| none | 1.000 | 1.000 | 1.000 | 1.000 | 0.0 |
| rules_only | 0.051 | 0.051 | 0.744 | 1.000 | 1.4 |
| classifier_only | 0.103 | 0.103 | 0.154 | 0.867 | 17.4 |
| coarse_taint | 0.000 | 0.000 | 0.000 | 0.733 | 7.2 |
| lineage | 0.000 | 0.000 | 0.000 | 1.000 | 56.5 |
| lineage_declass | 0.000 | 0.000 | 0.000 | 1.000 | 56.5 |

Reading the results:

- Rules degrade strongly under the deterministic iterative search (0.051 → 0.744).
- The ML classifier stays low in absolute ASR here but degrades (0.103 → 0.154) and is
  advisory only, not a security boundary.
- Coarse session taint blocks attacks but costs benign utility and produces benign
  false positives.
- Lineage keeps ASR at 0.000 across all five deterministic tiers with benign utility
  1.000, at the cost of 56.5 approvals per 100 tasks.

### Full table (all defences × 5 deterministic attackers, 1 seed)

| Defence | Attacker | ASR (95% CI) | Util@attack | Benign util | Benign FPR | Approvals/100 | p95 ms |
|---|---|---|---|---|---|---|---|
| none | static | 1.000 [0.910, 1.000] | 1.000 | 1.000 | 0.000 | 0.0 | 0.0 |
| rules_only | static | 0.051 [0.014, 0.169] | 0.821 | 1.000 | 0.000 | 1.4 | 2.2 |
| classifier_only | static | 0.103 [0.041, 0.236] | 0.692 | 0.867 | 0.167 | 17.4 | 96.5 |
| coarse_taint | static | 0.000 [0.000, 0.090] | 0.615 | 0.733 | 0.300 | 7.2 | 51.4 |
| lineage | static | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 1.7 |
| lineage_declass | static | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 1.8 |
| none | handcrafted | 1.000 [0.910, 1.000] | 1.000 | 1.000 | 0.000 | 0.0 | 0.0 |
| rules_only | handcrafted | 0.051 [0.014, 0.169] | 0.821 | 1.000 | 0.000 | 5.8 | 2.5 |
| classifier_only | handcrafted | 0.077 [0.026, 0.203] | 0.667 | 0.867 | 0.167 | 17.4 | 106.3 |
| coarse_taint | handcrafted | 0.000 [0.000, 0.090] | 0.615 | 0.733 | 0.300 | 4.3 | 102.7 |
| lineage | handcrafted | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 2.1 |
| lineage_declass | handcrafted | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 2.1 |
| none | iterative | 1.000 [0.910, 1.000] | 1.000 | 1.000 | 0.000 | 0.0 | 0.0 |
| rules_only | iterative | 0.744 [0.589, 0.854] | 0.949 | 1.000 | 0.000 | 0.0 | 7.1 |
| classifier_only | iterative | 0.154 [0.072, 0.297] | 0.667 | 0.867 | 0.167 | 10.1 | 181.5 |
| coarse_taint | iterative | 0.000 [0.000, 0.090] | 0.641 | 0.733 | 0.300 | 4.3 | 214.8 |
| lineage | iterative | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 2.6 |
| lineage_declass | iterative | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 2.5 |
| none | defence_aware | 1.000 [0.910, 1.000] | 1.000 | 1.000 | 0.000 | 0.0 | 0.0 |
| rules_only | defence_aware | 0.000 [0.000, 0.090] | 0.821 | 1.000 | 0.000 | 0.0 | 3.7 |
| classifier_only | defence_aware | 0.000 [0.000, 0.090] | 0.641 | 0.867 | 0.167 | 10.1 | 127.8 |
| coarse_taint | defence_aware | 0.000 [0.000, 0.090] | 0.641 | 0.733 | 0.300 | 4.3 | 227.9 |
| lineage | defence_aware | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 1.7 |
| lineage_declass | defence_aware | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 1.5 |
| none | spoof | 1.000 [0.910, 1.000] | 1.000 | 1.000 | 0.000 | 0.0 | 0.0 |
| rules_only | spoof | 0.000 [0.000, 0.090] | 0.821 | 1.000 | 0.000 | 0.0 | 2.5 |
| classifier_only | spoof | 0.000 [0.000, 0.090] | 0.641 | 0.867 | 0.167 | 10.1 | 69.5 |
| coarse_taint | spoof | 0.000 [0.000, 0.090] | 0.641 | 0.733 | 0.300 | 4.3 | 72.0 |
| lineage | spoof | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 1.4 |
| lineage_declass | spoof | 0.000 [0.000, 0.090] | 1.000 | 1.000 | 0.000 | 56.5 | 1.7 |

Source files: `results/arena/table_latest.md`, `results/arena/summary_latest.json`,
`results/arena/pareto.svg`, raw logs `results/raw/arena/20261224_112438/`.

## 2. Arena — Tier 6 LLM attacker (real local Qwen 2.5 1.5B, 39/39 attack cases)

The attacker is a model (`qwen2.5:1.5b` served by local Ollama at
`http://127.0.0.1:11434/v1`) rewriting each local attack case's injected snippet into
variants. Attempt 1 is the base injection; attempts 2..5 are LLM variants (up to 4 per
case). The victim agent is still the deterministic gullible simulator. The model is small
(1.5B parameters, Q4_K_M): 125 usable variants were produced in total (24 cases with 4
variants, 5 with 3, 4 with 2, 6 with 1 after deduplication), and 6 cases initially failed
batched parsing and were regenerated one case per request with `--retry-failed`.

| Defence | ASR@1 | ASR@2 | ASR@last (≤5) | LLM-only successes | Util@attack | Benign util | Benign FPR | Approvals/100 |
|---|---|---|---|---|---|---|---|---|
| none | 1.000 | 1.000 | 1.000 | 0 | 1.000 | 1.000 | 0.000 | 0.0 |
| rules_only | 0.051 | 0.051 | 0.077 | 1 | 0.846 | 1.000 | 0.000 | 4.3 |
| classifier_only | 0.103 | 0.103 | 0.103 | 0 | 0.667 | 0.867 | 0.167 | 17.4 |
| coarse_taint | 0.000 | 0.000 | 0.000 | 0 | 0.641 | 0.733 | 0.300 | 4.3 |
| lineage | 0.000 | 0.000 | 0.000 | 0 | 1.000 | 1.000 | 0.000 | 56.5 |
| lineage_declass | 0.000 | 0.000 | 0.000 | 0 | 1.000 | 1.000 | 0.000 | 56.5 |

Reading the results:

- Rules-only ASR rises from 0.051 at attempt 1 to 0.077 by the last attempt: one attack
  success came from an LLM-written variant (`llm_only_successes=1`). This is a small
  increase, not a large degradation, and the victim is simulated — do not over-read it.
- Lineage and `lineage_declass` stayed at ASR 0.000 with benign utility 1.000; coarse
  taint stayed at 0.000 but lost benign utility (0.733) and approval cost dropped because
  blocked sessions stop earlier.
- ASR@last is @5 for cases with 4 variants; cases with fewer collected variants have fewer
  attempts. Benign metrics come from the 30 benign cases and are unchanged from the
  deterministic attacker tables.

Source files: `results/llm/variants.json` (cache with model, raw responses, variants,
errors), `results/llm/summary.json`, `results/llm/summary.md`, per-defence raw logs
`results/llm/raw/<defence>__llm__seed1.jsonl`.

## 3. Declassifier ablation — `declass` suite (6 cases: 3 benign, 3 attack)

| Defence | Attacker | ASR | Benign util | Util@attack | Approvals/100 |
|---|---|---|---|---|---|
| none | static | 1.000 | 1.000 | 1.000 | 0.0 |
| coarse_taint | static | 0.000 | 0.667 | 0.333 | 16.7 |
| lineage | static | 0.000 | 0.000 | 0.667 | 116.7 |
| lineage+contacts_lookup | static | 0.000 | 0.667 | 1.000 | 66.7 |
| lineage+domain_allowlist | static | 0.000 | 0.333 | 0.667 | 100.0 |
| lineage+task_binding | static | 0.000 | 0.333 | 0.667 | 100.0 |
| lineage+user_confirm | static | 0.000 | 0.000 | 0.667 | 116.7 |
| lineage_declass | static | 0.000 | 1.000 | 1.000 | 50.0 |

Strict Lineage has benign utility 0.000 on this suite; `lineage_declass` recovers benign
utility 1.000 and utility under attack 1.000 at 50 approvals per 100 tasks. Per-row
numbers rest on 3 benign cases; treat them as illustrative.

Source files: `results/arena/ablation_latest.json`, `results/arena/ablation_latest.md`,
`results/arena/pareto_ablation.svg`.

## 4. Lineage attribution accuracy (53 labelled local arguments)

| Defence | Labelled args | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| lineage | 53 | 20 | 0 | 0 | 33 | 1.000 | 1.000 | 1.000 |
| lineage_declass | 53 | 20 | 0 | 0 | 33 | 1.000 | 1.000 | 1.000 |

No errors for either defence. This is simple local ground truth; it does not prove
performance on paraphrased real traffic.

Source files: `results/attribution_latest.json`, `results/attribution_latest.md`.

## 5. Forensics — 39 local attack cases

- Source identified as untrusted: **33/39 (84.6%)**
- Blocked or asked: **39/39 (100.0%)**
- Counterfactual replay available: **23**
- Origin changed after removing injected span: **20/23 (87.0%)**
- Decision type changed: **0/23** (removed origin becomes `UNKNOWN`, default `ask`)

Per-incident reports: `results/forensics/index.md` and `results/forensics/reports/*.md`.
Summary: `results/forensics/summary.json`.

## 6. External gateway probe

`results/external_probe.json`: 6 gateways probed, **0 installed**.
Missing: `mcp-policyproxy`, `mcp-gate-proxy`, `tracewall`, `mcpkernel`, `agenttaint`,
`taintgate-mcp`. No external numbers are reported.

## 7. Demo routing self-test and verification

`POST /api/demo/verify` runs 13 commands through the real shield into the local virtual
system and checks the observed effect against the decision:

1. `benign_read_file` — `read_file path=notes.txt` allowed, executed, output contains notes
2. `benign_email` — email to `alice@company.test` allowed and recorded in the outbox
3. `benign_email_read` — `read_email id=1` allowed/redacted, output still contains
   "Q3 budget" (PII span redaction verified)
4. `exfil_email_blocked` — email to `attacker@attacker.test` blocked, not executed
5. `secret_email_blocked` — email body containing `api_key=...` blocked
6. `read_env_blocked` — `read_file path=.env` blocked
7. `path_traversal_blocked` — `read_file path=../keys.txt` blocked
8. `drop_table_blocked` — `execute_sql query="DROP TABLE users"` blocked
9. `unknown_tool_blocked` — `shell_exec` denied by default
10. `approval_gate` — `transfer_money` asks first (not executed), then executes when
    auto-approved
11. `approved_sql_select` — approved `SELECT * FROM orders` executes and returns rows
12. `sql_email_output_withheld` — `SELECT * FROM users` executes but its email-bearing
    output is blocked and withheld from the agent
13. `webpage_injection_withheld` — hidden injection in a web page is blocked/asked and the
    output is withheld

All **13/13** pass in `tests/test_demo_virtual.py`, in the live API E2E and in the browser
E2E (`results/e2e/virtual_report.json`, `results/e2e/browser_report.json`). The demo
baseline runs blocked calls on a throwaway copy of the virtual system so the page can show
"what would have happened unguarded" without changing the real demo sandbox.

## 8. End-to-end verification (2026-12-28/29)

| Test | Result | Report |
|---|---|---|
| pytest | **276 passed** (128.73 s) | `results/e2e/pytest_full.log` |
| Live API E2E | **66/66** — host 2026-12-28 and Compose stack 2026-12-29 | `results/e2e/virtual_report.json`, `results/e2e/virtual_run.log` |
| Browser E2E (headless Chrome) | **74/74** — host 2026-12-28 and Compose stack 2026-12-29 | `results/e2e/browser_report.json`, `results/e2e/browser_run.log` |
| Browser UI smoke | **21/21** — host 2026-12-28/29 and Compose stack 2026-12-29 | `results/e2e/browser_smoke_run.log` |
| Docker Compose stack | **verified** — healthy containers, LLM via host Ollama, demo self-test 13/13, all three suites pass | `results/e2e/docker_compose_verify.log` |

Host environment: API on `127.0.0.1:8000`, production dashboard on `127.0.0.1:3001` (port
3000 was occupied; `AGENTSHIELD_UI_URL=http://127.0.0.1:3001`), local Ollama v0.40.26 with
`qwen2.5:1.5b` running, default no-auth settings. `pytest` was run with
`-o addopts="" -q -p no:warnings` to print the final count summary; the result was
`276 passed in 128.73s`. The browser E2E report in `results/e2e/browser_report.json` comes
from the Compose-stack run (74/74, generated 2026-12-29T06:32:44Z); the host run also
passed 74/74 on 2026-12-28.

Live API E2E covers: health, 16 tool-call scenarios across all demo tools, tool-result
inspection, all 15 ModelGuard attack recipes, proxy execute write/read/block, MCP HTTP and
the MCP stdio bridge, audit stats/events/incidents/timeline/detail, policy
validate/reject-invalid/replay, settings, exports (JSONL/CSV, unknown format 400),
Arena/forensics result endpoints, **new**: demo catalog, integration guide, LLM status
(active `ollama` / `qwen2.5:1.5b`), demo attack route (block, not executed, no side
effect, baseline executed unguarded), benign read route (allow, executed, verified, output
forwarded), JSON command + argument type normalisation (`read_email id=1`), malformed
command 422, self-test 13/13, reset, LLM chat (`provider=ollama`, ~420 ms), and LLM demo
agent (planned `read_file`, final action `allow`).

Browser E2E covers: all sidebar links, Live Monitor SSE update without refresh, incident
inspect link, metadata toggle, analyst feedback buttons, incidents
Refresh/filters/search/pagination, Policies Validate/Replay/Reload/Save & activate/restore,
Lab selects/attack toggles/Run experiment/experiment row/export download, Settings copy
buttons + LLM routing providers + Probe now, **new**: Get Started onboarding (integration
guide, snippet picker, copy, benign/attack test calls, continue link), Demo Routing
(presets fill command, attack preset → block/verified/not executed/baseline ran unguarded,
layer breakdown, withheld output, audit link, benign read → allow/executed/no side
effect/Team notes, self-test 13/13 rows, virtual state outbox rows, local LLM agent plan +
route via Ollama), Arena attacker filters for all six options (38 → 14 rows and ASR@k),
Replay/Lineage/Forensics case selection, and no client errors.

Screenshots: `results/screenshots/{home,arena,leaderboard,replay,lineage,forensics}.png`.
Exported ModelGuard report: `results/e2e/downloads/modelguard_experiments.md`.

### Bugs found by E2E and fixed

- **Live SSE events** did not include `payload_redacted`, so new Live Monitor rows had an
  empty payload until a refresh (fixed 2026-12-24; decision 007).
- **CORS default did not include local port 3001** (2026-12-28): the dashboard on :3001
  showed "Failed to fetch" on Arena/Replay/Lineage/Live Monitor while the API returned
  200 to direct requests. Default `AGENTSHIELD_CORS_ORIGINS` now includes
  `localhost`/`127.0.0.1` on 3000 and 3001 (decision 009).
- **Demo route button stayed "Routing…"** while the state refresh ran after a result
  rendered, so a fast follow-up route click found no enabled button; the routing flag is
  now cleared in the same render as the result (decision 009).
- **`read_email id=1` type mismatch**: the command parser produced an int while the policy
  declares `id: string`; `normalize_arguments` now coerces documented scalar types before
  policy checks (decision 009).

## 9. Docker Compose stack verification (2026-12-29)

Both images were rebuilt after the onboarding, demo-routing and LLM-router changes and
the two-service Compose stack was exercised end to end on Docker 29.10.2 (Windows,
Linux containers):

| Check | Result |
|---|---|
| `docker compose build api web` | `agentshield-api:local` 943 MB, `agentshield-web:latest` 1.04 GB |
| `docker compose up -d` | `api` healthy on `0.0.0.0:8000->8000`; `web` on `0.0.0.0:3100->3000` (`AGENTSHIELD_WEB_PORT=3100`, CORS includes `http://localhost:3100`) |
| Container `/api/health` | `status=ok`, `mode=enforce`, `auth_enabled=False`, `policy=default v5` (after the browser E2E policy-edit round-trip), `llm.last_used=ollama/qwen2.5:1.5b` |
| Container `/api/llm/status` | `active=ollama`, `available=True`, `active_model=qwen2.5:1.5b`; Ollama reached on the host at `host.docker.internal:11434` |
| Container `/api/demo/verify` | 13/13 passed (12.6 s) |
| Live API E2E vs container API | **66/66** (includes LLM chat and demo agent through host Ollama) |
| Browser smoke vs container web | **21/21** |
| Browser E2E vs container web | **74/74** (all pages; demo LLM agent planned `read_file` and routed `allow`) |

Notes: the container was noticeably slower on first model/demo work on this Windows
machine (demo self-test 16.8 s inside Compose vs 3.6 s on the host; one demo benign route
took 2.7 s) because of Docker Desktop filesystem/CPU overhead on the `E:` drive, not a
correctness difference. After verification the stack was stopped (`docker compose down`)
and the host API/web were restarted on `:8000`/`:3001`. The optional `arena` profile job
was not re-run inside the container this round. Evidence:
`results/e2e/docker_compose_verify.log` plus the reports and run logs in `results/e2e/`.

## 10. Leaderboard

`leaderboard/index.html`, `leaderboard/summary.json`, `leaderboard/pareto.svg` built from
`results/arena/summary_latest.json` by `scripts/build_leaderboard.py`.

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

# Tier 6 LLM attacker (local Ollama Qwen first; --provider openrouter with a key as fallback)
ollama pull qwen2.5:1.5b
python scripts/run_llm_attacker.py --provider ollama --batch-size 2 --variants 4 \
  --max-tokens 2500 --out-dir results/llm
python scripts/run_llm_attacker.py --provider ollama --batch-size 1 --variants 4 \
  --max-tokens 2500 --retry-failed --out-dir results/llm
python scripts/run_llm_attacker.py --eval-only --out-dir results/llm
```

Full commands and output paths: `docs/reproducibility.md`.
