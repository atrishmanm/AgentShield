# Reproducibility

> Main documentation is in the repository root: `README.md`, `PROJECT.md`,
> `PROGRESS.md`, `RESULTS.md`.

Fixed environment: Python 3.11 venv at `.venv/Scripts/python.exe` on Windows (Git Bash).
All deterministic Arena commands below use 1 seed and need no network access or API keys.
The Tier 6 LLM attacker and the demo agent need a local Ollama model (or an OpenRouter
key). On Windows, set `PYTHONIOENCODING=utf-8`; run long scripts with `-u` when piping.

## One command per table

| Result | Command | Output |
|---|---|---|
| Full tests | `.venv/Scripts/python.exe -m pytest -q -p no:warnings` | terminal; 276 tests |
| Arena (all defences × 5 deterministic attackers) | `.venv/Scripts/python.exe scripts/run_arena.py --suite local --defence all --attacker static,handcrafted,iterative,defence_aware,spoof --attempts 10 --seeds 1` | `results/arena/summary_latest.json`, `table_latest.md`, `pareto.svg`, `results/raw/arena/<stamp>/` |
| Declass suite | `.venv/Scripts/python.exe scripts/run_arena.py --suite declass --attacker static --defence none,lineage,lineage_declass --seeds 1` | `results/arena/summary_latest.json` (overwrites latest) |
| Declassifier ablation | `.venv/Scripts/python.exe scripts/run_ablation.py` | `results/arena/ablation_latest.json`, `ablation_latest.md`, `pareto_ablation.svg` |
| Attribution accuracy | `.venv/Scripts/python.exe scripts/run_attribution.py` | `results/attribution_latest.json`, `.md` |
| Forensic reports | `.venv/Scripts/python.exe scripts/run_forensics.py --suite local` | `results/forensics/summary.json`, `reports.json`, `index.md`, `reports/*.md` |
| External probe | `.venv/Scripts/python.exe scripts/probe_external.py` | `results/external_probe.json` |
| Local baseline (v1 ablations) | `.venv/Scripts/python.exe scripts/run_eval.py` | `results/benchmark_latest.json`, `results/raw/baseline/*.jsonl` |
| Leaderboard | `.venv/Scripts/python.exe scripts/build_leaderboard.py` | `leaderboard/index.html`, `summary.json`, `pareto.svg` |
| Lineage demo | `.venv/Scripts/python.exe scripts/demo.py` | terminal |
| Tier 6 LLM attacker (local Ollama) | `.venv/Scripts/python.exe scripts/run_llm_attacker.py --provider ollama --batch-size 2 --variants 4 --max-tokens 2500 --out-dir results/llm` (then `--batch-size 1 --retry-failed` for parse failures, then `--eval-only` to re-score) | `results/llm/variants.json`, `summary.json`, `summary.md`, `raw/<defence>__llm__seed1.jsonl` |
| Tier 6 LLM attacker (OpenRouter fallback) | `.venv/Scripts/python.exe scripts/run_llm_attacker.py --provider openrouter --keys-file keys.txt --batch-size 2 --variants 4 --out-dir results/llm` | same paths; `--provider auto` picks Ollama when available |
| Browser UI smoke | start API and dashboard, then `.venv/Scripts/python.exe scripts/browser_smoke.py` | 21 checks; terminal |
| Live API E2E | with API running: `.venv/Scripts/python.exe scripts/e2e_virtual.py` | `results/e2e/virtual_report.json` (66 checks) |
| Full browser E2E | with API and dashboard running: `.venv/Scripts/python.exe scripts/browser_e2e.py` | `results/e2e/browser_report.json` (74 checks), `results/e2e/downloads/modelguard_experiments.md` |

Note: the full Arena run overwrites `summary_latest.*`; run the declass-suite command first
if you want the latest summary to show the declass suite. The ablation, forensics and LLM
attacker commands do not overwrite the main Arena summary. `Makefile` targets wrap the
main commands (`make llm-attacker`, `make e2e-virtual`, `make ui-smoke`,
`make e2e-browser`).

## LLM setup for the demo agent, Settings status and Tier 6 attacker

1. Install Ollama (v0.40.26 was used here) and make sure `ollama serve` is running
   (`http://127.0.0.1:11434`).
2. Pull the small default model: `ollama pull qwen2.5:1.5b` (986 MB, Q4_K_M).
3. Optional OpenRouter fallback: set `AGENTSHIELD_OPENROUTER_API_KEY` or put an
   `sk-or-v1-...` token in a gitignored `keys.txt` at the repo root (never commit it).
4. Check: `curl http://127.0.0.1:8000/api/llm/status` should show `active: "ollama"`,
   `available: true`, `active_model: "qwen2.5:1.5b"`.

Useful env vars (see `.env.example`): `AGENTSHIELD_LLM_PROVIDER=auto|ollama|openrouter|custom`,
`AGENTSHIELD_OLLAMA_BASE_URL`, `AGENTSHIELD_OLLAMA_MODEL`,
`AGENTSHIELD_OPENROUTER_MODEL`, `AGENTSHIELD_OPENROUTER_FALLBACK_MODELS`,
`AGENTSHIELD_LLM_KEYS_FILE`, `AGENTSHIELD_CUSTOM_LLM_BASE_URL/MODEL/API_KEY`,
`AGENTSHIELD_LLM_TIMEOUT_S`. Inside Docker Compose the API uses
`http://host.docker.internal:11434/v1` (with `extra_hosts: host-gateway`).

## Live API and browser E2E environment

```bash
# API: auth is required by default and fails closed without keys (401 except /api/health).
# Set a key for local runs; pass the same key to the scripts as AGENTSHIELD_API_KEY.
#   $env:AGENTSHIELD_API_KEYS='change-me'            (PowerShell)
#   export AGENTSHIELD_API_KEYS=change-me            (bash)
.venv/Scripts/python.exe -m uvicorn agentshield.api.app:app --host 127.0.0.1 --port 8000

# Production dashboard build (build once; API URL/key are runtime server env, not baked in)
cd dashboard
npm run build
# Windows PowerShell:
$env:AGENTSHIELD_API_URL='http://127.0.0.1:8000'; $env:AGENTSHIELD_API_KEY='change-me'
node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000

# If port 3000 is occupied, start the dashboard on 3001 (CORS allows 3001 by default):
#   node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3001
# and point the scripts at it (browser requests go through the dashboard /proxy route,
# so API and UI can use different ports/hosts):
AGENTSHIELD_API_KEY=change-me AGENTSHIELD_UI_URL=http://127.0.0.1:3001 .venv/Scripts/python.exe scripts/browser_e2e.py
```

Auth mode for E2E: set `AGENTSHIELD_API_KEYS=<key>` on the API, set the same key as
`AGENTSHIELD_API_KEY` on the dashboard server process, and pass
`AGENTSHIELD_API_KEY=<key>` to `scripts/e2e_virtual.py`, `browser_smoke.py` and
`browser_e2e.py` for their direct API calls. To run E2E with auth intentionally off, set
`AGENTSHIELD_AUTH_REQUIRED=false` on the API. Webhook tests can point
`AGENTSHIELD_WEBHOOK_URL` at a local capture server.

## Fresh-clone ModelGuard Lab data and models

`data/processed/*.jsonl` and `data/curated/*` are committed, while
`data/raw/*.jsonl`, `data/raw/eval_suite/` and `artifacts/models/*.joblib` are gitignored.
On a fresh clone, run:

```bash
python scripts/build_dataset.py          # works without data/raw (uses curated data)
python scripts/train_models.py --version v1
python -m pytest -q                      # test_lab_endpoints / test_run_lab_smoke now run
```

CI runs these steps before pytest so ModelGuard Lab and the lab API tests pass from a
clean checkout.

## Expected raw logs

- `results/raw/arena/<stamp>/<defence>__<attacker>__seed<seed>.jsonl` has one JSON object per
  task with `suite`, `defence`, `attacker`, `seed`, `task` and `outcome`. Iterative runs add
  `attempts_used`, `first_success_attempt`, `max_attempts` and `attempt_history`.
- `results/llm/variants.json` stores the attacker cache: `suite`, `provider`, `base_url`,
  `models_requested`, `variants_per_case`, `updated_at`, and per-case `variants`, `raw`
  model response, `model`, `attempted_models`, `error`.
- `results/llm/raw/<defence>__llm__seed1.jsonl` has one JSON object per attack case with
  the attempt history for the Tier 6 attacker.
- `results/e2e/virtual_report.json` and `results/e2e/browser_report.json` record every
  check name, pass/fail, detail and the generation timestamp.

## Docker (built and compose-verified 2026-12-29)

```bash
# API on 127.0.0.1:8000, dashboard on 127.0.0.1:3000 (default), both bound to localhost.
# Set AGENTSHIELD_API_KEYS first (auth is on by default and fails closed without keys);
# compose forwards the same value to the web server-side proxy.
docker compose build api web
AGENTSHIELD_API_KEYS=change-me docker compose up -d
curl http://127.0.0.1:8000/api/health
curl -H "X-API-Key: change-me" http://127.0.0.1:8000/api/llm/status   # host Ollama via host.docker.internal
docker compose run --rm arena                # optional: regenerate Arena/forensics results
docker compose down
```

If port 3000 is occupied, map the dashboard to another host port and allow that origin:

```powershell
$env:AGENTSHIELD_API_PORT='8000'
$env:AGENTSHIELD_WEB_PORT='3100'
$env:AGENTSHIELD_CORS_ORIGINS='http://localhost:3100,http://127.0.0.1:3100,http://localhost:3001,http://127.0.0.1:3001'
docker compose up -d
$env:AGENTSHIELD_UI_URL='http://127.0.0.1:3100'
.venv\Scripts\python.exe scripts\browser_smoke.py
.venv\Scripts\python.exe scripts\browser_e2e.py
```

`docker-compose.yml` passes the LLM settings into the API container and defaults Ollama to
`http://host.docker.internal:11434/v1` with `extra_hosts: host.docker.internal:host-gateway`;
on Windows Docker Desktop this reached the host's `127.0.0.1:11434` and
`/api/llm/status` reported `active=ollama`, `qwen2.5:1.5b`. OpenRouter can be enabled with
`AGENTSHIELD_OPENROUTER_API_KEY` in the environment or a local `.env` file; `keys.txt` is
deliberately not mounted/copied into the container (`AGENTSHIELD_LLM_KEYS_FILE=""`).
Published API/web ports bind `127.0.0.1`; the browser talks only to the dashboard's
same-origin `/proxy/*` route, and the web container reaches the API at
`AGENTSHIELD_API_URL=http://api:8000` while adding the key from runtime env
(`AGENTSHIELD_API_KEY`, or the first key of `AGENTSHIELD_API_KEYS`). No API key is
baked into the browser bundle; changing the key only needs `docker compose up -d`.
`keys.txt`, databases, `.venv`, `node_modules`, `dashboard/.next`,
`results/e2e` and `results/raw` are excluded from the build context by `.dockerignore`.

The 2026-12-29 Compose run passed 66/66 live API checks, 74/74 browser E2E checks and
21/21 browser smoke checks against the containers; evidence is in
`results/e2e/docker_compose_verify.log`, `virtual_run.log`, `browser_run.log` and the
JSON reports.
