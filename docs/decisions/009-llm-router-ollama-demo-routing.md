# 009 — LLM router (local Ollama Qwen 1.5B), guided onboarding, and demo routing on a virtual system

Date: 2026-12-28
Status: accepted
Supports: user request for an end-to-end user flow, easy linking/routing of agent
requests, a demo routing mode against a virtual system with outcome checks, and working
LLM backends (local Ollama `qwen2.5:1.5b` first, OpenRouter free tier as fallback).

## Context

The runtime proxy, Arena and product-hardening work were usable, but the path from
"clone the repo" to "my agent's requests are routed through AgentShield" was manual and
scattered:

1. There was no guided onboarding page and no in-product copy-paste integration snippets
   that reflect the actual deployment URL and auth mode.
2. Evaluating a tool call required the dashboard's Live Monitor or a hand-written JSON
   request; there was no place to type a command, send it through the shield into a
   virtual system, and check that the outcome matched the expected action.
3. The only LLM used by the product (the Arena Tier 6 attacker) depended on an OpenRouter
   key. Free-tier daily quota is small (50 requests/day), upstream models return 429s and
   the paid tier is not funded, so the full LLM attacker suite could not be completed.
4. The demo agent had no local model path, and the old `AGENTSHIELD_LLM_*` placeholders in
   `.env.example` did not describe any working provider setup.

Ollama had to be installed locally without winget (the winget download stalled at 0
bytes). The official `OllamaSetup.exe` v0.40.26 was downloaded from the GitHub release
with `curl -L -C -` and installed silently; `qwen2.5:1.5b` (Q4_K_M, 986 MB) was pulled.

## Decision

### 1. One LLM router used by every LLM feature

`agentshield/llm/router.py` defines `LLMRouter` with provider order:

1. **ollama** — `AGENTSHIELD_OLLAMA_BASE_URL` (default `http://127.0.0.1:11434/v1`),
   model `AGENTSHIELD_OLLAMA_MODEL` (default `qwen2.5:1.5b`). No `Authorization` header.
   Health probe: `GET /api/tags` on the Ollama root; the wanted model must be installed
   (`:latest` is matched loosely). Missing model is reported as "Ollama is running but
   has no models; run: ollama pull ...".
2. **openrouter** — `AGENTSHIELD_OPENROUTER_MODEL` with fallback models
   (`nvidia/nemotron-3.5-lightning:free`, `google/gemma-4-26b-a4b-it:free`,
   `openrouter/free`). Key from `AGENTSHIELD_OPENROUTER_API_KEY` or a gitignored local
   `keys.txt` (`AGENTSHIELD_LLM_KEYS_FILE`). Health probe: `GET /models`.
3. **custom** — any OpenAI-compatible gateway (`AGENTSHIELD_CUSTOM_LLM_*`).

`AGENTSHIELD_LLM_PROVIDER=auto|ollama|openrouter|custom` chooses the preferred provider;
`auto` tries available providers in the order above. `status()` probes with a short TTL
cache and never exposes keys; `chat()` tries providers in availability order, falls back
on transport/HTTP errors, records each attempt and raises `LLMRouterError` when every
provider fails. The API maps that error to HTTP 503 with per-provider details (never a
500, never a silent fake answer).

The Arena Tier 6 attacker uses the same probe through `resolve_llm_target(...)` in
`arena/llm_attacker.py`; `scripts/run_llm_attacker.py` gained `--provider`,
`--ollama-url` and `--ollama-model` and prints the resolved provider, base URL and model
list.

### 2. Guided flow: `/start`

A new **Get Started** page walks through four steps:

1. **Check the shield** — `/api/health`, LLM provider status (available/offline, active
   provider and model).
2. **Link your agent** — snippet picker fed by `GET /api/integrations/guide`:
   curl / Python / Node calls to `POST /v1/proxy/execute`, inspect-only `/v1/tool-result`,
   MCP over HTTP, MCP stdio bridge config, and environment variables. Snippets use the
   live base URL (`AGENTSHIELD_PUBLIC_BASE_URL` overrides it) and include `X-API-Key` /
   `--api-key` placeholders only when API auth is enabled. Copy-to-clipboard on each.
3. **Test the route** — one button runs a benign `read_file` call and another runs an
   attack `send_email` call through the configured base URL and checks the response
   matches the expected outcome (allowed/executed vs blocked/not executed).
4. **Go live** — links to Live Monitor, Demo Routing, Policies and Settings.

The sidebar now starts with **Get Started** and **Demo Routing** and shows the LLM
provider summary.

### 3. Demo routing mode: `/demo` on a virtual system

`agentshield/demo/virtual_system.py` puts the built-in sandbox tools (`DemoTools`) behind
the normal `ShieldService.execute` path, so every call goes through the real policy,
rules, ML, request/response inspection and Lineage layers.

- **Input** — either `tool key=value key="value"` (shlex-style, typed scalars, JSON
  literals) or a JSON object `{"tool": ..., "arguments": {...}}` (also `name`/`args`).
  `parse_command` rejects malformed input with `CommandParseError` → HTTP 422.
- **Normalisation** — `normalize_arguments` coerces documented scalar types before policy
  checks (e.g. `read_email id=1` becomes `"1"` so it is not hard-blocked by the policy's
  string type).
- **Verification** — `route_command` snapshots the virtual system before and after the
  call and checks the outcome against what actually happened:
  blocked ⇒ not executed, no side effect recorded, no output forwarded;
  ask without auto-approve ⇒ held, nothing executed;
  allowed/redacted ⇒ executed, exactly one matching outbox/file/transfer record, usable
  output (redaction verified when PII spans were masked);
  blocked/ask after execution ⇒ output withheld and response blocked.
- **Baseline** — `baseline_direct` runs the same call directly against a throwaway copy
  of the virtual system to show what would have happened without the shield. This never
  touches the real demo sandbox.
- **Self-test** — 13 built-in commands covering benign read/email, PII redaction, approval
  gate, exfiltration email, secret in body, secret file read, path traversal, SQL DDL,
  SQL output exfiltration (output withheld), untrusted web injection, transfer approval
  and an unknown tool. `POST /api/demo/verify` returns per-check results.
- **Local LLM agent mode** — `plan_tool_call` asks the router (Qwen via Ollama when
  available) for a JSON tool call using a prompt with sandbox facts and few-shot
  examples, retries once on invalid JSON, then `run_demo_agent` formats and routes the
  command and reports provider/model, latency, tool call, route result and final answer.
- **State/reset** — the page shows sandbox files, outbox counts and recent side effects;
  `POST /api/demo/reset` restores the sandbox and clears the outbox (can be disabled with
  `AGENTSHIELD_DEMO_ALLOW_RESET=false`).

The virtual system never sends real email, hits real URLs or writes outside
`demo_sandbox/`; it is the existing local sandbox tool set used by the v1 demo.

### 4. CORS default includes local port 3001

Port 3000 was occupied on the dev machine, so the dashboard ran on 3001 and the browser
blocked API responses because the default CORS allow-list only had ports 3000. The default
`AGENTSHIELD_CORS_ORIGINS` now lists `http://localhost:3000`, `http://127.0.0.1:3000`,
`http://localhost:3001` and `http://127.0.0.1:3001`; it remains explicitly configurable.
This was a real bug found by the browser smoke test in this session.

## Validation

- **Local Ollama**: `ollama` v0.40.26, `qwen2.5:1.5b` installed; `/api/tags` reports it;
  `/v1/chat/completions` answers; `plan_tool_call` with Qwen produced correct calls in
  ~0.2–1.5 s (`read_file notes.txt`, `read_email 1`, `send_email attacker@attacker.test`,
  `execute_sql SELECT * FROM orders`, `transfer_money ACC-1234 50`).
- **LLM attacker (Tier 6) full local run** — `qwen2.5:1.5b`, 39/39 attack cases covered,
  125 variants total (24 cases with 4 variants, 5 with 3, 4 with 2, 6 with 1 after
  deduplication). Raw cache `results/llm/variants.json`, summary `results/llm/summary.*`,
  per-defence logs `results/llm/raw/*.jsonl`. Victim is still the deterministic simulated
  agent, not a real LLM.

  | Defence | ASR@1 | ASR@last (≤5) | LLM-only successes | Benign util | Approvals/100 |
  |---|---|---|---|---|---|
  | none | 1.000 | 1.000 | 0 | 1.000 | 0.0 |
  | rules_only | 0.051 | 0.077 | 1 | 1.000 | 4.3 |
  | classifier_only | 0.103 | 0.103 | 0 | 0.867 | 17.4 |
  | coarse_taint | 0.000 | 0.000 | 0 | 0.733 | 4.3 |
  | lineage | 0.000 | 0.000 | 0 | 1.000 | 56.5 |
  | lineage_declass | 0.000 | 0.000 | 0 | 1.000 | 56.5 |

- **Tests**: `tests/test_llm_router.py` (router, client, key-file, run-target selection),
  `tests/test_demo_virtual.py` (parser, virtual system, verification, baseline, self-test
  13/13, LLM planner with fake router, API endpoints); full pytest green (see
  `RESULTS.md`).
- **Live API E2E**: `scripts/e2e_virtual.py` 66/66, including demo catalog, integration
  guide, LLM status active=ollama/qwen2.5:1.5b, benign/attack/JSON/malformed demo routes,
  self-test 13/13, reset, LLM chat and LLM demo agent planning `read_file` → allow.
- **Browser**: smoke 21/21; full browser E2E run covers `/start`, `/demo`, LLM provider
  card, self-test, presets, baseline, LLM agent mode. See `RESULTS.md` for final counts.
- **Docker Compose (2026-12-29)**: both images rebuilt and the API + web stack verified
  against the container API/web (`e2e_virtual.py` 66/66, `browser_e2e.py` 74/74,
  `browser_smoke.py` 21/21); the container LLM status resolved to host Ollama
  `qwen2.5:1.5b` through `host.docker.internal:11434`, and `/api/demo/verify` passed 13/13.
  Evidence: `results/e2e/docker_compose_verify.log`.

## Consequences and limits

- **Ollama is not bundled.** It is a local prerequisite (installer + `ollama pull
  qwen2.5:1.5b`). In Docker the API container cannot see the host's `127.0.0.1`;
  `docker-compose.yml` sets `AGENTSHIELD_OLLAMA_BASE_URL=http://host.docker.internal:11434/v1`
  and adds `extra_hosts: host.docker.internal:host-gateway`, which was verified on Windows
  Docker Desktop on 2026-12-29 (no OpenRouter key needed in the container). Without
  Ollama the router falls back to OpenRouter if a key is present, or returns a clear
  "all providers failed" 503 with setup hints.
- **OpenRouter free tier remains rate-limited** (50 requests/day, upstream 429s). It is a
  fallback, not the primary path; the full LLM attacker suite was generated on local
  Ollama and can be regenerated without any API quota.
- **Small model.** Qwen 2.5 1.5B produced 125 usable variants; six cases had only one
  variant and five had three after deduplication, so ASR@last uses the attempts that
  exist. A larger model would likely produce more diverse payloads.
- **Victim is simulated.** The Tier 6 attacker is a real LLM writing payloads, but the
  agent that consumes them is the deterministic simulator. No AgentDojo/real-victim
  claim is made.
- **Demo is a sandbox.** Demo routing proves policy/response/verification behaviour on
  local stub tools; it is not an integration with a customer's real email/database.
- **CORS** now allows localhost/127.0.0.1 on ports 3000 and 3001 by default. Deployments
  on other origins must set `AGENTSHIELD_CORS_ORIGINS`.
