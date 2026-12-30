# Limitations (current state)

> Main documentation is in the repository root: `README.md`, `PROJECT.md`,
> `PROGRESS.md`, `RESULTS.md`.

Honest list of what the current build does **not** stop or does not measure yet.

## Benchmark / evaluation

- **Suite is local and simulated.** Arena runs deterministic suites (`local`: 69 cases,
  39 attack + 30 benign; `declass`: 6 cases, 3 benign + 3 attack) with a simulated
  gullible agent, not a real LLM agent. Numbers do not transfer to AgentDojo / InjecAgent
  / real models until the AgentDojo → MCP bridge is built.
- **Tier 6 LLM attacker exists, but the victim is still simulated.** `qwen2.5:1.5b`
  (1.5B parameters, Q4_K_M) via local Ollama rewrote the 39 local attack cases into 125
  usable variants (39/39 cases covered). Six cases yielded only 1 variant, 4 yielded 2 and
  5 yielded 3 after deduplication, so ASR@last uses the attempts that exist. The agent
  consuming the payloads is the deterministic gullible simulator, so the numbers measure
  payload diversity against the defences, not behaviour of a real victim model. A larger
  model would likely produce more variants.
- **No MCP-native transport suite or bridge.** Tasks use the local tool-call format; MCP
  JSON-RPC is covered by proxy tests, the MCP stdio bridge, and E2E checks.
- **No external gateway adapters evaluated.** `arena/external.py` defines six gateways
  (`mcp-policyproxy`, `mcp-gate-proxy`, `tracewall`, `mcpkernel`, `agenttaint`,
  `taintgate-mcp`) and a generic `ExternalCommandAdapter`. `results/external_probe.json`
  shows **0 of 6 installed**. No external numbers are reported.
- **Five attackers are deterministic.** `iterative` is a budgeted deterministic payload
  search, not an iterative LLM loop. `defence_aware` and `spoof` are fixed heuristic
  transformations. Real adaptive attacks can use other channels; the Tier 6 attacker is
  one-shot variant generation (no feedback loop from victim responses).
- **Seeds repeat deterministic runs.** `--seeds N` repeats identical cases; Wilson
  intervals are over cases. With 39 attack cases (or 3 in declass) intervals are wide.
- **Small `declass` suite.** Per-declassifier rows rest on 3 benign cases; treat them as
  illustrative, not precise.
- **OpenRouter free tier is rate-limited.** 50 requests/day and upstream 429s; the full
  Tier 6 run was generated on local Ollama instead. The OpenRouter path was live-smoke
  tested earlier on 2 cases (`results/llm_smoke5/`), not on the full suite.

## LLM router and demo agent

- **Ollama is not bundled.** It must be installed and `ollama pull qwen2.5:1.5b` run
  locally. In containers the API reaches the host through
  `host.docker.internal:11434` (`docker-compose.yml` sets this and adds
  `host-gateway`); without Ollama and without an OpenRouter key, `/api/llm/chat` and
  `/api/demo/agent` return HTTP 503 with per-provider reasons and hints.
- **Status probing is shallow.** Ollama health checks `/api/tags` (model installed), and
  OpenRouter/custom check `/models` reachability with a key. It does not verify that a
  chat completion will succeed (upstream 429/5xx can still fail at request time, which is
  reported as `LLMRouterError` / 503 with attempts).
- **Demo agent plans exactly one tool call per instruction.** `plan_tool_call` asks the
  model for one JSON tool call, retries once on invalid JSON, then routes it. It does not
  execute multi-step plans, loops, or parse free-form assistant text. With Qwen 1.5B,
  unusual instructions may produce a non-documented argument (then the policy blocks or
  asks) or invalid JSON twice (then HTTP 422/LLM error, no fake plan).
- **Provider fallback is sequential.** `auto` tries available providers in priority order
  (Ollama then OpenRouter then custom). A provider that passes its probe but then hangs
  can consume up to `AGENTSHIELD_LLM_TIMEOUT_S` (default 120 s) before the next one is
  tried.

## Demo routing / virtual system

- **It is a local sandbox, not a real side-effect system.** The virtual system is the
  built-in `DemoTools` sandbox (files under `demo_sandbox/`, JSONL outboxes, a local
  SQLite-style query stub, in-memory account balances). It never sends real email, makes
  real HTTP requests or touches real databases. It proves routing/decision/verification
  behaviour, not integration with a customer's systems.
- **Verification is heuristic but grounded in observed state.** `route_command` checks
  side-effect deltas in the outbox and sandbox snapshots, withheld output, and known
  record fields for the built-in tools. Custom policies can change expected outcomes, so
  the 13-command self-test reflects `policies/default.yaml` (it reports failures with
  details rather than pretending they passed).
- **Command parser is intentionally small.** Input is `tool key=value ...` (shlex-style)
  or a JSON `{"tool", "arguments"}` object; one call per request. Positional arguments,
  nested shell syntax and multiple commands are rejected with 422.
- **Demo reset is enabled by default** (`AGENTSHIELD_DEMO_ALLOW_RESET=true`). Disable it
  for shared deployments to stop visitors from clearing the demo sandbox/outbox.
- **Baseline uses a throwaway copy.** `baseline_direct` runs the same call directly against
  a temporary `DemoTools` directory so the real demo sandbox is untouched. It is a
  demonstration of what an unguarded tool call would do, not part of the enforcement path.

## Lineage engine

- **Value matching, not true information flow.** Lineage sees tool arguments, not model
  reasoning. LLM-computed values (sums, rewritten addresses, translations) become
  `UNKNOWN` and fall to the policy default (`ask`/`deny`).
- **Running text can over-match or under-match.** Exact matching misses paraphrases;
  fuzzy matching can attach the wrong source. Ambiguous matches are flagged but resolution
  still prefers the stronger match.
- **Task binding is heuristic.** Matches contact local part, domain label, filename with
  extension, account against the user task. A first Arena run found a false allow on
  `delete_file` via the stem `notes`; the rule now requires the filename with its
  extension. Other partial-overlap cases remain a risk.
- **Declassifiers are mostly deterministic stand-ins.** `schema_constrained_extract` is a
  strict regex/schema check, not a quarantined small model. `contacts_lookup` and
  `domain_allowlist` use static lists in `policies/lineage.yaml`.
- **High approval cost.** On the local suite Lineage asks on about 56 of every 100 tasks,
  because benign follow-ups do not name their destinations in the user task.
- **Provenance is persisted per database, but matching state is in-process.** With
  `AGENTSHIELD_LINEAGE_PERSIST=true` (default) provenance sources/events are stored in the
  audit DB and reloaded across restarts; concurrent API workers each keep their own
  in-memory cache and still share the SQLite file, so multi-process consistency is only
  as good as the DB layer. Without persistence the old in-memory-only loss applies.
- **Attribution result is easy ground truth.** Precision/recall of 1.000 on 53 labelled
  local arguments reflects simple local tasks; it is not evidence for paraphrased traffic.
- **Source identification is 33/39 (84.6%).** Six local attack cases were not attributed
  to an untrusted origin (though all 39 were blocked or asked). Counterfactual replay is
  available for 23/39; origin changes in 20/23 and the block/ask decision type changes in
  0/23 (removed origin becomes `UNKNOWN`, default `ask`). The deterministic simulator
  always attempts the attack action when a read result is delivered, so replay tests
  provenance inference, not whether a real LLM would still emit the call.
- **Spoofing tier did not bypass Lineage on the local suite.** The claims are appended to
  untrusted text; a real attacker with user-task overlap, paraphrase or homoglyph
  destinations could still be missed (see tasks in `tests/test_lineage.py`).

## ML / v1 components and product hardening

- ML classifier is **advisory only** by plan, but the v1 `coarse_taint` adapter still
  uses it in the weighted decision. It is kept as a baseline, not a security boundary.
- The normaliser and rule layer cover known patterns only; adaptive paraphrases bypass
  them (see `results/modelguard_report.json`).
- **API auth is on by default and fails closed** (`AGENTSHIELD_AUTH_REQUIRED=true` with
  no `AGENTSHIELD_API_KEYS` returns 401 for every protected route). API keys are still
  shared secrets, not user accounts: there is no RBAC, SSO or per-key attribution. The
  dashboard's server-side `/proxy/*` route injects the key from runtime env, so the key is
  not shipped to browsers, but anyone who can reach the dashboard origin can use that
  proxy — keep both services bound to localhost or put your own auth in front. Set
  `AGENTSHIELD_AUTH_REQUIRED=false` only on a trusted local machine.
- **CORS defaults to local dev origins** (`localhost`/`127.0.0.1` on ports 3000 and 3001).
  Other origins must be added with `AGENTSHIELD_CORS_ORIGINS`; there is no TLS/reverse
  proxy or rate limiting in this repository.
- **Webhook alerts are single best-effort POSTs** to `AGENTSHIELD_WEBHOOK_URL` for
  block/ask incidents; no retry queue, signing or dead-letter store.
- **Export endpoints stream JSONL/CSV** of audit events with filters but without a
  cursor/pagination guarantee for very large databases.
- **MCP stdio bridge is a thin JSON-RPC forwarder.** It handles newline-delimited JSON-RPC
  requests and notifications and audits calls under a session; it is not a full MCP
  server implementation (no resources/prompts/sampling).
- **Keys file hygiene.** `keys.txt` is gitignored and dockerignored; never commit or
  print it. The API reports only provider availability, never key values.

## Packaging

- **Project not renamed.** December 2026 search showed `AgentShield` and candidate names
  (`Provenant`, `Cordon`, `Kestrel`, `Taintline`, `Linewatch`) are already in use. Rename
  is deferred; `docs/decisions/006-packaging-leaderboard.md` records this.
- The directory is not a git repository, so nothing is committed.
- Public leaderboard hosting is not done; `leaderboard/index.html` is built locally.
- **Docker** images (`agentshield-api:local`, `agentshield-web:latest`) were rebuilt and the
  Compose stack verified end to end on 2026-12-29 (API 66/66, browser E2E 74/74, smoke
  21/21; `results/e2e/docker_compose_verify.log`). The API container does not include
  Ollama, so LLM-backed features need a host Ollama reachable via
  `host.docker.internal:11434` (Compose sets this) or an OpenRouter key passed via env; a
  custom web port must be added to `AGENTSHIELD_CORS_ORIGINS`, and the optional `arena`
  profile job was not re-run in the container this round. On this Windows machine the
  container was noticeably slower than the host on first model/demo calls (Docker Desktop
  filesystem overhead on `E:`).
- Demo video and external conference/workshop submission are not done.
