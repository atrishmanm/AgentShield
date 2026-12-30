# 008 — Product hardening: auth, audit export, webhook alerts, persistent provenance, MCP stdio bridge, working containers

Date: 2026-12-25
Status: accepted; auth/proxy/Docker-binding/CI parts amended by `010-hardening-followups.md`
Supports: post-pause verification; goal of an industry-usable, payable deployment.

## Context

After the research phases (A–G) the runtime proxy worked locally, but a product review
found gaps that block real deployment:

1. The API had no authentication at all, so binding it to a network exposed audit data
   and write endpoints to anyone.
2. Audit data could only be read via the dashboard; there was no SIEM-friendly export.
3. Blocked/asked incidents only appeared in the UI; there was no out-of-band alerting.
4. Lineage provenance lived only in process memory and was lost on restart.
5. MCP was reachable only over HTTP `POST /mcp`; stdio-only MCP clients (Claude Desktop,
   Cursor) could not connect.
6. The third-party dynamic-int8 `wolf-defender-small` ONNX baseline returned near-all
   positive scores on this x86 CPU (FPR 1.0, AUC 0.317), making the reported baseline
   invalid.
7. `Dockerfile` did not copy `artifacts/models`, `data/processed` or
   `data/raw/eval_suite`, so the API could not start in the image; there was no dashboard
   image and no `web` service in `docker-compose.yml`.

## Choices

- **Optional API-key auth** (`AGENTSHIELD_API_KEYS`, comma-separated). Off by default so
  local development is unchanged. When on, every route except `/api/health`, `/docs`,
  `/redoc`, `/openapi.json` and CORS preflight requires `X-API-Key` or
  `Authorization: Bearer`, compared in constant time. Implemented as middleware
  registered before CORS so 401s still carry CORS headers. Dashboard sends
  `NEXT_PUBLIC_API_KEY` when set.
- **Audit export** `GET /api/export/events?format=jsonl|csv` with `limit` (max 5000),
  `offset`, `action`, `tool`, `direction`, `session_id`. Dashboard incidents page has an
  "Export JSONL" button that downloads the same data in the browser.
- **Incident webhook** (`AGENTSHIELD_WEBHOOK_URL`). A daemon thread POSTs a JSON payload
  for every event whose effective alert action is `block` or `ask` (including
  monitor-mode shadow blocks); failures never block or fail enforcement.
- **Persistent provenance** (`AGENTSHIELD_LINEAGE_PERSIST`, default on): per-session
  Lineage sources are stored in a `lineage_sources` table and reloaded on first use after
  a restart. Set to `false` to keep memory-only behaviour.
- **MCP stdio bridge** `agentshield-mcp` (`python -m agentshield.proxy.mcp_stdio`):
  newline-delimited JSON-RPC on stdin/stdout, each message forwarded to `POST /mcp`.
  Notifications (`202`) produce no output; bridge errors return JSON-RPC `-32000` only
  for requests with an `id`.
- **Pretrained baseline corrected**: removed `artifacts/pretrained/wolf-defender-small`
  (third-party dynamic-int8 export) and its result. Added the official x86 export from
  `patronus-studio/wolf-defender-prompt-injection-small` as `wolf-defender-small-x86`;
  `scripts/fetch_pretrained_models.py` now fetches that artifact.
- **Docker**: multi-stage dashboard image (`dashboard/Dockerfile`), root image copies
  all runtime data/model/result directories and defaults to the API server,
  `docker-compose.yml` defines `api` + `web` (plus an opt-in `arena` profile job).
- **CI**: `.github/workflows/ci.yml` runs `pytest` and the dashboard production build.

## Consequences

- Local development with no environment variables behaves as before (no auth, no
  webhook, in-memory + DB provenance).
- Enabling auth requires rebuilding the dashboard with `NEXT_PUBLIC_API_KEY` because
  `NEXT_PUBLIC_*` values are inlined at build time (documented in compose comments).
- API keys are shared secrets, not user accounts: there is still no SSO, RBAC,
  multi-tenancy or per-key audit attribution. That remains deferred.
- Webhook payloads include a 300-character redacted preview and decision metadata; raw
  secrets are not sent.
- Provenance survives restarts only for sessions whose `seq > 0` sources were saved; the
  in-memory LRU still holds up to `max_sessions` sessions.
- The corrected wolf baseline measures R=0.799 / P=0.991 / FPR=0.0074 / AUC=0.9548 on
  the 1600-row simulated suite (1 seed, 100 rows per split). It is a strong baseline on
  the simulated suite; the suite is not AgentDojo or real traffic.
- Research limitations in `docs/limitations.md` still apply: deterministic simulated
  attackers/agent, value-matching lineage, small declass suite, no real LLM evaluation.
