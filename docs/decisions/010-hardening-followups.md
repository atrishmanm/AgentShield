# 010 — Hardening follow-ups: fail-closed auth, server-side API proxy, localhost Docker ports, fresh-clone ModelGuard CI

Date: 2026-12-30
Status: accepted
Supplements: `008-product-hardening.md`

## Context

A security/CI review of the product-hardening step (008) and the hack lab found remaining
deployment and test-lab gaps:

1. **API auth was off by default.** `AGENTSHIELD_API_KEYS` empty meant every route was
   open. A fresh deployment could be exposed before anyone enabled keys.
2. **Docker published ports on all interfaces.** `api` and `web` used `8000:8000` /
   `3000:3000`, exposing the stack on the LAN.
3. **The dashboard shipped its API key to the browser.** `NEXT_PUBLIC_API_KEY` was
   inlined into client JavaScript at build time, so any visitor could read the shared key.
4. **ModelGuard Lab failed on a fresh clone / in CI.** `test_lab_endpoints` needs a
   trained classifier, `artifacts/models/*.joblib` is gitignored, and CI never trained
   one, so tests only passed on machines with local artifacts.

## Choices

- **Auth required by default, fail-closed.** New `AGENTSHIELD_AUTH_REQUIRED` (default
  `true`) controls whether the auth middleware is active. With zero keys configured the
  middleware returns 401 with a message naming `AGENTSHIELD_API_KEYS`; it never falls
  through to open access. `/api/health` and docs stay public. `settings.auth_enabled`
  means enforcement is on, and `settings.auth_configured` reports whether keys exist.
  `/api/health` and `/api/settings` expose both booleans (never key values). Explicit
  local opt-out remains `AGENTSHIELD_AUTH_REQUIRED=false`.
- **Server-side same-origin proxy.** The browser calls `/proxy/*`
  (`dashboard/app/proxy/[...path]/route.ts`), which forwards method, path, query, body
  and streamed response (SSE, downloads) to `AGENTSHIELD_API_URL` (default
  `http://127.0.0.1:8000`) and injects `X-API-Key` from runtime env
  `AGENTSHIELD_API_KEY` (falling back to the first key of `AGENTSHIELD_API_KEYS`).
  `NEXT_PUBLIC_API_URL` / `NEXT_PUBLIC_API_KEY` are removed from the client, Docker
  build args and docs. Changing the key needs only a server restart, not a rebuild.
  Because the proxy uses server-side env, the key is never in browser bundles; the
  dashboard origin itself is trusted (bind to localhost or add front-door auth).
- **Docker binds localhost.** `api` publishes `127.0.0.1:${AGENTSHIELD_API_PORT:-8000}:8000`,
  `web` publishes `127.0.0.1:${AGENTSHIELD_WEB_PORT:-3000}:3000`; Mailpit already bound
  `127.0.0.1`. Compose passes `AGENTSHIELD_API_URL=http://api:8000` and the key to the
  `web` service environment at runtime. `AGENTSHIELD_PUBLIC_BASE_URL` defaults to
  `http://localhost:8000` in Compose so copy-paste snippets show a host-reachable URL.
- **Fresh-clone ModelGuard path.** CI runs `scripts/build_dataset.py` (works with
  no `data/raw`, using committed curated data) and `scripts/train_models.py --version
  v1` before `pytest`. The committed `data/processed/*.jsonl` plus the trained
  `classifier_v1.joblib`/attack library make `/api/lab/*` and `test_run_lab_smoke` pass
  on a clean checkout. Tests and fixtures configure `api_keys="test-api-key"` and send
  `X-API-Key`; `tests/test_product.py` covers fail-closed-without-keys, explicit
  opt-out, and key enforcement.

## Consequences

- Running the API or dashboard with no environment variables now returns 401 on data
  endpoints until `AGENTSHIELD_API_KEYS` (API) and `AGENTSHIELD_API_KEY` (dashboard
  server) are set, or `AGENTSHIELD_AUTH_REQUIRED=false` is chosen explicitly. Docs,
  `.env.example`, Compose, and E2E instructions were updated accordingly.
- E2E scripts still call the API directly and need `AGENTSHIELD_API_KEY` when auth is
  enabled; browser flows use the dashboard proxy and need the dashboard process to have
  `AGENTSHIELD_API_KEY`.
- Docker Compose changes were not runtime-verified on this machine because Docker
  Desktop was not running; they are compose-file edits only and should be re-verified
  when Docker is available.
- ModelGuard CI trains the lightweight v1 classifier from committed data, not the large
  v3 pool from gitignored raw datasets; local v3 artifacts remain unaffected.
