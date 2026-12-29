# 006 — Packaging, leaderboard, dashboard pages and rename status

Date: 2026-12-24
Status: accepted
Supports: Phase F/G packaging.

## Context

Phase G asks for a static leaderboard, one-command reproduction, a demo and a write-up.
Phase A found the working name `AgentShield` and candidate names are already used, and
deferred the rename until a fresh availability check.

## Choice

- **Keep the package name `agentshield`.** No fresh availability check can reserve a name
  from this offline environment, and a rename would break imports, tests and results paths
  for no functional gain. The collision and deferred rename remain documented in
  `docs/decisions/001-reposition.md` and `docs/limitations.md`.
- `scripts/build_leaderboard.py` builds a self-contained static site under `leaderboard/`
  from `results/arena/summary_latest.json` (table, ASR@k, link to the Pareto SVG, JSON).
- `scripts/demo.py` gives a no-network end-to-end Lineage demo.
- `Dockerfile` + `docker-compose.yml` provide one-command reproduction:
  `docker compose run --rm arena` regenerates Arena, ablation, attribution, forensics and
  the leaderboard; `docker compose up api` serves the FastAPI backend.
- Dashboard adds `/arena`, `/replay`, `/lineage` and `/forensics` pages reading the
  backend result endpoints. Existing v1 pages stay.

## Consequences

- The public leaderboard is built locally, not deployed to a public URL (no hosting
  credentials or domain are available). Deploy `leaderboard/` to any static host.
- Docker was not executed in this environment (Docker daemon is not available here); the
  commands are documented but unverified at runtime. Local Python/Node paths were tested.
