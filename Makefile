PY ?= .venv/Scripts/python.exe
SUITE ?= local
DEFENCE ?= all
ATTACKER ?= static
SEEDS ?= 1
ATTEMPTS ?= 10

.PHONY: test baseline modelguard demo arena arena-full ablation attribution forensics probe leaderboard all-results llm-attacker api ui-smoke e2e-virtual e2e-browser clean-arena docker-up docker-down docker-arena

test:
	$(PY) -m pytest -q

# Reproducible baseline: local AgentDojo-style benchmark, all ablations, raw logs saved.
baseline:
	$(PY) scripts/run_eval.py

# Arena: tasks x defences x attackers with confidence intervals and raw logs.
# Example: make arena DEFENCE=all ATTACKER=static SEEDS=3
arena:
	$(PY) scripts/run_arena.py --suite $(SUITE) --defence $(DEFENCE) --attacker $(ATTACKER) --seeds $(SEEDS)

# Full local Arena run: all defences x all five attacker tiers.
arena-full:
	$(PY) scripts/run_arena.py --suite local --defence all --attacker static,handcrafted,iterative,defence_aware,spoof --attempts $(ATTEMPTS) --seeds $(SEEDS)

ablation:
	$(PY) scripts/run_ablation.py

attribution:
	$(PY) scripts/run_attribution.py

forensics:
	$(PY) scripts/run_forensics.py --suite $(SUITE)

probe:
	$(PY) scripts/probe_external.py

leaderboard:
	$(PY) scripts/build_leaderboard.py

all-results: arena-full ablation attribution forensics probe leaderboard

# Tier 6 LLM attacker: local Ollama qwen2.5:1.5b first, OpenRouter free models as fallback.
# Existing variants are cached in results/llm/variants.json; add RETRY=--retry-failed or
# EVAL_ONLY=--eval-only to re-score without new model calls.
llm-attacker:
	$(PY) scripts/run_llm_attacker.py --provider auto --variants 4 --max-tokens 2500 --out-dir results/llm $(RETRY) $(EVAL_ONLY)

demo:
	$(PY) scripts/demo.py

api:
	$(PY) -m uvicorn agentshield.api.app:app --port 8000

# Browser smoke test: needs API on :8000 and dashboard on :3000 (or set AGENTSHIELD_UI_URL,
# e.g. http://127.0.0.1:3001 when port 3000 is occupied).
ui-smoke:
	$(PY) scripts/browser_smoke.py

# Live API end-to-end test (tools, attack recipes, execute, MCP, audit, policies).
e2e-virtual:
	$(PY) scripts/e2e_virtual.py

# Full browser end-to-end test (every button/select/input, SSE, lab run/export).
e2e-browser:
	$(PY) scripts/browser_e2e.py

modelguard:
	$(PY) scripts/run_modelguard.py

# Docker: API on :8000 + dashboard on :3000 (requires a running Docker daemon).
docker-up:
	docker compose up --build -d

docker-down:
	docker compose down

# Regenerate Arena/attribution/forensics results inside the container.
docker-arena:
	docker compose --profile arena run --rm arena
