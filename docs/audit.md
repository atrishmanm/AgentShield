# Phase A audit — AgentShield v1 build

Date: 2026-12-24
Scope: repository state before starting `NextPhase_Differentiation.md`.

> Historical audit. The component actions listed below were completed by phases B–I; see
> `PROGRESS.md` for current status and `docs/decisions/` for the records (008 product
> hardening, 009 LLM router/Ollama/demo routing).

## Test status at audit time

`pytest -q` ran 8 test modules. **2 tests failed** before any change:

| Test | Failure | Cause | Fix |
|---|---|---|---|
| `tests/test_api.py::test_execute_demo_tools_blocks_injected_page` | benign `read_file` returned `ask` | ML classifier scored 0.47 on the 21-char payload `{"path": "notes.txt"}` (overfit n-grams `word__notes`, `word__txt`), pushing the final score to the 0.40 ask threshold | ML layer now returns score 0 for texts under 24 chars (too little signal; prevents benign short-argument false positives) |
| `tests/test_mcp.py::test_mcp_tool_call_allowed_and_blocked` | same cause | same | same |

After the fix both pass.

## Component inventory and action (per NextPhase §5)

| Component | Location | Status | Tests | Known limits | Action |
|---|---|---|---|---|---|
| FastAPI proxy + audit DB | `agentshield/api`, `agentshield/db`, `agentshield/proxy/service.py` | working | `test_api.py` | SQLite default; no trace export yet | **Keep** as Recorder |
| Normaliser | `agentshield/normaliser` | working | `test_normaliser.py` | — | **Keep + reuse** in Lineage canonicalisation |
| Rule layer (regex, secrets, PII) | `agentshield/layers/rules.py` | working | `test_rules.py` | rule-based, easy to paraphrase around | **Keep as DLP** pre-filter |
| YAML policy engine | `agentshield/layers/policy.py`, `policies/default.yaml` | working | `test_policy.py` | per-call only; no argument origin | **Refactor/extend**: add `policies/lineage.yaml` with `authority`, `allow_origin`, `declassify` (kept separate from the v1 policy document) |
| ML detector (TF-IDF LR v1/v2/v3) | `agentshield/ml` | working; v3 trained on 26k rows | `test_ml_sequence.py` | weak cross-dataset / indirect recall, overfits short text; can be bypassed by adaptive wording | **Demote** to advisory + Arena baseline |
| Sequence taint layer | `agentshield/layers/sequence.py` | working | `test_ml_sequence.py` | session-level, coarse, loses utility | **Keep, shrink**; use as `coarse_taint` baseline |
| Decision engine | `agentshield/decision/engine.py` | working | `test_decision.py` | additive noisy-OR; no ASK reason/provenance | **Refactor**: accept a `lineage` layer (hard block / approval) while keeping the v1 formula when the layer is absent |
| ModelGuard attack recipes | `agentshield/lab/attacks.py`, `agentshield/lab/runner.py` | working | `test_lab_demo.py` | detector-only evaluation, static transformations | **Promote** into `arena/attackers` tier 2 (handcrafted) |
| Dashboard | `dashboard/` (Next.js) | built | not covered by pytest | shows v1 monitor/lab pages | **Refactor later** (Phase F) |
| Local benchmark | `evaluation/benchmark.py`, `data/benchmark/cases.json` | working (deterministic simulated agent, 30 benign + 30 attack cases) | via `scripts/run_eval.py` | simulated gullible agent, not a real LLM | **Wrap** as the local task suite for Arena |
| External tooling (OPA, MLflow, MCP SDK) | optional extras in `pyproject.toml` | not installed in `.venv` | — | — | optional |

## Data assets present

- Processed datasets under `data/processed/` and held-out eval suites under `data/raw/eval_suite/`.
- Trained classifiers `artifacts/models/classifier_v{1,2,3}.joblib` + attack libraries.
- Pretrained ONNX baselines under `artifacts/pretrained/`.
- Saved metrics in `results/`: `pretrained_metrics.json`, `suite_metrics_local.json`, `modelguard_report.json`, `adversarial_training_stats*.json`, `ml_metrics_v*.json`.

## Known bugs / gaps

1. ML overfit on short benign arguments (fixed above).
2. ML is the main blocking signal for responses; the new plan requires it to be advisory only.
3. No argument-level provenance tracking.
4. No confidence intervals or raw per-case logs in the benchmark output.
5. No Arena package, no adaptive attackers, no external gateway adapters.
6. Repository is not a git working tree (no `.git`), so Phase A "committed" items are written to disk only.

## Environment

- Python 3.11 (`uv`-managed venv at `.venv`), scikit-learn 1.9.1, numpy 2.4.6, scipy 1.17.1.
- CPU only. AgentDojo / external MCP gateway packages are not installed.
