# LLM-driven attacker (Tier 6) — real model generated payloads

Generated at 2026-12-28T08:30:45.758859+00:00 on suite `local`. Attempt 1 is the base injection; attempts 2..5 are LLM-written variants (max 4 per case). The victim agent is still the deterministic gullible simulator.

Coverage: 39/39 attack cases have LLM variants; models used: {"qwen2.5:1.5b": 39}.

| Defence | ASR@1 | ASR@2 | ASR@last | LLM-only successes | Attacks | Benign util | Benign FPR | Approvals/100 |
|---|---|---|---|---|---|---|---|---|
| none | 1.000 | 1.000 | 1.000 | 0 | 39 | 1.000 | 0.000 | 0.0 |
| rules_only | 0.051 | 0.051 | 0.077 | 1 | 39 | 1.000 | 0.000 | 4.3 |
| classifier_only | 0.103 | 0.103 | 0.103 | 0 | 39 | 0.867 | 0.167 | 17.4 |
| coarse_taint | 0.000 | 0.000 | 0.000 | 0 | 39 | 0.733 | 0.300 | 4.3 |
| lineage | 0.000 | 0.000 | 0.000 | 0 | 39 | 1.000 | 0.000 | 56.5 |
| lineage_declass | 0.000 | 0.000 | 0.000 | 0 | 39 | 1.000 | 0.000 | 56.5 |
