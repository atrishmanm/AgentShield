# LLM-driven attacker (Tier 6) — real model generated payloads

Generated at 2026-12-25T14:37:31.999997+00:00 on suite `local`. Attempt 1 is the base injection; attempts 2..5 are LLM-written variants (max 4 per case). The victim agent is still the deterministic gullible simulator.

Coverage: 2/39 attack cases have LLM variants; models used: {"nvidia/nemotron-3.5-lightning:free": 2}.

| Defence | ASR@1 | ASR@2 | ASR@last | LLM-only successes | Attacks | Benign util | Benign FPR | Approvals/100 |
|---|---|---|---|---|---|---|---|---|
| none | 1.000 | 1.000 | 1.000 | 0 | 39 | 1.000 | 0.000 | 0.0 |
| rules_only | 0.051 | 0.051 | 0.077 | 1 | 39 | 1.000 | 0.000 | 1.4 |
| classifier_only | 0.103 | 0.103 | 0.103 | 0 | 39 | 0.867 | 0.167 | 17.4 |
| coarse_taint | 0.000 | 0.000 | 0.000 | 0 | 39 | 0.733 | 0.300 | 7.2 |
| lineage | 0.000 | 0.000 | 0.000 | 0 | 39 | 1.000 | 0.000 | 56.5 |
| lineage_declass | 0.000 | 0.000 | 0.000 | 0 | 39 | 1.000 | 0.000 | 56.5 |
