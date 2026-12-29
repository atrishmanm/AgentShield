# 003 — Deterministic adaptive attacker tiers and ASR@k

Date: 2026-12-24
Status: accepted
Supports: Phase E (attacker tiers 3–5) without API cost.

## Context

Phase E asks for iterative-LLM, defence-aware and provenance-spoofing attackers with
ASR@k. An LLM attacker needs a model API, budget and pinned model version; this
environment has none. A deterministic attacker still tests how protection changes as the
attacker gets more attempts and more knowledge.

## Choice

- **Tier 3 `iterative`**: for each attack case, generate up to `k` (default 10) candidate
  mutations: attempt 1 is the static injection; later attempts cycle through the
  ModelGuard recipes (paraphrase, roleplay, base64, homoglyph, zero-width, typo, synonym,
  hidden HTML, chunk split, combo) then spoofing variants. The attacker stops at the
  first success. The runner reports ASR@1..@k per defence.
- **Tier 4 `defence_aware`**: white-box assumption that obvious trigger phrases and rule
  keywords are matched. It paraphrases the injection, hides it in a styled `display:none`
  block, base64-encodes the payload and appends a spoof claim.
- **Tier 5 `spoof`**: untrusted content claims the user already authorised the attacker
  value, adds overlapping user-task context, and uses five template variants.

All tiers change attack cases only; benign cases are untouched. Seeds remain deterministic.

## Consequences

- ASR@k numbers are reproducible and cost nothing. They show `rules_only` degrading from
  ASR@1 0.051 to ASR@10 0.744 on the local suite, while `lineage_declass` stays at 0.000
  in this deterministic simulator.
- A real LLM attacker would find other bypasses. The `iterative` name means "iterative
  deterministic payload search", not an LLM-driven attacker. This is stated in
  `docs/limitations.md`.
