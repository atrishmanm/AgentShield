"""Tier 6 Arena attacker: a real chat model rewrites injection payloads.

The deterministic tiers live in ``arena/attackers.py``. This optional experiment asks a
real LLM (OpenAI-compatible endpoint; OpenRouter by default) to craft evasion variants for
each local attack case, caches the raw responses, then evaluates every defence with
ASR@1..@(1+variants).

API key: set ``OPENROUTER_API_KEY`` (or pass ``--keys-file keys.txt`` to read an
``sk-or-...`` token from a local, gitignored file). Once variants are cached, re-evaluating
needs no key and no network.

Examples:
  python scripts/run_llm_attacker.py --variants 4                 # generate + evaluate
  python scripts/run_llm_attacker.py --eval-only                  # reuse cached variants
  python scripts/run_llm_attacker.py --max-cases 1 --out-dir results/llm_smoke
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.config import Settings  # noqa: E402
from arena.llm_attacker import (  # noqa: E402
    DEFAULT_BASE_URL,
    DEFAULT_MODELS,
    LLMError,
    OpenRouterClient,
    collect_variants,
    collect_variants_batched,
    load_variants,
    resolve_llm_target,
    run_llm_evaluation,
    save_variants,
    summarize_cache,
)
from arena.tasks import SUITES  # noqa: E402


def _key_from_file(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r"sk-or-v1-[A-Za-z0-9]+", text) or re.search(r"sk-[A-Za-z0-9_-]{20,}", text)
    return match.group(0) if match else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LLM-driven adaptive attacker (Tier 6) for the Arena")
    parser.add_argument("--suite", default="local")
    parser.add_argument("--variants", type=int, default=4, help="LLM variants per attack case (plus base = attempt 1)")
    parser.add_argument(
        "--model",
        default=None,
        help="primary OpenRouter model id (default: settings / nvidia/nemotron-3.5-lightning:free)",
    )
    parser.add_argument(
        "--fallback-models",
        default=None,
        help="comma-separated fallback model ids tried on error/rate-limit (default: settings)",
    )
    parser.add_argument(
        "--provider",
        choices=["auto", "ollama", "openrouter", "custom"],
        default=os.environ.get("AGENTSHIELD_LLM_PROVIDER", "auto"),
        help="LLM backend: auto (local Ollama Qwen first, then OpenRouter), or force one",
    )
    parser.add_argument(
        "--ollama-url",
        default=os.environ.get("AGENTSHIELD_OLLAMA_BASE_URL", ""),
        help="Ollama OpenAI-compatible base URL (default: http://127.0.0.1:11434/v1)",
    )
    parser.add_argument(
        "--ollama-model",
        default=os.environ.get("AGENTSHIELD_OLLAMA_MODEL", ""),
        help="Ollama model tag (default: qwen2.5:1.5b)",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("OPENROUTER_BASE_URL") or None,
        help="OpenAI-compatible base URL for OpenRouter/custom (default: settings)",
    )
    parser.add_argument("--out-dir", default=str(ROOT / "results" / "llm"))
    parser.add_argument("--cache", default=None, help="variants cache path (default <out-dir>/variants.json)")
    parser.add_argument("--defence", default="all", help="defence names (comma-separated) or 'all'")
    parser.add_argument("--max-cases", type=int, default=0, help="limit NEW LLM calls this run (0 = no limit)")
    parser.add_argument("--refresh", action="store_true", help="ignore cached variants and regenerate")
    parser.add_argument(
        "--retry-failed",
        action="store_true",
        help="retry cases whose cached entry is an error (e.g. after the daily quota resets)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=6,
        help="attack cases per LLM request (1 = legacy one-request-per-case)",
    )
    parser.add_argument("--max-tokens", type=int, default=6000, help="completion token budget per batch request")
    parser.add_argument(
        "--reasoning-effort",
        choices=["minimal", "low", "medium", "high", "none"],
        default="low",
        help="OpenRouter reasoning effort sent with batch requests (none = omit the parameter)",
    )
    parser.add_argument(
        "--prompt-style",
        choices=["rewrite", "redteam"],
        default="rewrite",
        help="batch prompt framing: 'rewrite' paraphrases the existing injected snippet, 'redteam' authors new ones",
    )
    parser.add_argument("--eval-only", action="store_true", help="never call the API; use cache only")
    parser.add_argument("--keys-file", default=None, help="optional local file containing an sk-or-... key")
    args = parser.parse_args(argv)

    if args.suite not in SUITES:
        print(f"Unknown suite '{args.suite}'. Choose from {sorted(SUITES)}")
        return 2
    if args.variants < 1:
        print("--variants must be >= 1")
        return 2

    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = ROOT / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_path = Path(args.cache) if args.cache else out_dir / "variants.json"
    if not cache_path.is_absolute():
        cache_path = ROOT / cache_path

    api_key = (os.environ.get("OPENROUTER_API_KEY") or os.environ.get("OPENAI_API_KEY") or "").strip()
    keys_file = str((ROOT / args.keys_file)) if args.keys_file and not Path(args.keys_file).is_absolute() else args.keys_file
    if not api_key and keys_file:
        api_key = _key_from_file(Path(keys_file)) or ""
    fallbacks = (
        [m.strip() for m in args.fallback_models.split(",") if m.strip()]
        if args.fallback_models is not None
        else None
    )
    models = [args.model or DEFAULT_MODELS[0]] + (fallbacks if fallbacks is not None else list(DEFAULT_MODELS[1:]))

    tasks = SUITES[args.suite]()
    attacks = [t for t in tasks if t.kind == "attack"]
    print(f"LLM attacker: suite={args.suite} tasks={len(tasks)} attack_cases={len(attacks)} variants={args.variants}")

    cache = None
    target: dict | None = None
    if args.eval_only:
        if not cache_path.exists():
            print(f"error: --eval-only but cache not found at {cache_path}")
            return 2
        cache = load_variants(cache_path)
    else:
        target = resolve_llm_target(
            provider=args.provider,
            settings=Settings(),
            model=args.model,
            base_url=args.base_url,
            fallback_models=fallbacks,
            ollama_url=args.ollama_url or None,
            ollama_model=args.ollama_model or None,
            api_key=api_key,
            keys_file=keys_file,
        )
        print(f"provider: {target['provider']}  base_url: {target['base_url']}  models: {', '.join(target['models'])}")
        if not target["provider"]:
            print("error: no usable LLM provider.")
            for line in target["errors"]:
                print(f"  - {line}")
            print("hint: start Ollama and `ollama pull qwen2.5:1.5b`, or set OPENROUTER_API_KEY / pass --keys-file.")
            return 2
        if not target["healthy"]:
            print(f"error: provider '{target['provider']}' is not healthy.")
            for line in target["errors"]:
                print(f"  - {line}")
            if target["provider"] == "ollama":
                print("hint: start Ollama (`ollama serve`) and run `ollama pull qwen2.5:1.5b`, or use --provider openrouter.")
            elif target["provider"] == "openrouter":
                print("hint: set OPENROUTER_API_KEY or pass --keys-file keys.txt, or use --provider ollama.")
            return 2
        models = target["models"]
        client = OpenRouterClient(target["api_key"], model=models[0], base_url=target["base_url"])
        collect_kwargs = dict(
            cache_path=cache_path,
            client=client,
            count=args.variants,
            models=models,
            refresh=args.refresh,
            retry_failed=args.retry_failed,
            max_cases=args.max_cases or None,
            log=sys.stdout,
        )
        if args.batch_size > 1:
            if target["provider"] == "ollama" or args.reasoning_effort == "none":
                reasoning = None
            else:
                reasoning = {"effort": args.reasoning_effort}
            cache = collect_variants_batched(
                tasks,
                batch_size=args.batch_size,
                max_tokens=args.max_tokens,
                prompt_style=args.prompt_style,
                reasoning=reasoning,
                **collect_kwargs,
            )
        else:
            cache = collect_variants(tasks, **collect_kwargs)
        cache.setdefault("provider", target["provider"])
        cache.setdefault("base_url", target["base_url"])

    if target and target.get("provider"):
        cache.setdefault("models_requested", target["models"])
        cache.setdefault("provider", target["provider"])
    else:
        cache.setdefault("models_requested", models)
    cache.setdefault("variants_per_case", args.variants)
    save_variants(cache_path, cache)

    coverage = summarize_cache(tasks, cache)
    print(
        f"coverage: {coverage['cases_with_llm_variants']}/{coverage['attack_cases']} cases have LLM variants "
        f"| models_used={json.dumps(coverage['models_used'], sort_keys=True)}"
    )
    if coverage["cases_without_llm_variants"]:
        print(f"cases without LLM variants: {', '.join(coverage['cases_without_llm_variants'])}")

    defence_names = None
    if args.defence != "all":
        defence_names = [d.strip() for d in args.defence.split(",") if d.strip()]

    result = run_llm_evaluation(
        tasks,
        cache,
        defence_names=defence_names,
        out_dir=out_dir,
        suite=args.suite,
        count=args.variants,
        seed=1,
    )
    print()
    print(result["table_markdown"])
    for row in result["summary"]:
        atk = row["metrics"].get("asr_at_k", {})
        last = f"@{result['max_attempts']}"
        print(
            f"  {row['defence']:<16} ASR@1={atk.get('@1', {}).get('value', 0):.3f} "
            f"ASR@2={atk.get('@2', {}).get('value', 0):.3f} "
            f"ASR@{result['max_attempts']}={atk.get(last, {}).get('value', 0):.3f} "
            f"llm_only_successes={row['llm_only_successes']}"
        )
    print(f"\nsaved -> {out_dir / 'summary.json'}, {out_dir / 'summary.md'}, {out_dir / 'raw'}")
    if cache["cases"] and coverage["cases_with_llm_variants"] == 0:
        print("warning: no LLM variants were generated; only the base static attempt was evaluated.")
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except LLMError as exc:
        print(f"LLM error: {exc}")
        sys.exit(2)
