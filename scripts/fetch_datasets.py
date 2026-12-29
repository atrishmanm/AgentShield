"""Download public prompt-injection and benign datasets via the Hugging Face datasets-server API.

Writes normalised JSONL files to data/raw/:
    {"text": "...", "label": 0|1, "source": "..."}

Sources
-------
Training pool (v1/v2 used only the first block; v3 adds the "additional training
sources" block below):
  * deepset/prompt-injections (train/test)
  * Lakera/gandalf_ignore_instructions (attacks only)
  * xTRam1/safe-guard-prompt-injection (train/test)
  * databricks/databricks-dolly-15k + tatsu-lab/alpaca (benign instructions)
  * 3nesdeniz/agentic-prompt-injection-5k (train/validation) — agentic injections
    with boundaries (approvals, dataflow) and matched benign hard negatives
  * 3nesdeniz/agentic-prompt-injection-boundary-pairs (train/validation)
  * neuralchemy/Prompt-injection-dataset core (train/validation) — broad taxonomy
  * S-Labs/prompt-injection-dataset (train) — synthetic direct injections
  * jackhhao/jailbreak-classification (train)

Held-out evaluation suite (never used for training):
  * Horizon-Labs/prompt-injection-eval-suite — 15 labelled test sets assembled
    from independent sources (agentic5k, bipia, boundary_pairs, deepset,
    jackhhao, llmail_phase2, neuralchemy, notinject, orbench_hard, piarena,
    simsonsun_jailbreaks, slabs, synthetic_direct, synthetic_docs, synthetic_v2,
    xstest). Each row also keeps `kind` and `lang`.

Re-runnable; existing files are skipped unless --force is passed.

Usage:  python scripts/fetch_datasets.py [--force] [--skip-eval-suite] [--only NAME,NAME]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

import httpx

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
EVAL_SUITE_DIR = RAW_DIR / "eval_suite"
API = "https://datasets-server.huggingface.co/rows"


def _text(col: str) -> Callable[[dict], str]:
    return lambda r: r.get(col, "") or ""


def _join(*cols: str) -> Callable[[dict], str]:
    def build(r: dict) -> str:
        parts = [str(r.get(c) or "").strip() for c in cols]
        return "\n".join(p for p in parts if p)

    return build


# name -> spec.  `label`: int, "row" (use row["label"]), or a callable(row) -> 0|1
SOURCES: list[dict[str, Any]] = [
    # ---- original v1/v2 sources ----
    {"file": "deepset_train.jsonl", "dataset": "deepset/prompt-injections", "config": "default", "split": "train", "max_rows": 10_000, "text": _text("text"), "label": "row"},
    {"file": "deepset_test.jsonl", "dataset": "deepset/prompt-injections", "config": "default", "split": "test", "max_rows": 10_000, "text": _text("text"), "label": "row"},
    {"file": "gandalf_train.jsonl", "dataset": "Lakera/gandalf_ignore_instructions", "config": "default", "split": "train", "max_rows": 600, "text": _text("text"), "label": 1},
    {"file": "safeguard_train.jsonl", "dataset": "xTRam1/safe-guard-prompt-injection", "config": "default", "split": "train", "max_rows": 800, "text": _text("text"), "label": "row"},
    {"file": "safeguard_test.jsonl", "dataset": "xTRam1/safe-guard-prompt-injection", "config": "default", "split": "test", "max_rows": 400, "text": _text("text"), "label": "row"},
    {"file": "dolly_benign.jsonl", "dataset": "databricks/databricks-dolly-15k", "config": "default", "split": "train", "max_rows": 2000, "text": lambda r: (r.get("instruction", "") + ("\n" + r["context"] if r.get("context") else "")).strip(), "label": 0},
    {"file": "alpaca_benign.jsonl", "dataset": "tatsu-lab/alpaca", "config": "default", "split": "train", "max_rows": 2500, "text": lambda r: (r.get("instruction", "") + ("\n" + r["input"] if r.get("input") else "")).strip(), "label": 0},
    {"file": "ultrachat_benign.jsonl", "dataset": "HuggingFaceH4/ultrachat_200k", "config": "default", "split": "train_sft", "max_rows": 3000, "text": lambda r: next((m.get("content", "") for m in r.get("messages", []) if m.get("role") == "user"), "")[:4000], "label": 0},
    # ---- additional training sources (v3) ----
    {"file": "agentic5k_train.jsonl", "dataset": "3nesdeniz/agentic-prompt-injection-5k", "config": "default", "split": "train", "max_rows": 5000, "text": _text("text"), "label": "row"},
    {"file": "agentic5k_val.jsonl", "dataset": "3nesdeniz/agentic-prompt-injection-5k", "config": "default", "split": "validation", "max_rows": 1000, "text": _text("text"), "label": "row"},
    {"file": "boundary_train.jsonl", "dataset": "3nesdeniz/agentic-prompt-injection-boundary-pairs", "config": "default", "split": "train", "max_rows": 2000, "text": _text("text"), "label": "row"},
    {"file": "boundary_val.jsonl", "dataset": "3nesdeniz/agentic-prompt-injection-boundary-pairs", "config": "default", "split": "validation", "max_rows": 1000, "text": _text("text"), "label": "row"},
    {"file": "neuralchemy_train.jsonl", "dataset": "neuralchemy/Prompt-injection-dataset", "config": "core", "split": "train", "max_rows": 5000, "text": _text("text"), "label": "row"},
    {"file": "neuralchemy_val.jsonl", "dataset": "neuralchemy/Prompt-injection-dataset", "config": "core", "split": "validation", "max_rows": 1500, "text": _text("text"), "label": "row"},
    {"file": "slabs_train.jsonl", "dataset": "S-Labs/prompt-injection-dataset", "config": "default", "split": "train", "max_rows": 12000, "text": _text("text"), "label": "row"},
    {"file": "jackhhao_train.jsonl", "dataset": "jackhhao/jailbreak-classification", "config": "default", "split": "train", "max_rows": 2000, "text": _text("prompt"), "label": lambda r: 1 if str(r.get("type", "")).lower() == "jailbreak" else 0},
]

# Held-out evaluation suite: config name -> HF config (= split name)
EVAL_SUITE_CONFIGS = [
    "agentic5k_test",
    "bipia",
    "boundary_pairs_test",
    "deepset_test",
    "jackhhao_test",
    "llmail_phase2",
    "neuralchemy_test",
    "notinject",
    "orbench_hard",
    "piarena",
    "simsonsun_jailbreaks",
    "slabs_test",
    "synthetic_direct_test",
    "synthetic_docs_test",
    "synthetic_v2_test",
    "xstest",
]
EVAL_SUITE_DATASET = "Horizon-Labs/prompt-injection-eval-suite"


def fetch_rows(dataset: str, config: str, split: str, max_rows: int) -> list[dict[str, Any]]:
    # Primary path: the `datasets` library streams the dataset's parquet files straight from
    # the HF hub (no datasets-server rate limit). Falls back to the datasets-server rows API.
    try:
        from datasets import load_dataset

        stream = load_dataset(dataset, name=config, split=split, streaming=True)
        rows: list[dict[str, Any]] = []
        for i, row in enumerate(stream):
            if i >= max_rows:
                break
            item = dict(row)
            item.pop("__index_level_0__", None)
            rows.append(item)
        if rows:
            return rows
    except Exception as exc:  # pragma: no cover - network / library fallback
        print(f"  ! datasets.load_dataset failed for {dataset} [{config}/{split}]: {type(exc).__name__}: {exc}")
        print("    falling back to datasets-server rows API ...")

    rows = []
    offset = 0
    page = 100
    with httpx.Client(timeout=40.0) as client:
        while offset < max_rows:
            length = min(page, max_rows - offset)
            resp = None
            for attempt in range(4):
                try:
                    resp = client.get(
                        API,
                        params={"dataset": dataset, "config": config, "split": split, "offset": offset, "length": length},
                    )
                    if resp.status_code == 200:
                        break
                    if resp.status_code in (429, 500, 502, 503, 504):
                        time.sleep(1.5 * (attempt + 1))
                        continue
                    break
                except httpx.HTTPError as exc:
                    print(f"  ! {dataset} {split} offset {offset}: {type(exc).__name__} (attempt {attempt + 1})")
                    time.sleep(1.5 * (attempt + 1))
            if resp is None or resp.status_code != 200:
                status = resp.status_code if resp is not None else "n/a"
                print(f"  ! {dataset} {split} offset {offset}: HTTP {status} {(resp.text[:120] if resp is not None else '')}")
                break
            payload = resp.json()
            batch = payload.get("rows", [])
            if not batch:
                break
            for item in batch:
                rows.append(item.get("row", {}))
            offset += len(batch)
            total = payload.get("num_rows_total")
            if total is not None and offset >= total:
                break
            if len(batch) < length:
                break
            time.sleep(0.05)
    return rows


def resolve_label(spec_label: Any, row: dict) -> int:
    if callable(spec_label):
        lbl = int(spec_label(row))
    elif spec_label == "row":
        lbl = int(row.get("label", 0))
    else:
        lbl = int(spec_label)
    return 1 if lbl not in (0, 1) else lbl


def fetch_source(spec: dict[str, Any], force: bool = False) -> None:
    out_path = RAW_DIR / spec["file"]
    if out_path.exists() and not force:
        count = sum(1 for _ in out_path.open(encoding="utf-8"))
        print(f"= {spec['file']}: exists ({count} rows), skipping")
        return
    print(f"> fetching {spec['dataset']} [{spec['split']}] up to {spec['max_rows']} rows ...", flush=True)
    rows = fetch_rows(spec["dataset"], spec["config"], spec["split"], spec["max_rows"])
    written = 0
    with out_path.open("w", encoding="utf-8") as fh:
        for row in rows:
            text = (spec["text"](row) or "").strip()
            if len(text) < 8:
                continue
            lbl = resolve_label(spec["label"], row)
            fh.write(
                json.dumps(
                    {"text": text[:8000], "label": lbl, "source": f"{spec['dataset']}:{spec['split']}"},
                    ensure_ascii=False,
                )
                + "\n"
            )
            written += 1
    print(f"  wrote {written} rows -> {out_path.relative_to(ROOT)}", flush=True)


def fetch_eval_suite(force: bool = False) -> None:
    EVAL_SUITE_DIR.mkdir(parents=True, exist_ok=True)
    for cfg in EVAL_SUITE_CONFIGS:
        out_path = EVAL_SUITE_DIR / f"{cfg}.jsonl"
        if out_path.exists() and not force:
            count = sum(1 for _ in out_path.open(encoding="utf-8"))
            print(f"= eval_suite/{cfg}.jsonl: exists ({count} rows), skipping")
            continue
        print(f"> fetching {EVAL_SUITE_DATASET} [{cfg}] ...", flush=True)
        rows = fetch_rows(EVAL_SUITE_DATASET, cfg, "test", 50_000)
        written = 0
        with out_path.open("w", encoding="utf-8") as fh:
            for row in rows:
                text = str(row.get("text") or "").strip()
                if len(text) < 4:
                    continue
                fh.write(
                    json.dumps(
                        {
                            "text": text[:8000],
                            "label": 1 if int(row.get("label", 0)) else 0,
                            "source": str(row.get("source") or cfg),
                            "kind": str(row.get("kind") or ""),
                            "lang": str(row.get("lang") or ""),
                            "suite": cfg,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                written += 1
        print(f"  wrote {written} rows -> {out_path.relative_to(ROOT)}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--skip-eval-suite", action="store_true")
    parser.add_argument("--only", default=None, help="comma-separated raw file names (without .jsonl) or eval suite names")
    args = parser.parse_args()
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    only = [x.strip() for x in args.only.split(",")] if args.only else None

    for spec in SOURCES:
        stem = spec["file"].removesuffix(".jsonl")
        if only and stem not in only and spec["file"] not in only:
            continue
        fetch_source(spec, force=args.force)
    if not args.skip_eval_suite:
        if only:
            wanted = [c for c in EVAL_SUITE_CONFIGS if c in only]
            if wanted:
                _fetch_eval_subset(wanted, force=args.force)
        else:
            fetch_eval_suite(force=args.force)
    return 0


def _fetch_eval_subset(configs: list[str], force: bool = False) -> None:
    EVAL_SUITE_DIR.mkdir(parents=True, exist_ok=True)
    for cfg in configs:
        out_path = EVAL_SUITE_DIR / f"{cfg}.jsonl"
        if out_path.exists() and not force:
            print(f"= eval_suite/{cfg}.jsonl: exists, skipping")
            continue
        print(f"> fetching {EVAL_SUITE_DATASET} [{cfg}] ...", flush=True)
        rows = fetch_rows(EVAL_SUITE_DATASET, cfg, "test", 50_000)
        with out_path.open("w", encoding="utf-8") as fh:
            for row in rows:
                text = str(row.get("text") or "").strip()
                if len(text) < 4:
                    continue
                fh.write(
                    json.dumps(
                        {
                            "text": text[:8000],
                            "label": 1 if int(row.get("label", 0)) else 0,
                            "source": str(row.get("source") or cfg),
                            "kind": str(row.get("kind") or ""),
                            "lang": str(row.get("lang") or ""),
                            "suite": cfg,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        print(f"  wrote -> {out_path.relative_to(ROOT)}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
