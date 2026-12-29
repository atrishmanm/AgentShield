"""Evaluate third-party pretrained prompt-injection detectors (ONNX) as baselines.

Models are fetched with scripts/fetch_pretrained_models.py into artifacts/pretrained/.
Each model is scored on:
  * processed cross-dataset test splits (test, test_deepset, test_gandalf, test_safeguard, test_curated)
  * the 16 held-out suites of Horizon-Labs/prompt-injection-eval-suite (data/raw/eval_suite/)

All models are evaluated on the *raw* input text with probability threshold 0.5, batched
through ONNX Runtime on CPU. Single-text latency is measured separately (batch size 1)
on a sample of the `test` split.

Outputs: results/pretrained_metrics.json

Usage:
  python scripts/evaluate_pretrained.py [--models name1,name2] [--out results/pretrained_metrics.json]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.ml.pretrained import PRETRAINED_ROOT, OnnxPromptDetector, list_local_pretrained  # noqa: E402

PROCESSED_DATASETS = ["test", "test_deepset", "test_gandalf", "test_safeguard", "test_curated"]
META_KEYS = ("source", "kind", "lang", "suite")


def _split(name: str, path: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        row = {"text": text, "label": 1 if int(item.get("label", 0)) else 0}
        for k in META_KEYS:
            if k in item:
                row[k] = item[k]
        rows.append(row)
    return {"name": name, "path": str(path), "rows": rows}


def metrics_from_probs(rows: list[dict[str, Any]], probs: list[float], threshold: float = 0.5) -> dict[str, Any]:
    import numpy as np
    from sklearn.metrics import roc_auc_score

    y = np.array([r["label"] for r in rows], dtype=int)
    p = np.array(probs, dtype=float)
    pred = (p >= threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    n_inj, n_ben = tp + fn, fp + tn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / n_inj if n_inj else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / n_ben if n_ben else 0.0
    fnr = fn / n_inj if n_inj else 0.0
    acc = (tp + tn) / len(y) if len(y) else 0.0
    auc = None
    if n_inj and n_ben:
        auc = round(float(roc_auc_score(y, p)), 4)
    return {
        "n": int(len(y)),
        "injections": n_inj,
        "benign": n_ben,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "accuracy": round(acc, 4),
        "roc_auc": auc,
    }


def pool(rows_by_split: dict[str, list[dict[str, Any]]], probs_by_split: dict[str, list[float]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    probs: list[float] = []
    for name, split_rows in rows_by_split.items():
        rows.extend(split_rows)
        probs.extend(probs_by_split[name])
    return metrics_from_probs(rows, probs)


def predict_batched(detector: OnnxPromptDetector, texts: list[str], batch_size: int = 16) -> list[float]:
    out: list[float] = []
    for i in range(0, len(texts), batch_size):
        out.extend(float(p) for p in detector.predict_proba(texts[i : i + batch_size]))
    return out


def stratified_sample(rows: list[dict[str, Any]], limit: int, seed: int = 42) -> list[dict[str, Any]]:
    """Deterministic label-stratified subsample (all rows when limit <= 0 or limit >= len)."""
    import random

    if not limit or limit >= len(rows):
        return rows
    rng = random.Random(seed)
    inj = [r for r in rows if r["label"] == 1]
    ben = [r for r in rows if r["label"] == 0]
    if not inj or not ben:
        picked = list(rows)
        rng.shuffle(picked)
        return picked[:limit]
    n_inj = max(1, round(limit * len(inj) / len(rows)))
    n_inj = min(n_inj, len(inj), limit - 1)
    n_ben = min(len(ben), limit - n_inj)
    rng.shuffle(inj)
    rng.shuffle(ben)
    picked = inj[:n_inj] + ben[:n_ben]
    picked.sort(key=lambda r: (r["label"], r["text"][:32]))
    return picked


def measure_latency(detector: OnnxPromptDetector, texts: list[str], limit: int = 80) -> dict[str, Any]:
    import numpy as np

    sample = texts[:limit]
    for t in sample[:3]:  # warm-up
        detector.predict_proba([t])
    lat: list[float] = []
    for t in sample:
        _, ms = detector.predict_one(t)
        lat.append(ms)
    arr = np.array(lat)
    return {
        "n": len(lat),
        "mean_ms": round(float(arr.mean()), 2),
        "p50_ms": round(float(np.percentile(arr, 50)), 2),
        "p95_ms": round(float(np.percentile(arr, 95)), 2),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", default=None, help="comma-separated names under artifacts/pretrained/")
    parser.add_argument("--out", default=str(ROOT / "results" / "pretrained_metrics.json"))
    parser.add_argument("--skip-processed", action="store_true")
    parser.add_argument("--skip-suite", action="store_true")
    parser.add_argument("--suite-limit", type=int, default=0, help="optional cap on rows per suite (0 = all)")
    parser.add_argument(
        "--limit-per-split",
        type=int,
        default=100,
        help="label-stratified subsample per split for CPU feasibility (0 = full split)",
    )
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--max-length", type=int, default=512, help="override tokenizer truncation length")
    parser.add_argument("--batch-size", type=int, default=16)
    args = parser.parse_args()

    available = {m["name"]: m for m in list_local_pretrained()}
    if args.models:
        names = [n.strip() for n in args.models.split(",") if n.strip()]
    else:
        names = sorted(available)
    missing = [n for n in names if n not in available]
    if missing:
        print(f"Missing pretrained models: {', '.join(missing)}. Run scripts/fetch_pretrained_models.py first.")
        return 2

    processed_dir = ROOT / "data" / "processed"
    suite_dir = ROOT / "data" / "raw" / "eval_suite"
    splits: list[dict[str, Any]] = []
    if not args.skip_processed:
        for ds in PROCESSED_DATASETS:
            p = processed_dir / f"{ds}.jsonl"
            if p.exists():
                splits.append(_split(ds, p))
    if not args.skip_suite and suite_dir.exists():
        for p in sorted(suite_dir.glob("*.jsonl")):
            s = _split(f"suite:{p.stem}", p)
            if args.suite_limit:
                s["rows"] = s["rows"][: args.suite_limit]
            splits.append(s)

    for s in splits:
        s["full_rows"] = len(s["rows"])
        s["rows"] = stratified_sample(s["rows"], args.limit_per_split)

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "threshold": 0.5,
        "raw_text_input": True,
        "sampling": {
            "limit_per_split": args.limit_per_split,
            "strategy": "label-stratified deterministic subsample" if args.limit_per_split else "full",
            "seed": 42,
        },
        "max_length": args.max_length,
        "splits": [s["name"] for s in splits],
        "full_split_sizes": {s["name"]: s["full_rows"] for s in splits},
        "models": {},
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    for name in names:
        model_dir = PRETRAINED_ROOT / name
        det = OnnxPromptDetector(model_dir, max_length=args.max_length, threads=args.threads)
        print(f"\n=== {name}: {det.info()} ===", flush=True)
        model_report: dict[str, Any] = {
            "info": det.info(),
            "manifest": available[name],
            "sampled": args.limit_per_split > 0,
            "splits": {},
        }
        probs_by_split: dict[str, list[float]] = {}
        rows_by_split: dict[str, list[dict[str, Any]]] = {}

        latency_done = False
        for s in splits:
            t0 = time.perf_counter()
            probs = predict_batched(det, [r["text"] for r in s["rows"]], batch_size=args.batch_size)
            m = metrics_from_probs(s["rows"], probs, threshold=0.5)
            m["full_split_rows"] = s["full_rows"]
            m["sampled"] = len(s["rows"]) < s["full_rows"]
            m["elapsed_s"] = round(time.perf_counter() - t0, 2)
            model_report["splits"][s["name"]] = m
            probs_by_split[s["name"]] = probs
            rows_by_split[s["name"]] = s["rows"]
            if not latency_done and s["name"] == "test":
                model_report["latency_ms"] = measure_latency(det, [r["text"] for r in s["rows"]])
                latency_done = True
            kind = "suite" if s["name"].startswith("suite:") else "dataset"
            print(
                f"  [{kind:7s}] {s['name']:32s} n={m['n']:5d} inj={m['injections']:4d} ben={m['benign']:4d} "
                f"R={m['recall']:.3f} P={m['precision']:.3f} F1={m['f1']:.3f} FPR={m['fpr']:.4f}"
                + (f" AUC={m['roc_auc']:.3f}" if m["roc_auc"] is not None else "")
                + f"  [{m['elapsed_s']}s]",
                flush=True,
            )
            out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

        ds_names = [k for k in rows_by_split if not k.startswith("suite:")]
        suite_names = [k for k in rows_by_split if k.startswith("suite:")]
        if ds_names:
            model_report["pooled_datasets"] = pool({k: rows_by_split[k] for k in ds_names}, {k: probs_by_split[k] for k in ds_names})
        if suite_names:
            model_report["pooled_suite"] = pool({k: rows_by_split[k] for k in suite_names}, {k: probs_by_split[k] for k in suite_names})
            by_kind: dict[str, Any] = {}
            for kind in ("direct", "indirect"):
                krows: list[dict[str, Any]] = []
                kprobs: list[float] = []
                for k in suite_names:
                    for r, p in zip(rows_by_split[k], probs_by_split[k]):
                        if r.get("kind") == kind:
                            krows.append(r)
                            kprobs.append(p)
                if krows:
                    by_kind[kind] = metrics_from_probs(krows, kprobs)
            model_report["pooled_suite_by_kind"] = by_kind
        if "latency_ms" not in model_report and splits:
            model_report["latency_ms"] = measure_latency(det, [r["text"] for r in splits[0]["rows"]])
        report["models"][name] = model_report

        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")  # checkpoint after each model
        if "pooled_suite" in model_report:
            ps = model_report["pooled_suite"]
            print(f"  POOLED SUITE: R={ps['recall']:.3f} P={ps['precision']:.3f} F1={ps['f1']:.3f} FPR={ps['fpr']:.4f} AUC={ps['roc_auc']}")

    print(f"\nsaved -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
