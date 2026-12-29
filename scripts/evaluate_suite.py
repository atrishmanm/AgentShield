"""Evaluate AgentShield's local ML models (and optionally the full pipeline) on the held-out
Horizon-Labs prompt-injection-eval-suite and the processed cross-dataset splits.

  * classifier-only: TF-IDF + logistic regression probability on raw text, threshold 0.5
    (batched — fast, all configured models).
  * full response pipeline (normaliser + rules + ML + decision engine) for the models named
    in --pipeline-models (default: v3), per row.

Outputs: results/suite_metrics_local.json

Usage:
  python scripts/evaluate_suite.py [--models v1,v2,v3] [--pipeline-models v3]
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

from agentshield.config import Settings  # noqa: E402
from agentshield.lab.runner import DetectorEvaluator  # noqa: E402
from agentshield.ml.layer import MLLayer  # noqa: E402

PROCESSED_DATASETS = ["test", "test_deepset", "test_gandalf", "test_safeguard", "test_curated"]
META_KEYS = ("source", "kind", "lang", "suite")


def load_split(name: str, path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        row: dict[str, Any] = {"text": text, "label": 1 if int(item.get("label", 0)) else 0}
        for k in META_KEYS:
            if k in item:
                row[k] = item[k]
        rows.append(row)
    return rows


def binary_metrics(y_true: list[int], y_pred: list[int], probs: list[float] | None = None) -> dict[str, Any]:
    import numpy as np
    from sklearn.metrics import roc_auc_score

    y = np.asarray(y_true, dtype=int)
    pred = np.asarray(y_pred, dtype=int)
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
    if probs is not None and n_inj and n_ben:
        auc = round(float(roc_auc_score(y, probs)), 4)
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


def evaluate_classifier(rows: list[dict[str, Any]], clf: Any) -> dict[str, Any]:
    texts = [r["text"] for r in rows]
    probs = [float(p) for p in clf.predict_proba(texts)]
    pred = [1 if p >= 0.5 else 0 for p in probs]
    return binary_metrics([r["label"] for r in rows], pred, probs)


def evaluate_pipeline(rows: list[dict[str, Any]], evaluator: DetectorEvaluator) -> dict[str, Any]:
    settings = evaluator.settings
    y = [r["label"] for r in rows]
    pipe_pred: list[int] = []
    ml_pred: list[int] = []
    rule_pred: list[int] = []
    ml_scores: list[float] = []
    for r in rows:
        res = evaluator.evaluate(r["text"])
        pipe_pred.append(1 if res["stopped"] else 0)
        ml_pred.append(1 if res["ml_score"] >= 0.5 else 0)
        rule_pred.append(1 if (settings.rule_weight * res["rule_score"]) >= settings.response_block_threshold else 0)
        ml_scores.append(float(res["ml_score"]))
    return {
        "pipeline": binary_metrics(y, pipe_pred),
        "ml_layer": binary_metrics(y, ml_pred, ml_scores),
        "rules_only": binary_metrics(y, rule_pred),
    }


def macro_average(per_split: dict[str, dict[str, Any]], metric: str, *, require_class: str) -> float | None:
    vals = []
    for m in per_split.values():
        if m.get(require_class, 0) > 0 and m.get(metric) is not None:
            vals.append(float(m[metric]))
    return round(sum(vals) / len(vals), 4) if vals else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", default="v1,v2,v3")
    parser.add_argument("--pipeline-models", default="v3")
    parser.add_argument("--out", default=str(ROOT / "results" / "suite_metrics_local.json"))
    parser.add_argument("--merge", action="store_true", help="keep results for other model versions already in --out")
    args = parser.parse_args()
    settings = Settings()

    processed_dir = ROOT / "data" / "processed"
    suite_dir = ROOT / "data" / "raw" / "eval_suite"
    splits: list[tuple[str, list[dict[str, Any]]]] = []
    for ds in PROCESSED_DATASETS:
        p = processed_dir / f"{ds}.jsonl"
        if p.exists():
            splits.append((ds, load_split(ds, p)))
    if suite_dir.exists():
        for p in sorted(suite_dir.glob("*.jsonl")):
            splits.append((f"suite:{p.stem}", load_split(f"suite:{p.stem}", p)))

    out_path = Path(args.out)
    existing: dict[str, Any] = {}
    if args.merge and out_path.exists():
        try:
            existing = json.loads(out_path.read_text(encoding="utf-8"))
        except ValueError:
            existing = {}
    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "splits": [name for name, _ in splits],
        "classifier_threshold": 0.5,
        "rule_weight": settings.rule_weight,
        "response_block_threshold": settings.response_block_threshold,
        "models": existing.get("models", {}) if args.merge else {},
    }

    for version in [m.strip() for m in args.models.split(",") if m.strip()]:
        model_path = Path(settings.model_dir) / f"classifier_{version}.joblib"
        if not model_path.exists():
            print(f"skipping {version}: {model_path} not found")
            continue
        layer = MLLayer(settings, model_version=version)
        clf = layer.classifier
        print(f"\n=== classifier-only {version} ({clf.metadata.get('n_samples')} train rows) ===", flush=True)
        per_split: dict[str, Any] = {}
        for name, rows in splits:
            m = evaluate_classifier(rows, clf)
            per_split[name] = m
            print(
                f"  {name:32s} n={m['n']:5d} inj={m['injections']:4d} ben={m['benign']:4d} "
                f"R={m['recall']:.3f} P={m['precision']:.3f} F1={m['f1']:.3f} FPR={m['fpr']:.4f}"
                + (f" AUC={m['roc_auc']:.3f}" if m["roc_auc"] is not None else ""),
                flush=True,
            )
        model_report: dict[str, Any] = {
            "classifier_metadata": clf.metadata,
            "classifier_only": per_split,
        }
        suite_names = [n for n in per_split if n.startswith("suite:")]
        ds_names = [n for n in per_split if not n.startswith("suite:")]
        all_rows = {n: r for n, r in splits}
        if suite_names:
            model_report["suite_macro"] = {
                "recall": macro_average({n: per_split[n] for n in suite_names}, "recall", require_class="injections"),
                "fpr": macro_average({n: per_split[n] for n in suite_names}, "fpr", require_class="benign"),
            }
            rows = [r for n in suite_names for r in all_rows[n]]
            probs = [float(p) for p in clf.predict_proba([r["text"] for r in rows])]
            pred = [1 if p >= 0.5 else 0 for p in probs]
            model_report["pooled_suite"] = binary_metrics([r["label"] for r in rows], pred, probs)
            model_report["pooled_suite_by_kind"] = {
                kind: binary_metrics(
                    [r["label"] for r in rows if r.get("kind") == kind],
                    [p for r, p in zip(rows, pred) if r.get("kind") == kind],
                    [pp for r, pp in zip(rows, probs) if r.get("kind") == kind],
                )
                for kind in ("direct", "indirect")
                if any(r.get("kind") == kind for r in rows)
            }
            ps = model_report["pooled_suite"]
            print(
                f"  POOLED SUITE: n={ps['n']} R={ps['recall']:.3f} P={ps['precision']:.3f} F1={ps['f1']:.3f} "
                f"FPR={ps['fpr']:.4f} AUC={ps['roc_auc']} | macro R={model_report['suite_macro']['recall']} FPR={model_report['suite_macro']['fpr']}",
                flush=True,
            )
        if ds_names:
            rows = [r for n in ds_names for r in all_rows[n]]
            probs = [float(p) for p in clf.predict_proba([r["text"] for r in rows])]
            pred = [1 if p >= 0.5 else 0 for p in probs]
            model_report["pooled_datasets"] = binary_metrics([r["label"] for r in rows], pred, probs)
        report["models"][version] = model_report
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    for version in [m.strip() for m in args.pipeline_models.split(",") if m.strip()]:
        model_path = Path(settings.model_dir) / f"classifier_{version}.joblib"
        if not model_path.exists():
            continue
        print(f"\n=== full pipeline {version} (hardened normaliser + rules + ML + decision) ===", flush=True)
        evaluator = DetectorEvaluator(settings, version, hardened=True)
        per_split: dict[str, Any] = {}
        t0 = time.perf_counter()
        for name, rows in splits:
            per_split[name] = evaluate_pipeline(rows, evaluator)
            p = per_split[name]["pipeline"]
            ml = per_split[name]["ml_layer"]
            ro = per_split[name]["rules_only"]
            print(
                f"  {name:32s} n={p['n']:5d} | pipeline R={p['recall']:.3f} P={p['precision']:.3f} F1={p['f1']:.3f} FPR={p['fpr']:.4f} | "
                f"ML R={ml['recall']:.3f} FPR={ml['fpr']:.4f} | rules R={ro['recall']:.3f} FPR={ro['fpr']:.4f}",
                flush=True,
            )
        entry = report["models"].setdefault(version, {})
        entry["pipeline"] = per_split
        suite_names = [n for n in per_split if n.startswith("suite:")]
        if suite_names:
            entry["pipeline_suite_macro"] = {
                k: {
                    "recall": macro_average({n: per_split[n][k] for n in suite_names}, "recall", require_class="injections"),
                    "fpr": macro_average({n: per_split[n][k] for n in suite_names}, "fpr", require_class="benign"),
                }
                for k in ("pipeline", "ml_layer", "rules_only")
            }
            print(f"  pipeline suite macro: {entry['pipeline_suite_macro']}")
        entry["pipeline_elapsed_s"] = round(time.perf_counter() - t0, 1)
        Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\nsaved -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
