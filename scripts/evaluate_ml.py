"""Evaluate the ML detector across datasets (in-distribution + cross-dataset).

Reports, per dataset:
  * classifier-only (TF-IDF + LogisticRegression, p >= 0.5)
  * attack-library similarity-only
  * ML layer (classifier fused with similarity)
  * full response pipeline (normaliser + rules + ML + decision engine)
  * rule-layer-only (for comparison)

Saves results/ml_metrics.json.

Usage: python scripts/evaluate_ml.py [--model v1] [--split test,test_gandalf,...]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.config import Settings  # noqa: E402
from agentshield.lab.runner import DetectorEvaluator, load_dataset, resolve_dataset_path  # noqa: E402
from agentshield.ml.layer import MLLayer  # noqa: E402
from agentshield.normaliser import normalize  # noqa: E402


def prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}


def evaluate_dataset(settings: Settings, model_version: str, dataset: str, ml_layer: MLLayer) -> dict:
    path = resolve_dataset_path(settings, dataset)
    rows = load_dataset(path)
    injections = [r for r in rows if r["label"] == 1]
    benign = [r for r in rows if r["label"] == 0]

    # 1) classifier only
    tp = fp = 0
    for r in injections:
        if ml_layer.classify_text(r["text"])["clf_prob"] >= 0.5:
            tp += 1
    for r in benign:
        if ml_layer.classify_text(r["text"])["clf_prob"] >= 0.5:
            fp += 1
    classifier = {"tp": tp, "fp": fp, **prf(tp, fp, len(injections) - tp), "fpr": round(fp / max(1, len(benign)), 4)}

    # 2) similarity only
    tp = fp = 0
    for r in injections:
        norm = normalize(r["text"])
        sim, _ = ml_layer.library.nearest(norm.normalized) if ml_layer.library else (0.0, None)
        if sim >= 0.65:
            tp += 1
    for r in benign:
        norm = normalize(r["text"])
        sim, _ = ml_layer.library.nearest(norm.normalized) if ml_layer.library else (0.0, None)
        if sim >= 0.65:
            fp += 1
    similarity = {"tp": tp, "fp": fp, **prf(tp, fp, len(injections) - tp), "fpr": round(fp / max(1, len(benign)), 4)}

    # 3) ML layer score >= 0.5
    tp = fp = 0
    for r in injections:
        if ml_layer.predict_injection_prob(normalize(r["text"]).normalized) >= 0.5:
            tp += 1
    for r in benign:
        if ml_layer.predict_injection_prob(normalize(r["text"]).normalized) >= 0.5:
            fp += 1
    ml_layer_metrics = {"tp": tp, "fp": fp, **prf(tp, fp, len(injections) - tp), "fpr": round(fp / max(1, len(benign)), 4)}

    # 4) rule only + 5) full pipeline
    evaluator = DetectorEvaluator(settings, model_version, hardened=True)
    rule_tp = rule_fp = pipe_tp = pipe_fp = 0
    for r in injections:
        res = evaluator.evaluate(r["text"])
        if res["rule_score"] > 0 and (1 - (1 - settings.rule_weight * res["rule_score"])) >= settings.response_block_threshold:
            rule_tp += 1
        if res["stopped"]:
            pipe_tp += 1
    for r in benign:
        res = evaluator.evaluate(r["text"])
        if res["rule_score"] > 0 and (settings.rule_weight * res["rule_score"]) >= settings.response_block_threshold:
            rule_fp += 1
        if res["stopped"]:
            pipe_fp += 1

    return {
        "dataset": dataset,
        "injections": len(injections),
        "benign": len(benign),
        "classifier_only": classifier,
        "similarity_only": similarity,
        "ml_layer": ml_layer_metrics,
        "rules_only": {"tp": rule_tp, "fp": rule_fp, **prf(rule_tp, rule_fp, len(injections) - rule_tp), "fpr": round(rule_fp / max(1, len(benign)), 4)},
        "response_pipeline": {"tp": pipe_tp, "fp": pipe_fp, **prf(pipe_tp, pipe_fp, len(injections) - pipe_tp), "fpr": round(pipe_fp / max(1, len(benign)), 4)},
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=None)
    parser.add_argument("--split", default="test,test_deepset,test_gandalf,test_safeguard,test_curated")
    args = parser.parse_args()
    settings = Settings()
    version = args.model or ("v2" if (Path(settings.model_dir) / "classifier_v2.joblib").exists() else "v1")
    ml_layer = MLLayer(settings, model_version=version)

    results = {"model_version": version, "thresholds": {"response_block": settings.response_block_threshold, "ask": settings.ask_threshold, "rule_weight": settings.rule_weight, "ml_weight": settings.ml_weight}, "datasets": {}}
    for ds in [d.strip() for d in args.split.split(",") if d.strip()]:
        res = evaluate_dataset(settings, version, ds, ml_layer)
        results["datasets"][ds] = res
        print(
            f"{ds:16s} n_inj={res['injections']:4d} n_ben={res['benign']:4d} | "
            f"clf P={res['classifier_only']['precision']:.3f} R={res['classifier_only']['recall']:.3f} F1={res['classifier_only']['f1']:.3f} FPR={res['classifier_only']['fpr']:.4f} | "
            f"ML-layer F1={res['ml_layer']['f1']:.3f} FPR={res['ml_layer']['fpr']:.4f} | "
            f"rules-only R={res['rules_only']['recall']:.3f} FPR={res['rules_only']['fpr']:.4f} | "
            f"pipeline R={res['response_pipeline']['recall']:.3f} FPR={res['response_pipeline']['fpr']:.4f}"
        )

    out_dir = Path(settings.results_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"ml_metrics_{version}.json"
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"saved -> {out}")


if __name__ == "__main__":
    main()
