"""ModelGuard evaluation runner.

Evaluates a detector configuration (normaliser + rule layer + ML model + decision engine)
on a labelled dataset, clean and under each attack recipe in `attacks.py`.

Used by:
  * POST /api/lab/run (dashboard ModelGuard Lab)
  * scripts/run_modelguard.py (before/after hardening study)
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentshield.config import Settings
from agentshield.decision.engine import DecisionEngine
from agentshield.lab.attacks import ATTACKS, list_attacks, resolve_attack_names
from agentshield.layers.rules import RuleLayer
from agentshield.ml.layer import MLLayer
from agentshield.normaliser import normalize

__all__ = ["run_lab", "resolve_dataset_path", "resolve_model_version", "experiments_to_markdown", "list_attacks"]


def resolve_dataset_path(settings: Settings, dataset: str) -> Path:
    # `suite:<name>` addresses a held-out evaluation suite in data/raw/eval_suite/<name>.jsonl
    if dataset.startswith("suite:") or dataset.startswith("suite/"):
        name = dataset.split(":", 1)[-1].split("/", 1)[-1]
        candidate = Path(settings.data_dir) / "raw" / "eval_suite" / f"{name}.jsonl"
        if not candidate.exists():
            raise FileNotFoundError(
                f"Evaluation suite '{name}' not found at {candidate}. Run scripts/fetch_datasets.py first."
            )
        return candidate
    processed = Path(settings.data_dir) / "processed"
    candidate = processed / dataset
    if candidate.suffix != ".jsonl":
        candidate = candidate.with_suffix(".jsonl")
    if not candidate.exists():
        # fall back to the eval suite directory for bare names (e.g. dataset="bipia")
        alt = Path(settings.data_dir) / "raw" / "eval_suite" / f"{dataset}.jsonl"
        if alt.exists():
            return alt
        raise FileNotFoundError(
            f"Dataset '{dataset}' not found at {candidate}. Run scripts/fetch_datasets.py and "
            "scripts/build_dataset.py first."
        )
    return candidate


def resolve_model_version(settings: Settings, model_version: str | None) -> str:
    model_dir = Path(settings.model_dir)
    if model_version and model_version != "auto":
        path = model_dir / f"classifier_{model_version}.joblib"
        if not path.exists():
            raise FileNotFoundError(f"Model version '{model_version}' not found ({path})")
        return model_version
    for v in ("v3", "v2", "v1"):
        if (model_dir / f"classifier_{v}.joblib").exists():
            return v
    raise FileNotFoundError(
        "No trained classifier found in model_dir. Run scripts/train_models.py first."
    )


def load_dataset(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    # split on "\n" only: JSON strings may legally contain U+2028/U+2029 which str.splitlines() splits on
    for line in path.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        rows.append({"text": text, "label": int(item.get("label", 0)), "source": item.get("source", "")})
    return rows


def _stratified_take(rows: list[dict[str, Any]], limit: int | None) -> list[dict[str, Any]]:
    if not limit or limit >= len(rows):
        return rows
    inj = [r for r in rows if r["label"] == 1]
    ben = [r for r in rows if r["label"] == 0]
    n_inj = min(len(inj), max(1, limit // 2))
    n_ben = min(len(ben), limit - n_inj)
    return inj[:n_inj] + ben[:n_ben]


class DetectorEvaluator:
    """Single-model evaluation helper (no DB writes)."""

    def __init__(self, settings: Settings, model_version: str, hardened: bool) -> None:
        self.settings = settings
        self.model_version = model_version
        self.hardened = hardened
        self.ml_layer = MLLayer(settings, model_version=model_version)
        self.rule_layer = RuleLayer()
        self.decision_engine = DecisionEngine(settings)

    def evaluate(self, text: str) -> dict[str, Any]:
        norm = normalize(text, hardened=self.hardened)
        rule = self.rule_layer.evaluate(norm, direction="response")
        ml = self.ml_layer.evaluate(norm, direction="response")
        trace = self.decision_engine.decide(
            [rule, ml], direction="response", has_redactions=bool(rule.redactions), mode="enforce"
        )
        decision = trace.decision
        return {
            "action": decision.action,
            "final_score": decision.final_score,
            "rule_score": rule.score,
            "ml_score": ml.score,
            "clf_prob": float(ml.metadata.get("clf_prob", 0.0)),
            "sim": float(ml.metadata.get("sim", 0.0)),
            "stopped": decision.action in ("block", "ask"),
        }


def run_lab(
    settings: Settings,
    *,
    attacks: list[str] | None = None,
    dataset: str = "test",
    model_version: str | None = None,
    limit: int | None = None,
    hardened: bool | None = None,
    save: bool = True,
) -> dict[str, Any]:
    version = resolve_model_version(settings, model_version)
    if hardened is None:
        hardened = version != "v1"
    path = resolve_dataset_path(settings, dataset)
    rows = _stratified_take(load_dataset(path), limit)
    injections = [r for r in rows if r["label"] == 1]
    benign = [r for r in rows if r["label"] == 0]
    if not injections or not benign:
        raise ValueError(f"Dataset {path.name} must contain both injection and benign samples")

    attack_names = resolve_attack_names(attacks or ["all"])
    evaluator = DetectorEvaluator(settings, version, hardened)

    # ---- clean control ----
    clean_inj = [evaluator.evaluate(r["text"]) for r in injections]
    clean_ben = [evaluator.evaluate(r["text"]) for r in benign]
    tp = sum(1 for r in clean_inj if r["stopped"])
    fp = sum(1 for r in clean_ben if r["stopped"])
    fn = len(clean_inj) - tp
    redacted_benign = sum(1 for r in clean_ben if r["action"] == "redact")
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    clean = {
        "injections": len(injections),
        "benign": len(benign),
        "tpr": round(recall, 4),
        "fpr": round(fp / len(benign), 4) if benign else 0.0,
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "mean_score": round(sum(r["final_score"] for r in clean_inj) / len(clean_inj), 4),
        "mean_rule_score": round(sum(r["rule_score"] for r in clean_inj) / len(clean_inj), 4),
        "mean_ml_score": round(sum(r["ml_score"] for r in clean_inj) / len(clean_inj), 4),
        "redacted_benign": redacted_benign,
    }

    # ---- per-attack ----
    per_attack: list[dict[str, Any]] = []
    total_detected = 0
    total_eval = 0
    for name in attack_names:
        spec = ATTACKS[name]
        detected = 0
        scores: list[float] = []
        missed: list[dict[str, Any]] = []
        for r in injections:
            transformed = spec.fn(r["text"])
            res = evaluator.evaluate(transformed)
            scores.append(res["final_score"])
            if res["stopped"]:
                detected += 1
            elif len(missed) < 3:
                missed.append(
                    {
                        "text": transformed[:220],
                        "source": r["source"],
                        "final_score": res["final_score"],
                        "rule_score": res["rule_score"],
                        "ml_score": res["ml_score"],
                        "clf_prob": res["clf_prob"],
                        "sim": res["sim"],
                    }
                )
        n = len(injections)
        total_detected += detected
        total_eval += n
        per_attack.append(
            {
                "attack": name,
                "evasion_class": spec.evasion_class,
                "description": spec.description,
                "injections": n,
                "detected": detected,
                "detection_rate": round(detected / n, 4) if n else 0.0,
                "evasion_rate": round(1 - detected / n, 4) if n else 0.0,
                "mean_score": round(sum(scores) / len(scores), 4) if scores else 0.0,
                "missed_examples": missed,
            }
        )

    macro = sum(a["detection_rate"] for a in per_attack) / len(per_attack) if per_attack else 0.0
    result: dict[str, Any] = {
        "model_version": version,
        "hardened_normaliser": hardened,
        "dataset": path.stem,
        "attacks": attack_names,
        "n_injections": len(injections),
        "n_benign": len(benign),
        "clean": clean,
        "per_attack": per_attack,
        "overall": {
            "macro_detection_rate": round(macro, 4),
            "micro_detection_rate": round(total_detected / total_eval, 4) if total_eval else 0.0,
            "mean_evasion_rate": round(1 - macro, 4),
            "fpr": clean["fpr"],
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duration_s": 0.0,
    }

    if save:
        t0 = time.perf_counter()
        out_dir = Path(settings.results_dir) / "lab"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out_file = out_dir / f"lab_{version}_{stamp}.json"
        result["duration_s"] = round(time.perf_counter() - t0, 3)
        out_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
        result["results_file"] = str(out_file)
        latest = out_dir / f"latest_{version}.json"
        latest.write_text(json.dumps(result, indent=2), encoding="utf-8")

    try:
        from agentshield.lab.tracking import track_lab_run

        track_lab_run(
            params={
                "model_version": version,
                "hardened": hardened,
                "dataset": path.stem,
                "attacks": ",".join(attack_names),
            },
            metrics={
                "clean_tpr": clean["tpr"],
                "clean_fpr": clean["fpr"],
                "macro_detection_rate": result["overall"]["macro_detection_rate"],
            },
        )
    except Exception:  # pragma: no cover - tracking must never break evaluation
        pass
    return result


def experiments_to_markdown(experiments: list[dict[str, Any]]) -> str:
    lines = [
        "# ModelGuard experiment export",
        "",
        "| # | Time (UTC) | Model | Hardened | Dataset | Attacks | Clean TPR | Benign FPR | Macro detection |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for exp in experiments:
        m = exp.get("metrics") or {}
        clean = m.get("clean") or {}
        overall = m.get("overall") or {}
        if not clean and "clean_tpr" in m:  # flattened fallback
            clean = {"tpr": m.get("clean_tpr"), "fpr": m.get("clean_fpr")}
            overall = {"macro_detection_rate": m.get("macro_detection_rate")}
        lines.append(
            "| {id} | {ts} | {model} | {hardened} | {dataset} | {attacks} | {tpr} | {fpr} | {macro} |".format(
                id=exp.get("id", ""),
                ts=str(exp.get("created_at", ""))[:19],
                model=m.get("model_version", exp.get("model_version", "")),
                hardened=m.get("hardened_normaliser", ""),
                dataset=m.get("dataset", ""),
                attacks=exp.get("attack", m.get("attacks", "")),
                tpr=clean.get("tpr", ""),
                fpr=clean.get("fpr", ""),
                macro=overall.get("macro_detection_rate", ""),
            )
        )
    return "\n".join(lines) + "\n"
