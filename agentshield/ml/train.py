"""Train the TF-IDF + logistic regression injection classifier and attack library.

Usage:
  python scripts/train_models.py                # train v1 baseline on data/processed/train.jsonl
  python scripts/train_models.py --version v2 --data data/processed/train_augmented.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.ml.artifacts import AttackLibrary, LinearTextClassifier  # noqa: E402
from agentshield.ml.features import build_classifier_vectorizer  # noqa: E402


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def train_classifier(
    rows: list[dict],
    *,
    version: str,
    model_dir: Path,
    C: float = 4.0,
    max_iter: int = 3000,
    metadata: dict | None = None,
) -> LinearTextClassifier:
    texts = [str(r["text"]) for r in rows]
    labels = np.array([int(r["label"]) for r in rows])
    t0 = time.perf_counter()
    vectorizer = build_classifier_vectorizer()
    X = vectorizer.fit_transform(texts)
    clf = LogisticRegression(
        C=C,
        max_iter=max_iter,
        class_weight="balanced",
        solver="liblinear",
        random_state=42,
    )
    clf.fit(X, labels)
    train_seconds = round(time.perf_counter() - t0, 2)
    meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "n_samples": len(rows),
        "n_injection": int((labels == 1).sum()),
        "n_benign": int((labels == 0).sum()),
        "C": C,
        "features": int(X.shape[1]),
        "train_seconds": train_seconds,
        **(metadata or {}),
    }
    artifact = LinearTextClassifier(vectorizer=vectorizer, clf=clf, version=version, metadata=meta)
    path = model_dir / f"classifier_{version}.joblib"
    artifact.save(path)
    print(f"trained classifier {version}: {len(rows)} samples, {X.shape[1]} features, {train_seconds}s -> {path}")
    return artifact


def build_attack_library(rows: list[dict], *, version: str, model_dir: Path, extra_texts: list[str] | None = None) -> AttackLibrary:
    texts = [str(r["text"]) for r in rows if int(r["label"]) == 1]
    if extra_texts:
        seen = {t.lower() for t in texts}
        for t in extra_texts:
            if t and t.lower() not in seen:
                seen.add(t.lower())
                texts.append(t)
    lib = AttackLibrary.build(texts, version=version)
    path = model_dir / f"attack_library_{version}.joblib"
    lib.save(path)
    # keep a generic copy for the service default
    lib.save(model_dir / "attack_library.joblib")
    print(f"built attack library {version}: {len(texts)} attack samples -> {path}")
    return lib


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="v1")
    parser.add_argument("--data", default=str(ROOT / "data" / "processed" / "train.jsonl"))
    parser.add_argument("--model-dir", default=str(ROOT / "artifacts" / "models"))
    parser.add_argument("--C", type=float, default=4.0)
    args = parser.parse_args()

    model_dir = Path(args.model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)
    rows = load_jsonl(Path(args.data))
    if not rows:
        raise SystemExit(f"No training rows in {args.data}. Run scripts/build_dataset.py first.")
    train_classifier(rows, version=args.version, model_dir=model_dir, C=args.C, metadata={"dataset": Path(args.data).name})
    build_attack_library(rows, version=args.version, model_dir=model_dir)


if __name__ == "__main__":
    main()
