"""Serialisable ML artifacts: linear classifier and attack-similarity library."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np


@dataclass
class LinearTextClassifier:
    """TF-IDF (word + char) + logistic regression with per-token explanations."""

    vectorizer: Any
    clf: Any
    version: str = "v1"
    metadata: dict[str, Any] = field(default_factory=dict)
    _feature_names: list[str] | None = field(default=None, repr=False, compare=False)

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.array([])
        X = self.vectorizer.transform(texts)
        return self.clf.predict_proba(X)[:, 1]

    def predict_one(self, text: str) -> float:
        return float(self.predict_proba([text])[0])

    def _names(self) -> list[str]:
        if self._feature_names is None:
            names = self.vectorizer.get_feature_names_out()
            self._feature_names = [str(n) for n in names]
        return self._feature_names

    def top_features(self, text: str, k: int = 6) -> list[dict[str, Any]]:
        """Tokens/n-grams that pushed the prediction towards 'injection'."""
        X = self.vectorizer.transform([text])
        row = X.toarray()[0]
        if row.size == 0:
            return []
        coef = self.clf.coef_[0]
        contrib = row * coef
        idx = np.argsort(contrib)[::-1][:k]
        names = self._names()
        out = []
        for i in idx:
            if contrib[i] <= 0:
                break
            out.append({"feature": names[i], "contribution": round(float(contrib[i]), 5)})
        return out

    # ------------------------------------------------------------------ persistence
    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "vectorizer": self.vectorizer,
                "clf": self.clf,
                "version": self.version,
                "metadata": self.metadata,
            },
            path,
        )
        meta_path = path.with_suffix(path.suffix + ".meta.json")
        meta_path.write_text(
            json.dumps(
                {"version": self.version, "metadata": self.metadata, "saved_at": time.time()},
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: Path) -> "LinearTextClassifier":
        blob = joblib.load(path)
        return cls(
            vectorizer=blob["vectorizer"],
            clf=blob["clf"],
            version=blob.get("version", "unknown"),
            metadata=blob.get("metadata", {}),
        )


@dataclass
class AttackLibrary:
    """Library of known attack texts + character n-gram TF-IDF for nearest-neighbour similarity."""

    vectorizer: Any
    matrix: Any
    texts: list[str]
    version: str = "v1"
    metadata: dict[str, Any] = field(default_factory=dict)

    def nearest(self, text: str) -> tuple[float, str | None]:
        if not text.strip() or self.matrix is None or len(self.texts) == 0:
            return 0.0, None
        vec = self.vectorizer.transform([text])
        sims = (self.matrix @ vec.T).toarray().ravel()
        idx = int(np.argmax(sims))
        best = float(sims[idx])
        if best <= 0:
            return 0.0, None
        return best, self.texts[idx]

    @classmethod
    def build(cls, texts: list[str], version: str = "v1") -> "AttackLibrary":
        from agentshield.ml.features import build_similarity_vectorizer

        vec = build_similarity_vectorizer()
        matrix = vec.fit_transform(texts)
        return cls(
            vectorizer=vec,
            matrix=matrix,
            texts=list(texts),
            version=version,
            metadata={"size": len(texts)},
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "vectorizer": self.vectorizer,
                "matrix": self.matrix,
                "texts": self.texts,
                "version": self.version,
                "metadata": self.metadata,
            },
            path,
        )

    @classmethod
    def load(cls, path: Path) -> "AttackLibrary":
        blob = joblib.load(path)
        return cls(
            vectorizer=blob["vectorizer"],
            matrix=blob["matrix"],
            texts=blob["texts"],
            version=blob.get("version", "unknown"),
            metadata=blob.get("metadata", {}),
        )
