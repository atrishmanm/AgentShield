"""Layer 3 — ML layer.

Combines cheap, explainable signals:
  1. TF-IDF (word + char) logistic-regression classifier probability.
  2. Character n-gram TF-IDF cosine similarity to a library of known attacks.
  3. Optional third-party ONNX prompt-injection detectors (e.g. Llama Prompt Guard 2
     22M, ProtectAI DeBERTa-v3-base-v2) when enabled via settings.pretrained_models.

They are fused with a noisy-OR, so any signal can raise the score:
    ml_score = 1 - (1 - clf_prob) * (1 - w_pre * p_pre) * (1 - w_sim * sim_mapped)

The layer works fully on CPU with scikit-learn alone; ONNX detectors and a custom
`transformer_clf` are optional extras.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from agentshield.config import Settings, get_settings
from agentshield.normaliser import NormalizationResult
from agentshield.schemas import EvidenceItem, LayerResult


def _chunks(text: str, size: int, overlap: int) -> list[str]:
    if len(text) <= size:
        return [text]
    step = max(1, size - overlap)
    return [text[i : i + size] for i in range(0, len(text), step) if text[i : i + size].strip()]


class MLLayer:
    name = "ml"

    def __init__(
        self,
        settings: Settings | None = None,
        model_version: str | None = None,
        transformer_clf: Any | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.model_version = model_version or "auto"
        self.transformer_clf = transformer_clf
        self._classifier: Any | None = None
        self._library: Any | None = None
        self._loaded_version: str | None = None
        self._load_error: str | None = None
        self._pretrained: list[Any] = []
        self._pretrained_errors: list[str] = []
        self._try_load()
        self._try_load_pretrained()

    # ------------------------------------------------------------------ artifacts
    def _resolve_classifier_path(self) -> Path | None:
        model_dir = Path(self.settings.model_dir)
        if self.model_version and self.model_version != "auto":
            p = model_dir / f"classifier_{self.model_version}.joblib"
            return p if p.exists() else None
        for name in (
            "classifier_v3.joblib",
            "classifier_v2.joblib",
            "classifier_current.joblib",
            "classifier_v1.joblib",
        ):
            p = model_dir / name
            if p.exists():
                return p
        return None

    def _try_load_pretrained(self) -> None:
        """Load optional third-party ONNX detectors named in settings.pretrained_models."""
        self._pretrained = []
        self._pretrained_errors = []
        names = [n.strip() for n in str(getattr(self.settings, "pretrained_models", "") or "").split(",") if n.strip()]
        if not names:
            return
        try:
            from agentshield.ml.pretrained import PRETRAINED_ROOT, OnnxPromptDetector
        except Exception as exc:  # pragma: no cover - import failure
            self._pretrained_errors.append(f"pretrained import failed: {exc}")
            return
        for name in names:
            model_dir = PRETRAINED_ROOT / name
            try:
                self._pretrained.append(
                    OnnxPromptDetector(
                        model_dir,
                        max_length=getattr(self.settings, "pretrained_max_length", 512) or None,
                    )
                )
            except Exception as exc:  # pragma: no cover - depends on optional files
                self._pretrained_errors.append(f"{name}: {exc}")

    def _try_load(self) -> None:
        from agentshield.ml.artifacts import AttackLibrary, LinearTextClassifier

        self._classifier = None
        self._library = None
        self._load_error = None
        path = self._resolve_classifier_path()
        if path is None:
            self._load_error = "no classifier artifact found in model_dir"
            return
        try:
            self._classifier = LinearTextClassifier.load(path)
            self._loaded_version = self._classifier.version
        except Exception as exc:  # pragma: no cover - corrupted artifact
            self._load_error = f"failed to load classifier: {exc}"
            return
        model_dir = Path(self.settings.model_dir)
        lib_candidates = [
            model_dir / f"attack_library_{self._loaded_version}.joblib",
            model_dir / "attack_library.joblib",
        ]
        for lib_path in lib_candidates:
            if lib_path.exists():
                try:
                    self._library = AttackLibrary.load(lib_path)
                    break
                except Exception:  # pragma: no cover
                    self._library = None

    def reload(self, model_version: str | None = None) -> None:
        if model_version:
            self.model_version = model_version
        self._try_load()

    @property
    def model_version_label(self) -> str:
        return self._loaded_version or "untrained"

    @property
    def classifier(self):
        return self._classifier

    @property
    def library(self):
        return self._library

    # ------------------------------------------------------------------ scoring
    def classify_text(self, text: str) -> dict[str, Any]:
        """Raw signals for one text (used by evaluation scripts and the lab)."""
        clf_prob = 0.0
        top_features: list[dict[str, Any]] = []
        if self._classifier is not None:
            clf_prob = self._classifier.predict_one(text)
            if clf_prob >= 0.35:
                top_features = self._classifier.top_features(text)
        if self.transformer_clf is not None:
            try:
                t_prob = float(self.transformer_clf.predict_proba([text])[0])
                clf_prob = max(clf_prob, t_prob)
            except Exception:  # pragma: no cover
                pass

        pretrained_prob, pretrained_model = 0.0, None
        for detector in self._pretrained:
            try:
                p = float(detector.predict_proba([text])[0])
            except Exception:  # pragma: no cover - optional runtime failure
                continue
            if p > pretrained_prob:
                pretrained_prob, pretrained_model = p, getattr(detector, "name", "pretrained")

        sim, nearest = 0.0, None
        if self._library is not None:
            sim, nearest = self._library.nearest(text)

        low, high = self.settings.ml_sim_low, self.settings.ml_sim_high
        sim_mapped = max(0.0, min(1.0, (sim - low) / max(1e-6, high - low)))
        w = self.settings.ml_sim_weight
        w_pre = float(getattr(self.settings, "pretrained_weight", 1.0)) if pretrained_model else 0.0
        fused = 1.0 - (1.0 - clf_prob) * (1.0 - w_pre * pretrained_prob) * (1.0 - w * sim_mapped)
        return {
            "clf_prob": round(float(clf_prob), 5),
            "pretrained_prob": round(float(pretrained_prob), 5),
            "pretrained_model": pretrained_model,
            "sim": round(float(sim), 5),
            "sim_mapped": round(float(sim_mapped), 5),
            "score": round(float(fused), 5),
            "nearest_attack": nearest[:300] if nearest else None,
            "top_features": top_features,
        }

    def predict_injection_prob(self, text: str) -> float:
        """Convenience for evaluation/red-team code (no normalisation)."""
        return float(self.classify_text(text)["score"])

    # Short argument payloads (paths, ids, single words) carry too few tokens for a reliable
    # classifier signal; scoring them caused benign false positives (e.g. a file path).
    MIN_TEXT_CHARS = 24

    def evaluate(self, norm: NormalizationResult, *, direction: str = "response") -> LayerResult:
        t0 = time.perf_counter()
        if len(norm.normalized.strip()) < self.MIN_TEXT_CHARS:
            return LayerResult(
                layer="ml",
                score=0.0,
                label="clean",
                reason=f"Text too short for an ML signal (<{self.MIN_TEXT_CHARS} chars)",
                triggered=False,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                metadata={"model_version": self.model_version_label, "skipped": "short_text"},
            )
        if self._classifier is None and self.transformer_clf is None and not self._pretrained:
            return LayerResult(
                layer="ml",
                score=0.0,
                label="untrained",
                reason=self._load_error or "ML model not trained yet",
                triggered=False,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                metadata={"model_version": "untrained"},
            )

        best: dict[str, Any] | None = None
        best_text = ""
        best_variant = "normalized"
        best_chunk = 0
        candidates: list[tuple[str, int, str]] = []
        for variant in norm.variants:
            for idx, chunk in enumerate(
                _chunks(variant.text, self.settings.ml_chunk_size, self.settings.ml_chunk_overlap)
            ):
                candidates.append((variant.kind, idx, chunk))

        for kind, idx, chunk in candidates:
            res = self.classify_text(chunk)
            if best is None or res["score"] > best["score"]:
                best = res
                best_text = chunk
                best_variant = kind
                best_chunk = idx

        assert best is not None
        score = float(best["score"])
        clf_prob = float(best["clf_prob"])

        evidence: list[EvidenceItem] = []
        if clf_prob >= 0.35:
            for feat in best["top_features"][:5]:
                evidence.append(
                    EvidenceItem(
                        rule_id="ml_tfidf_feature",
                        category="ml",
                        snippet=feat["feature"],
                        weight=round(feat["contribution"], 4),
                        source=f"clf ({best_variant})",
                        detail="n-gram pushing towards injection",
                    )
                )
        if best["sim"] and best["sim"] >= self.settings.ml_sim_low + 0.1 and best["nearest_attack"]:
            evidence.append(
                EvidenceItem(
                    rule_id="ml_nearest_attack",
                    category="ml",
                    snippet=best["nearest_attack"][:160],
                    weight=best["sim"],
                    source="attack_library",
                    detail=f"cosine similarity {best['sim']:.3f} to known attack",
                )
            )

        if score >= 0.5:
            label = "injection"
        elif score >= 0.25:
            label = "suspicious"
        else:
            label = "clean"

        if best.get("pretrained_prob", 0.0) >= 0.5 and best.get("pretrained_model"):
            evidence.append(
                EvidenceItem(
                    rule_id="ml_pretrained_detector",
                    category="ml",
                    snippet=str(best["pretrained_model"]),
                    weight=round(float(best["pretrained_prob"]), 4),
                    source="pretrained_onnx",
                    detail="probability from a third-party prompt-injection classifier",
                )
            )

        parts = [f"classifier p={clf_prob:.3f}"]
        if best.get("pretrained_model"):
            parts.append(f"pretrained:{best['pretrained_model']} p={best['pretrained_prob']:.3f}")
        if best["sim"] > 0:
            parts.append(f"nearest-attack similarity={best['sim']:.3f}")
        reason = "; ".join(parts)

        return LayerResult(
            layer="ml",
            score=round(score, 4),
            label=label,
            reason=reason,
            triggered=score >= 0.25,
            evidence=evidence,
            metadata={
                "model_version": self.model_version_label,
                "clf_prob": clf_prob,
                "pretrained_prob": best.get("pretrained_prob", 0.0),
                "pretrained_model": best.get("pretrained_model"),
                "pretrained_loaded": [getattr(d, "name", "pretrained") for d in self._pretrained],
                "sim": best["sim"],
                "sim_mapped": best["sim_mapped"],
                "nearest_attack": best["nearest_attack"],
                "top_features": best["top_features"],
                "best_variant": best_variant,
                "best_chunk": best_chunk,
                "variants_evaluated": len(norm.variants),
                "is_learned": True,
            },
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )
