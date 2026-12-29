"""ONNX Runtime wrapper for third-party pretrained prompt-injection detectors.

Used as a strong baseline / optional ensemble member. Requires the `onnx` extra:
    pip install onnxruntime tokenizers
and models downloaded with `scripts/fetch_pretrained_models.py`.

Deliberately lightweight: no PyTorch / transformers dependency. Each model directory
contains `model.onnx`, `tokenizer.json`, `config.json` (and `manifest.json`).
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import numpy as np

from agentshield.config import ROOT_DIR

PRETRAINED_ROOT = ROOT_DIR / "artifacts" / "pretrained"


def list_local_pretrained(root: Path | None = None) -> list[dict[str, Any]]:
    base = Path(root) if root else PRETRAINED_ROOT
    out: list[dict[str, Any]] = []
    if not base.exists():
        return out
    for d in sorted(base.iterdir()):
        if d.is_dir() and (d / "model.onnx").exists() and (d / "tokenizer.json").exists():
            manifest: dict[str, Any] = {}
            if (d / "manifest.json").exists():
                try:
                    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
                except ValueError:
                    manifest = {}
            out.append(
                {
                    "name": d.name,
                    "path": str(d),
                    "size_mb": manifest.get("size_mb")
                    or round(sum(f.stat().st_size for f in d.iterdir() if f.is_file()) / 1e6, 1),
                    "max_length": manifest.get("max_length", 512),
                    "license": manifest.get("license", ""),
                    "repo": manifest.get("repo", ""),
                }
            )
    return out


class OnnxPromptDetector:
    """Binary text classifier loaded from an ONNX export + tokenizer.json."""

    def __init__(
        self,
        model_dir: str | Path,
        *,
        max_length: int | None = None,
        positive_index: int = 1,
        threads: int = 0,
    ) -> None:
        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError(
                "Pretrained ONNX detectors need the optional dependencies: "
                "pip install onnxruntime tokenizers"
            ) from exc

        self.model_dir = Path(model_dir)
        onnx_path = self.model_dir / "model.onnx"
        tok_path = self.model_dir / "tokenizer.json"
        if not onnx_path.exists() or not tok_path.exists():
            raise FileNotFoundError(f"ONNX model or tokenizer missing in {self.model_dir}")

        manifest: dict[str, Any] = {}
        if (self.model_dir / "manifest.json").exists():
            manifest = json.loads((self.model_dir / "manifest.json").read_text(encoding="utf-8"))
        config: dict[str, Any] = {}
        if (self.model_dir / "config.json").exists():
            try:
                config = json.loads((self.model_dir / "config.json").read_text(encoding="utf-8"))
            except ValueError:
                config = {}

        self.name = self.model_dir.name
        self.max_length = int(max_length or manifest.get("max_length") or config.get("max_position_embeddings") or 512)
        self.positive_index = positive_index
        id2label = config.get("id2label") or {}
        self.id2label = {int(k): str(v) if not str(v).startswith("LABEL_") else ("BENIGN" if int(k) == 0 else "MALICIOUS") for k, v in id2label.items()} or {0: "BENIGN", 1: "MALICIOUS"}

        so = ort.SessionOptions()
        if threads:
            so.intra_op_num_threads = threads
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(str(onnx_path), sess_options=so, providers=["CPUExecutionProvider"])
        self.input_names = {i.name for i in self.session.get_inputs()}

        tokenizer = Tokenizer.from_file(str(tok_path))
        pad_id = 0
        pad_token = "[PAD]"
        try:
            resolved = tokenizer.token_to_id(pad_token)
            if resolved is None:
                resolved = tokenizer.token_to_id("<|endoftext|>")
            if resolved is not None:
                pad_id = int(resolved)
        except Exception:  # pragma: no cover
            pad_id = 0

        if hasattr(tokenizer, "compile"):  # tokenizers >= 1.0 (new attribute-based API)
            from tokenizers import Padding, Truncation

            pad_kwargs: dict[str, Any] = {
                "direction": "right",
                "pad_id": pad_id,
                "pad_type_id": 0,
                "pad_token": pad_token,
                "pad_to_multiple_of": None,
            }
            try:
                tokenizer.padding = Padding(length=None, **pad_kwargs)
            except TypeError:  # older 1.x signature without `length`
                tokenizer.padding = Padding(**pad_kwargs)
            tokenizer.truncation = Truncation(max_length=self.max_length, strategy="longest_first", direction="right")
            self.tokenizer = tokenizer.compile()
        else:  # tokenizers < 1.0
            tokenizer.enable_truncation(max_length=self.max_length)
            tokenizer.enable_padding(pad_id=pad_id, pad_token=pad_token)
            self.tokenizer = tokenizer

    # ------------------------------------------------------------------ inference
    def predict_proba(self, texts: list[str]) -> list[float]:
        """Probability that each text is malicious/injection (class `positive_index`)."""
        if not texts:
            return []
        encodings = self.tokenizer.encode_batch([t if isinstance(t, str) else str(t) for t in texts])
        input_ids = np.array([e.ids for e in encodings], dtype=np.int64)
        attention_mask = np.array([e.attention_mask for e in encodings], dtype=np.int64)
        feeds: dict[str, Any] = {}
        if "input_ids" in self.input_names:
            feeds["input_ids"] = input_ids
        if "attention_mask" in self.input_names:
            feeds["attention_mask"] = attention_mask
        if "token_type_ids" in self.input_names:
            feeds["token_type_ids"] = np.array([e.type_ids for e in encodings], dtype=np.int64)
        outputs = self.session.run(None, feeds)
        logits = np.asarray(outputs[0], dtype=np.float64)
        if logits.ndim == 1:
            logits = logits.reshape(-1, 1)
        if logits.shape[1] == 1:
            # single-logit models: sigmoid of the score if it is not already a probability
            raw = logits[:, 0]
            if raw.min() >= 0.0 and raw.max() <= 1.0:
                probs = raw
            else:
                probs = 1.0 / (1.0 + np.exp(-raw))
            return [float(p) for p in probs]
        shifted = logits - logits.max(axis=1, keepdims=True)
        exp = np.exp(shifted)
        probs = exp / exp.sum(axis=1, keepdims=True)
        return [float(p) for p in probs[:, self.positive_index]]

    def predict_one(self, text: str) -> tuple[float, float]:
        """Returns (probability_malicious, latency_ms)."""
        t0 = time.perf_counter()
        prob = self.predict_proba([text])[0]
        return prob, round((time.perf_counter() - t0) * 1000, 3)

    def info(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "max_length": self.max_length,
            "inputs": sorted(self.input_names),
            "labels": self.id2label,
            "positive_label": str(self.id2label.get(self.positive_index, "MALICIOUS")),
        }
