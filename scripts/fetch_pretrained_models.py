"""Download public pretrained prompt-injection detectors (ONNX) for local evaluation.

These are *third-party* models used as baselines / ensemble members; they are not
redistributed with AgentShield. Files go to artifacts/pretrained/<name>/ (gitignored).

Sources (all public, no HF token required at time of writing):
  prompt-guard-2-22m        gravitee-io/Llama-Prompt-Guard-2-22M-onnx   (quantized, ~72 MB)
  prompt-guard-2-86m        gravitee-io/Llama-Prompt-Guard-2-86M-onnx   (quantized, ~281 MB)
  protectai-deberta-base-v2 DaveyD347/deberta-v3-base-prompt-injection-v2-onnx-int8 (~244 MB)
  wolf-defender-small-x86   patronus-studio/wolf-defender-prompt-injection-small (onnx/onnx_mixed_x86, ~241 MB)
                            Official x86 export. The third-party dynamic-int8 export
                            (mhingston/wolf-defender-prompt-injection-small-onnx) was
                            removed: on CPUs without VNNI it returned all-positive scores
                            (FPR 1.0). See docs/decisions/008-product-hardening.md.

Usage:
  python scripts/fetch_pretrained_models.py                  # all except 86M
  python scripts/fetch_pretrained_models.py --include-86m
  python scripts/fetch_pretrained_models.py --only prompt-guard-2-22m
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "artifacts" / "pretrained"

# name -> (repo, files[(remote_path, local_name)], architecture, max_length, notes)
MODELS: dict[str, dict] = {
    "prompt-guard-2-22m": {
        "repo": "gravitee-io/Llama-Prompt-Guard-2-22M-onnx",
        "files": [
            ("model.quant.onnx", "model.onnx"),
            ("tokenizer.json", "tokenizer.json"),
            ("config.json", "config.json"),
        ],
        "max_length": 512,
        "license": "Llama 4 Community License (derived from meta-llama/Llama-Prompt-Guard-2-22M)",
    },
    "prompt-guard-2-86m": {
        "repo": "gravitee-io/Llama-Prompt-Guard-2-86M-onnx",
        "files": [
            ("model.quant.onnx", "model.onnx"),
            ("tokenizer.json", "tokenizer.json"),
            ("config.json", "config.json"),
        ],
        "max_length": 512,
        "license": "Llama 4 Community License (derived from meta-llama/Llama-Prompt-Guard-2-86M)",
    },
    "protectai-deberta-base-v2": {
        "repo": "DaveyD347/deberta-v3-base-prompt-injection-v2-onnx-int8",
        "files": [
            ("onnx/model_quantized.onnx", "model.onnx"),
            ("tokenizer.json", "tokenizer.json"),
            ("config.json", "config.json"),
        ],
        "max_length": 512,
        "license": "Apache-2.0 (int8 ONNX conversion of protectai/deberta-v3-base-prompt-injection-v2)",
    },
    "wolf-defender-small-x86": {
        "repo": "patronus-studio/wolf-defender-prompt-injection-small",
        "files": [
            ("onnx/onnx_mixed_x86/model_mixed.onnx", "model.onnx"),
            ("tokenizer.json", "tokenizer.json"),
            ("config.json", "config.json"),
        ],
        "max_length": 512,
        "license": "Apache-2.0 (official x86 ONNX export in patronus-studio/wolf-defender-prompt-injection-small)",
    },
}


def download(name: str, spec: dict, force: bool = False) -> None:
    from huggingface_hub import hf_hub_download

    out_dir = DEST / name
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "manifest.json"
    if manifest_path.exists() and not force:
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        if all((out_dir / f[1]).exists() for f in spec["files"]):
            print(f"= {name}: already present ({existing.get('size_mb')} MB), skipping", flush=True)
            return
    total = 0
    for remote, local in spec["files"]:
        print(f"> {name}: {spec['repo']}/{remote} -> {(out_dir / local).relative_to(ROOT)}", flush=True)
        fetched = hf_hub_download(
            repo_id=spec["repo"],
            filename=remote,
            local_dir=str(DEST / "_hf_cache" / name),
        )
        target = out_dir / local
        src = Path(fetched)
        if target.exists() and not force:
            target.unlink()
        # move (not copy) so we do not keep two copies of large weights on disk
        import shutil

        if src.resolve() != target.resolve():
            shutil.move(str(src), str(target))
        total += target.stat().st_size
    manifest = {
        "name": name,
        "repo": spec["repo"],
        "license": spec["license"],
        "max_length": spec["max_length"],
        "size_mb": round(total / 1e6, 1),
        "files": [f[1] for f in spec["files"]],
        "usage": "python scripts/evaluate_pretrained.py --models " + name,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"  done: {manifest['size_mb']} MB -> {out_dir.relative_to(ROOT)}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--include-86m", action="store_true")
    parser.add_argument("--only", default=None, help="comma-separated model names")
    args = parser.parse_args()

    names = list(MODELS)
    if not args.include_86m:
        names = [n for n in names if n != "prompt-guard-2-86m"]
    if args.only:
        names = [n.strip() for n in args.only.split(",") if n.strip()]
        unknown = [n for n in names if n not in MODELS]
        if unknown:
            print(f"Unknown model(s): {', '.join(unknown)}. Available: {', '.join(MODELS)}")
            return 2
    for name in names:
        download(name, MODELS[name], force=args.force)
    return 0


if __name__ == "__main__":
    sys.exit(main())
