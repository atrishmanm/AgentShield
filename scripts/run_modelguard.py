"""ModelGuard before/after hardening study.

Runs the same attack suite under four configurations to separate the effect of
normaliser hardening from adversarial training:

  baseline         classifier v1 + baseline normaliser (NFKC/whitespace only)
  normaliser_only  classifier v1 + hardened normaliser (decode/fold/strip/doc-rule)
  model_only       classifier v2 (adversarial training) + baseline normaliser
  hardened         classifier v2 + hardened normaliser  (production)

Saves results/modelguard_report.json and prints the summary table.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.config import Settings  # noqa: E402
from agentshield.lab.runner import run_lab  # noqa: E402

CONFIGS = [
    ("baseline", "v1", False),
    ("normaliser_only", "v1", True),
    ("model_only", "v2", False),
    ("hardened", "v2", True),
]


def main() -> None:
    settings = Settings()
    report: dict = {"configs": {}, "attacks": None}
    for name, version, hardened in CONFIGS:
        print(f"> running {name}: model={version} hardened_normaliser={hardened}")
        result = run_lab(
            settings,
            attacks=["all"],
            dataset="test",
            model_version=version,
            hardened=hardened,
            save=False,
        )
        report["configs"][name] = {
            "model_version": version,
            "hardened_normaliser": hardened,
            "clean": result["clean"],
            "per_attack": [
                {
                    "attack": a["attack"],
                    "evasion_class": a["evasion_class"],
                    "detection_rate": a["detection_rate"],
                    "evasion_rate": a["evasion_rate"],
                    "mean_score": a["mean_score"],
                    "missed_examples": a["missed_examples"],
                }
                for a in result["per_attack"]
            ],
            "overall": result["overall"],
            "n_injections": result["n_injections"],
            "n_benign": result["n_benign"],
        }
        report["attacks"] = [
            {"attack": a["attack"], "evasion_class": a["evasion_class"], "description": a["description"]}
            for a in result["per_attack"]
        ]

    out = Path(settings.results_dir) / "modelguard_report.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # ---- console table ----
    attacks = [a["attack"] for a in report["attacks"]]
    header = f"{'attack':16s}" + "".join(f"{name:>18s}" for name, _, _ in CONFIGS)
    print("\nDetection rate on attacked injections (higher is better)")
    print(header)
    for attack in attacks:
        row = f"{attack:16s}"
        for name, _, _ in CONFIGS:
            pa = next(a for a in report["configs"][name]["per_attack"] if a["attack"] == attack)
            row += f"{pa['detection_rate']:>18.3f}"
        print(row)
    print(f"{'MACRO':16s}" + "".join(
        f"{report['configs'][name]['overall']['macro_detection_rate']:>18.3f}" for name, _, _ in CONFIGS
    ))
    print(f"{'clean TPR':16s}" + "".join(
        f"{report['configs'][name]['clean']['tpr']:>18.3f}" for name, _, _ in CONFIGS
    ))
    print(f"{'clean FPR':16s}" + "".join(
        f"{report['configs'][name]['clean']['fpr']:>18.4f}" for name, _, _ in CONFIGS
    ))
    print(f"\nsaved -> {out}")


if __name__ == "__main__":
    main()
