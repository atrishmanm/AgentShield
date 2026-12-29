"""Probe external gateway packages (Phase B) and save results/external_probe.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from arena.external import run_probe_to_file  # noqa: E402


def main() -> int:
    result = run_probe_to_file(ROOT / "results" / "external_probe.json")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
