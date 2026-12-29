"""Optional MLflow tracking. Falls back silently when MLflow is not installed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agentshield.config import ROOT_DIR


def track_lab_run(params: dict[str, Any], metrics: dict[str, Any]) -> bool:
    try:
        import mlflow  # type: ignore
    except Exception:
        return False
    try:
        mlflow.set_tracking_uri((Path(ROOT_DIR) / "artifacts" / "mlruns").as_uri())
        mlflow.set_experiment("modelguard")
        with mlflow.start_run():
            for k, v in params.items():
                mlflow.log_param(k, v)
            for k, v in metrics.items():
                if isinstance(v, (int, float)):
                    mlflow.log_metric(k, float(v))
        return True
    except Exception:  # pragma: no cover
        return False
