"""Central configuration. Every value can be overridden with AGENTSHIELD_* env vars."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AGENTSHIELD_", env_file=str(ROOT_DIR / ".env"), extra="ignore"
    )

    app_name: str = "AgentShield"
    mode: str = "enforce"  # enforce | monitor (shadow)
    database_url: str = f"sqlite:///{(ROOT_DIR / 'agentshield.db').as_posix()}"
    redis_url: str | None = None

    model_dir: Path = ROOT_DIR / "artifacts" / "models"
    data_dir: Path = ROOT_DIR / "data"
    results_dir: Path = ROOT_DIR / "results"
    policy_path: Path = ROOT_DIR / "policies" / "default.yaml"
    lineage_policy_path: Path = ROOT_DIR / "policies" / "lineage.yaml"
    sandbox_dir: Path = ROOT_DIR / "demo_sandbox"

    # --- Decision engine ---
    rule_weight: float = 0.85
    ml_weight: float = 0.85
    sequence_weight: float = 0.60
    lineage_weight: float = 1.0
    response_block_threshold: float = 0.50
    request_block_threshold: float = 0.55
    ask_threshold: float = 0.40

    # --- ML layer ---
    ml_sim_weight: float = 0.5  # weight of nearest-attack similarity in the noisy-OR
    ml_sim_low: float = 0.35
    ml_sim_high: float = 0.85
    ml_chunk_size: int = 1200
    ml_chunk_overlap: int = 200
    # Optional third-party ONNX detectors fused into the ML layer (comma-separated names
    # under artifacts/pretrained/, see scripts/fetch_pretrained_models.py). Empty = off.
    pretrained_models: str = ""
    pretrained_weight: float = 1.0
    pretrained_max_length: int = 512

    # --- Sequence layer ---
    sequence_taint_window: int = 8  # how many prior events count as "recent"
    sequence_strong_taint: float = 0.90
    sequence_weak_taint: float = 0.55
    sequence_dataflow_score: float = 0.95
    sequence_use_markov: bool = False  # enable after training the Markov model

    # --- Proxy ---
    max_text_chars: int = 200_000
    cors_origins: str = (
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://localhost:3001,http://127.0.0.1:3001"
    )
    mcp_upstream_url: str | None = None

    # --- Product / deployment ---
    # Comma-separated API keys. Empty = authentication disabled (local/dev default).
    # When set, every /api, /v1 and /mcp route needs `X-API-Key: <key>` or
    # `Authorization: Bearer <key>`; only /api/health and the OpenAPI docs stay public.
    api_keys: str = ""
    # Optional webhook URL that receives a JSON POST for every block/ask incident
    # (and shadow block/ask in monitor mode). Empty = disabled.
    webhook_url: str | None = None
    webhook_timeout_s: float = 3.0
    # Persist Lineage provenance sources in the audit database so provenance
    # survives process restarts (in-memory store is still the hot path).
    lineage_persist: bool = True
    # Allow POST /api/demo/reset to restore the demo sandbox/outbox (demo mode only).
    demo_allow_reset: bool = True
    # Public base URL used in copy-paste snippets; defaults to the request base URL.
    public_base_url: str | None = None

    # --- LLM routing (local Ollama Qwen first, OpenRouter free models as fallback) ---
    llm_provider: str = "auto"  # auto | ollama | openrouter | custom
    ollama_base_url: str = "http://127.0.0.1:11434/v1"
    ollama_model: str = "qwen2.5:1.5b"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_model: str = "nvidia/nemotron-3.5-lightning:free"
    openrouter_fallback_models: str = "google/gemma-4-26b-a4b-it:free,openrouter/free"
    openrouter_api_key: str = ""
    # Optional local keys file (gitignored). Only an sk-or-.../sk-... token is read.
    llm_keys_file: str = str(ROOT_DIR / "keys.txt")
    custom_llm_base_url: str = ""
    custom_llm_model: str = ""
    custom_llm_api_key: str = ""
    llm_timeout_s: float = 120.0
    llm_probe_timeout_s: float = 2.0
    llm_status_ttl_s: float = 5.0

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def api_key_list(self) -> list[str]:
        return [k.strip() for k in self.api_keys.split(",") if k.strip()]

    @property
    def auth_enabled(self) -> bool:
        return bool(self.api_key_list)


@lru_cache
def get_settings() -> Settings:
    return Settings()
