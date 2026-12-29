FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install runtime dependencies first for better layer caching.
COPY pyproject.toml README.md ./
COPY agentshield ./agentshield
COPY arena ./arena
COPY scripts ./scripts
COPY policies ./policies
COPY data/benchmark ./data/benchmark
COPY data/processed ./data/processed
COPY data/raw/eval_suite ./data/raw/eval_suite
COPY artifacts/models ./artifacts/models
COPY results ./results
COPY leaderboard ./leaderboard

RUN pip install --no-cache-dir -e .

EXPOSE 8000

# Default: API server. `docker compose` adds the dashboard and a one-shot arena job.
# To run the Arena experiment instead:
#   docker run --rm agentshield python scripts/run_arena.py --suite local --defence all \
#     --attacker static,handcrafted,iterative,defence_aware,spoof --attempts 10 --seeds 1
CMD ["uvicorn", "agentshield.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
