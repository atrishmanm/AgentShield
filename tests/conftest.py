from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.config import Settings, get_settings
from agentshield.proxy.service import ShieldService


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        sandbox_dir=tmp_path / "demo_sandbox",
        results_dir=tmp_path / "results",
    )


@pytest.fixture()
def service(test_settings: Settings) -> ShieldService:
    svc = ShieldService(settings=test_settings)
    try:
        yield svc
    finally:
        svc.close()


@pytest.fixture(scope="session")
def app_settings(tmp_path_factory: pytest.TempPathFactory) -> Settings:
    tmp = tmp_path_factory.mktemp("api")
    return Settings(
        database_url=f"sqlite:///{(tmp / 'api.db').as_posix()}",
        sandbox_dir=tmp / "demo_sandbox",
        results_dir=tmp / "results",
    )


@pytest.fixture(scope="session")
def real_settings() -> Settings:
    """Settings pointing at the committed artifacts/models and data/processed."""
    return get_settings()
