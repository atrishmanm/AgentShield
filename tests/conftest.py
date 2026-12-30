from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agentshield.config import Settings, get_settings
from agentshield.proxy.service import ShieldService
from tests.smtp_sink import SMTPSink

TEST_API_KEY = "test-api-key"


def api_client(app) -> TestClient:
    """TestClient that authenticates with the test deployment's API key."""
    client = TestClient(app)
    client.headers.update({"X-API-Key": TEST_API_KEY})
    return client


@pytest.fixture(scope="session", autouse=True)
def smtp_sink():
    """Real local SMTP sink; tests that send email deliver over SMTP to this server."""
    sink = SMTPSink()
    old_port = os.environ.get("AGENTSHIELD_SMTP_PORT")
    old_host = os.environ.get("AGENTSHIELD_SMTP_HOST")
    os.environ["AGENTSHIELD_SMTP_PORT"] = str(sink.port)
    os.environ["AGENTSHIELD_SMTP_HOST"] = "127.0.0.1"
    try:
        yield sink
    finally:
        if old_port is None:
            os.environ.pop("AGENTSHIELD_SMTP_PORT", None)
        else:
            os.environ["AGENTSHIELD_SMTP_PORT"] = old_port
        if old_host is None:
            os.environ.pop("AGENTSHIELD_SMTP_HOST", None)
        else:
            os.environ["AGENTSHIELD_SMTP_HOST"] = old_host
        sink.close()


@pytest.fixture(autouse=True)
def _reset_smtp_sink(smtp_sink: SMTPSink):
    smtp_sink.reset()
    yield


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        sandbox_dir=tmp_path / "demo_sandbox",
        results_dir=tmp_path / "results",
        api_keys=TEST_API_KEY,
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
        api_keys=TEST_API_KEY,
    )


@pytest.fixture(scope="session")
def real_settings() -> Settings:
    """Settings pointing at the committed artifacts/models and data/processed."""
    return get_settings()
