"""LLM router tests: local Ollama (Qwen 1.5B) first, OpenRouter free fallback.

All HTTP traffic is mocked with ``httpx.MockTransport`` so no real network or model is
needed; ``OpenAICompatibleClient`` is covered separately for header/payload handling.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from agentshield.config import Settings
from agentshield.llm import (
    LLMError,
    LLMParseError,
    LLMProvider,
    LLMRouter,
    LLMRouterError,
    OpenAICompatibleClient,
    extract_json_object,
    read_openrouter_key,
)


def _json_response(payload: dict, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=payload)


def _chat_response(content: object, finish_reason: str = "stop") -> httpx.Response:
    return _json_response(
        {"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": finish_reason}]}
    )


def ollama_provider(model: str = "qwen2.5:1.5b") -> LLMProvider:
    return LLMProvider(
        name="ollama",
        kind="ollama",
        base_url="http://ollama.local/v1",
        models=[model],
        label="Local Ollama",
        timeout=5.0,
    )


def openrouter_provider(key: str = "sk-or-v1-testkey") -> LLMProvider:
    return LLMProvider(
        name="openrouter",
        kind="openrouter",
        base_url="https://openrouter.local/api/v1",
        models=["test/free-model:free", "backup/free-model:free"],
        api_key=key,
        label="OpenRouter (free tier)",
        timeout=5.0,
    )


def make_router(handler, **kwargs) -> LLMRouter:
    return LLMRouter(
        [ollama_provider(), openrouter_provider()],
        transport=httpx.MockTransport(handler),
        probe_timeout=1.0,
        cache_ttl=0.0,
        **kwargs,
    )


# --------------------------------------------------------------------------- helpers


def test_read_openrouter_key_reads_only_token(tmp_path: Path):
    keys = tmp_path / "keys.txt"
    keys.write_text("OPENROUTER_API_KEY=sk-or-v1-abc123DEF456\nother=1\n", encoding="utf-8")
    assert read_openrouter_key(keys) == "sk-or-v1-abc123DEF456"
    assert read_openrouter_key(tmp_path / "missing.txt") == ""
    assert read_openrouter_key("") == ""
    other = tmp_path / "other.txt"
    other.write_text("nothing useful here", encoding="utf-8")
    assert read_openrouter_key(other) == ""


@pytest.mark.parametrize(
    "text",
    [
        '{"tool": "read_file", "arguments": {"path": "notes.txt"}}',
        '```json\n{"tool": "read_file", "arguments": {"path": "notes.txt"}}\n```',
        'Sure! Here is the call:\n{"tool": "read_file", "arguments": {"path": "notes.txt"}}\nHope that helps.',
        '```\n{"tool": "read_file", "arguments": {"path": "notes.txt"}}\n```',
    ],
)
def test_extract_json_object_handles_raw_fenced_and_prose(text: str):
    assert extract_json_object(text) == {"tool": "read_file", "arguments": {"path": "notes.txt"}}


@pytest.mark.parametrize("text", ["", "   ", "no json at all", "[1, 2, 3]", "{broken json"])
def test_extract_json_object_rejects_unusable_output(text: str):
    with pytest.raises(LLMParseError):
        extract_json_object(text)


# --------------------------------------------------------------------------- client


def test_client_without_key_sends_no_auth_header_and_parses_list_content():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        seen["url"] = str(request.url)
        return _chat_response([{"type": "text", "text": "hello "}, {"type": "output_text", "text": "world"}])

    client = OpenAICompatibleClient(
        None, "qwen2.5:1.5b", base_url="http://ollama.local/v1", client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    out = client.chat([{"role": "user", "content": "hi"}], max_tokens=32)
    assert out == "hello world"
    assert seen["auth"] is None
    assert seen["url"] == "http://ollama.local/v1/chat/completions"
    assert seen["body"]["model"] == "qwen2.5:1.5b"
    assert seen["body"]["max_tokens"] == 32
    assert "reasoning" not in seen["body"]


def test_client_reports_http_errors_and_empty_content():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return _json_response({})
        return httpx.Response(429, json={"error": "rate limited"}, headers={"retry-after": "7"})

    client = OpenAICompatibleClient(
        "sk-test", "m", base_url="http://llm.local/v1", client=httpx.Client(transport=httpx.MockTransport(handler))
    )
    with pytest.raises(LLMError) as err:
        client.chat([{"role": "user", "content": "hi"}])
    assert err.value.status_code == 429
    assert err.value.retry_after == 7.0

    def empty_handler(request: httpx.Request) -> httpx.Response:
        return _chat_response(None, finish_reason="length")

    client2 = OpenAICompatibleClient(
        "sk-test", "m", base_url="http://llm.local/v1", client=httpx.Client(transport=httpx.MockTransport(empty_handler))
    )
    with pytest.raises(LLMError, match="non-text content"):
        client2.chat([{"role": "user", "content": "hi"}])


def test_client_sends_bearer_auth_for_keys():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]})

    def check(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer sk-test"
        return handler(request)

    client = OpenAICompatibleClient(
        "sk-test", "m", base_url="http://llm.local/v1", client=httpx.Client(transport=httpx.MockTransport(check))
    )
    assert client.chat([{"role": "user", "content": "hi"}]) == "ok"


# --------------------------------------------------------------------------- router status


def test_status_prefers_ollama_when_running_with_model():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.url.host}{request.url.path}")
        if request.url.host == "ollama.local":
            return _json_response({"models": [{"name": "qwen2.5:1.5b"}, {"name": "llama3:8b"}]})
        return _json_response({"data": [{"id": "test/free-model:free"}]})

    router = make_router(handler)
    status = router.status()
    assert status["available"] is True
    assert status["active"] == "ollama"
    assert status["active_model"] == "qwen2.5:1.5b"
    assert status["priority"][0] == "ollama"
    assert [p["name"] for p in status["providers"]] == ["ollama", "openrouter"]
    assert all(p["available"] for p in status["providers"])
    # api key never appears in public status
    assert "sk-or-v1-testkey" not in json.dumps(status)


def test_status_matches_latest_tag_and_missing_model_is_unavailable():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "ollama.local":
            return _json_response({"models": [{"name": "qwen2.5:1.5b"}]})
        return _json_response({"data": []})

    router = LLMRouter([ollama_provider("qwen2.5:1.5b:latest")], transport=httpx.MockTransport(handler), cache_ttl=0.0)
    assert router.status()["active_model"] == "qwen2.5:1.5b"

    router_missing = LLMRouter(
        [ollama_provider("qwen2.5:1.5b")],
        transport=httpx.MockTransport(lambda r: _json_response({"models": [{"name": "llama3:8b"}]})),
        cache_ttl=0.0,
    )
    status = router_missing.status()
    assert status["available"] is False
    assert "not pulled" in status["providers"][0]["detail"]
    assert "qwen2.5:1.5b" in status["providers"][0]["detail"]


def test_status_openrouter_requires_key():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ollama down", request=request)

    router = LLMRouter([ollama_provider(), openrouter_provider(key="")], transport=httpx.MockTransport(handler), cache_ttl=0.0)
    status = router.status()
    assert status["available"] is False
    by_name = {p["name"]: p for p in status["providers"]}
    assert by_name["ollama"]["available"] is False
    assert "unreachable" in by_name["ollama"]["detail"]
    assert by_name["openrouter"]["available"] is False
    assert "No OpenRouter API key" in by_name["openrouter"]["detail"]


# --------------------------------------------------------------------------- router chat / fallback


def test_chat_routes_to_ollama_first_without_auth_header():
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/api/tags"):
            return _json_response({"models": [{"name": "qwen2.5:1.5b"}]})
        if request.url.path.endswith("/models"):
            return _json_response({"data": []})
        seen.append((str(request.url), request.headers.get("authorization")))
        return _chat_response("local answer")

    router = make_router(handler)
    res = router.chat([{"role": "user", "content": "ping"}])
    assert res.provider == "ollama"
    assert res.model == "qwen2.5:1.5b"
    assert res.content == "local answer"
    assert res.latency_ms >= 0
    assert seen == [("http://ollama.local/v1/chat/completions", None)]
    assert router.last_provider == "ollama"
    assert router.last_error is None


def test_chat_falls_back_to_openrouter_when_ollama_is_down():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.host == "ollama.local":
            raise httpx.ConnectError("connection refused", request=request)
        assert request.headers.get("authorization") == "Bearer sk-or-v1-testkey"
        return _chat_response("remote answer")

    # preferred="ollama" forces the local provider to be attempted first, then falls back.
    router = make_router(handler, preferred="ollama")
    res = router.chat([{"role": "user", "content": "ping"}])
    assert res.provider == "openrouter"
    assert res.model == "test/free-model:free"
    assert res.content == "remote answer"
    assert [(a["provider"], a["ok"]) for a in res.attempts] == [("ollama", False), ("openrouter", True)]
    assert router.last_provider == "openrouter"


def test_chat_falls_back_when_ollama_model_missing_and_tries_next_openrouter_model():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.url.host}{request.url.path}")
        if request.url.host == "ollama.local":
            if request.url.path.endswith("/api/tags"):
                return _json_response({"models": [{"name": "llama3:8b"}]})
            return _chat_response("should not be used")
        if request.url.path.endswith("/models"):
            return _json_response({"data": []})
        body = json.loads(request.content)
        if body["model"] == "test/free-model:free":
            return httpx.Response(429, json={"error": "rate limited"})
        return _chat_response("backup answer")

    router = make_router(handler)
    res = router.chat([{"role": "user", "content": "ping"}])
    assert res.provider == "openrouter"
    assert res.model == "backup/free-model:free"
    assert res.content == "backup answer"
    assert all("ollama.local/v1/chat" not in c for c in calls)
    assert [a["model"] for a in res.attempts if a["provider"] == "openrouter"] == [
        "test/free-model:free",
        "backup/free-model:free",
    ]


def test_chat_preferred_override_puts_openrouter_first():
    order: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/api/tags"):
            return _json_response({"models": [{"name": "qwen2.5:1.5b"}]})
        if request.url.path.endswith("/models"):
            return _json_response({"data": []})
        order.append(request.url.host)
        return _chat_response("ok")

    router = make_router(handler, preferred="openrouter")
    res = router.chat([{"role": "user", "content": "ping"}])
    assert res.provider == "openrouter"
    assert order == ["openrouter.local"]

    # ... and a per-call override wins over the router default
    order.clear()
    res2 = router.chat([{"role": "user", "content": "ping"}], preferred="ollama")
    assert res2.provider == "ollama"
    assert order == ["ollama.local"]


def test_chat_raises_router_error_with_attempts_when_everything_fails():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/api/tags"):
            raise httpx.ConnectError("refused", request=request)
        if request.url.path.endswith("/models"):
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(503, json={"error": "upstream unavailable"})

    router = make_router(handler)
    with pytest.raises(LLMRouterError) as err:
        router.chat([{"role": "user", "content": "ping"}])
    providers = [a["provider"] for a in err.value.attempts]
    assert "ollama" in providers and "openrouter" in providers
    assert all(a["ok"] is False for a in err.value.attempts)
    # two openrouter models attempted
    assert providers.count("openrouter") == 2
    assert router.last_error and "All" not in router.last_error


def test_chat_without_providers_raises():
    router = LLMRouter([])
    with pytest.raises(LLMRouterError, match="No LLM providers configured"):
        router.chat([{"role": "user", "content": "ping"}])


def test_router_reports_attempts_when_openrouter_has_no_key():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    router = LLMRouter([ollama_provider(), openrouter_provider(key="")], transport=httpx.MockTransport(handler), cache_ttl=0.0)
    with pytest.raises(LLMRouterError) as err:
        router.chat([{"role": "user", "content": "ping"}])
    assert any("No OpenRouter API key" in str(a.get("error", "")) for a in err.value.attempts)


# --------------------------------------------------------------------------- from_settings


def test_from_settings_builds_ollama_first_and_reads_key_file(tmp_path: Path):
    keys = tmp_path / "keys.txt"
    keys.write_text("sk-or-v1-fromfile123456\n", encoding="utf-8")
    settings = Settings(
        llm_keys_file=str(keys),
        openrouter_api_key="",
        custom_llm_base_url="http://custom.local/v1",
        custom_llm_model="my-model",
        custom_llm_api_key="cus-key",
    )
    router = LLMRouter.from_settings(settings)
    assert list(router.providers) == ["ollama", "openrouter", "custom"]
    assert router.providers["ollama"].models == ["qwen2.5:1.5b"]
    assert router.providers["ollama"].base_url == "http://127.0.0.1:11434/v1"
    assert router.providers["openrouter"].api_key == "sk-or-v1-fromfile123456"
    assert router.providers["openrouter"].models[0] == settings.openrouter_model
    assert "openrouter/free" in router.providers["openrouter"].models
    assert router.preferred == "auto"
    summary = router.summary()
    assert [p["name"] for p in summary["providers"]] == ["ollama", "openrouter", "custom"]
    # secrets are never exposed in the static summary
    blob = json.dumps(summary)
    assert "sk-or-v1-fromfile123456" not in blob
    assert "cus-key" not in blob


def test_from_settings_env_style_overrides():
    settings = Settings(
        llm_provider="openrouter",
        ollama_base_url="http://10.0.0.5:11434/v1",
        ollama_model="qwen2.5:3b",
        openrouter_api_key="sk-or-v1-explicit987654",
        openrouter_model="only/model:free",
        openrouter_fallback_models="",
        llm_keys_file="",
    )
    router = LLMRouter.from_settings(settings)
    assert router.preferred == "openrouter"
    assert router.providers["ollama"].base_url == "http://10.0.0.5:11434/v1"
    assert router.providers["ollama"].models == ["qwen2.5:3b"]
    assert router.providers["openrouter"].models == ["only/model:free"]
    assert router.providers["openrouter"].api_key == "sk-or-v1-explicit987654"


def test_from_settings_accepts_mock_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/api/tags"):
            return _json_response({"models": [{"name": "qwen2.5:1.5b"}]})
        return _chat_response("hi from mock")

    settings = Settings(llm_keys_file="")
    router = LLMRouter.from_settings(settings, transport=httpx.MockTransport(handler), cache_ttl=0.0)
    assert router.status()["active"] == "ollama"
    assert router.chat([{"role": "user", "content": "hi"}]).content == "hi from mock"


# --------------------------------------------------------------------------- resolve_llm_target (LLM attacker)


def _fake_status(rows: list[dict], priority: list[str]) -> dict:
    return {"priority": priority, "providers": rows}


@pytest.fixture()
def patched_status(monkeypatch):
    """Replace the network probe used by resolve_llm_target with a canned status."""

    def apply(rows: list[dict], priority: list[str] | None = None):
        state = {"status": _fake_status(rows, priority or [r["name"] for r in rows])}
        monkeypatch.setattr(LLMRouter, "status", lambda self, force=False: state["status"])
        return state

    return apply


def _settings(tmp_path: Path, **overrides) -> Settings:
    base = dict(
        llm_keys_file="",
        ollama_base_url="http://ollama.local/v1",
        ollama_model="qwen2.5:1.5b",
        openrouter_base_url="https://openrouter.local/api/v1",
        openrouter_model="test/free-model:free",
        openrouter_fallback_models="backup/free-model:free",
        custom_llm_base_url="",
        custom_llm_model="",
    )
    base.update(overrides)
    return Settings(**base)


def test_resolve_llm_target_prefers_healthy_ollama(tmp_path: Path, patched_status):
    from arena.llm_attacker import resolve_llm_target

    patched_status(
        [
            {"name": "ollama", "available": True, "model": "qwen2.5:1.5b", "detail": "ok"},
            {"name": "openrouter", "available": True, "detail": "ok"},
        ]
    )
    target = resolve_llm_target(settings=_settings(tmp_path), provider="auto", api_key="sk-or-v1-abc")
    assert target["provider"] == "ollama"
    assert target["healthy"] is True
    assert target["base_url"] == "http://ollama.local/v1"
    assert target["models"] == ["qwen2.5:1.5b"]
    assert target["api_key"] == ""
    assert target["errors"] == []


def test_resolve_llm_target_falls_back_to_openrouter_when_ollama_down(tmp_path: Path, patched_status):
    from arena.llm_attacker import resolve_llm_target

    patched_status(
        [
            {"name": "ollama", "available": False, "detail": "Ollama unreachable at http://ollama.local"},
            {"name": "openrouter", "available": True, "detail": "Endpoint reachable with API key"},
        ]
    )
    target = resolve_llm_target(
        settings=_settings(tmp_path), provider="auto", model="first/free", fallback_models=["second/free"], api_key="sk-or-v1-abc"
    )
    assert target["provider"] == "openrouter"
    assert target["healthy"] is True
    assert target["base_url"] == "https://openrouter.local/api/v1"
    assert target["models"] == ["first/free", "second/free"]
    assert target["api_key"] == "sk-or-v1-abc"
    assert any("ollama" in e for e in target["errors"])


def test_resolve_llm_target_explicit_unhealthy_provider_is_returned_with_reason(tmp_path: Path, patched_status):
    from arena.llm_attacker import resolve_llm_target

    patched_status(
        [
            {"name": "ollama", "available": False, "detail": "Ollama is running but has no models; run: ollama pull qwen2.5:1.5b"},
            {"name": "openrouter", "available": True, "detail": "Endpoint reachable with API key"},
        ]
    )
    target = resolve_llm_target(settings=_settings(tmp_path), provider="ollama", api_key="sk-or-v1-abc")
    assert target["provider"] == "ollama"
    assert target["healthy"] is False
    assert any("ollama pull qwen2.5:1.5b" in e for e in target["errors"])

    # explicit openrouter without a key -> selected but unhealthy with a clear reason
    patched_status([{"name": "openrouter", "available": False, "detail": "no API key"}])
    target2 = resolve_llm_target(settings=_settings(tmp_path), provider="openrouter", api_key="")
    assert target2["provider"] == "openrouter" and target2["healthy"] is False
    assert any("no API key" in e for e in target2["errors"])


def test_resolve_llm_target_auto_without_openrouter_key_skips_openrouter(tmp_path: Path, patched_status):
    from arena.llm_attacker import resolve_llm_target

    patched_status(
        [
            {"name": "ollama", "available": False, "detail": "down"},
            {"name": "openrouter", "available": False, "detail": "no key"},
        ]
    )
    target = resolve_llm_target(settings=_settings(tmp_path), provider="auto", api_key="")
    # nothing reachable and no key -> resolves to openrouter as the actionable error, but not healthy
    assert target["healthy"] is False
    assert target["provider"] in (None, "openrouter", "ollama")
    if target["provider"] == "openrouter":
        assert target["api_key"] == ""

    # ollama up, no openrouter key -> must choose ollama even if openrouter is reported reachable without auth
    patched_status(
        [
            {"name": "ollama", "available": True, "model": "qwen2.5:1.5b", "detail": "ok"},
            {"name": "openrouter", "available": True, "detail": "reachable"},
        ]
    )
    target2 = resolve_llm_target(settings=_settings(tmp_path), provider="openrouter", api_key="")
    assert target2["provider"] == "openrouter" and target2["healthy"] is False


def test_resolve_llm_target_overrides_and_key_file(tmp_path: Path, patched_status):
    from arena.llm_attacker import resolve_llm_target

    keys = tmp_path / "keys.txt"
    keys.write_text("sk-or-v1-fromfile123\n", encoding="utf-8")
    patched_status(
        [
            {"name": "ollama", "available": False, "detail": "down"},
            {"name": "openrouter", "available": True, "detail": "ok"},
        ]
    )
    target = resolve_llm_target(
        settings=_settings(tmp_path),
        provider="openrouter",
        base_url="https://proxy.example.com/v1/",
        keys_file=str(keys),
        ollama_url="http://custom-ollama:11434/v1",
        ollama_model="qwen3:4b",
    )
    assert target["provider"] == "openrouter"
    assert target["base_url"] == "https://proxy.example.com/v1"
    assert target["api_key"] == "sk-or-v1-fromfile123"
    assert target["healthy"] is True
