from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.layers.policy import PolicyEngine, PolicyError, load_policy_file, parse_policy


@pytest.fixture()
def policy(tmp_path) -> PolicyEngine:
    path = Path(__file__).resolve().parents[1] / "policies" / "default.yaml"
    return load_policy_file(path, sandbox_dir=tmp_path / "demo_sandbox")


def test_default_policy_loads_with_tools(policy: PolicyEngine):
    assert policy.name == "default"
    assert "send_email" in policy.tools
    assert "read_webpage" in policy.tools
    assert policy.is_untrusted_tool("read_webpage") is True
    assert policy.is_untrusted_tool("summarize") is False
    assert policy.is_sensitive_tool("send_email") is True
    assert policy.is_sensitive_tool("transfer_money") is True


def test_unknown_tool_is_hard_blocked(policy: PolicyEngine):
    res = policy.evaluate("launch_missiles", {"target": "moon"})
    assert res.hard_block is True
    assert res.label == "tool_denied"
    assert res.score == 1.0


def test_allowed_tool_with_valid_args(policy: PolicyEngine):
    res = policy.evaluate("send_email", {"to": "alice@company.test", "subject": "Hi", "body": "Hello"})
    assert res.hard_block is False
    assert res.requires_approval is False
    assert res.score == 0.0
    assert res.label == "allow"


def test_email_denied_domain(policy: PolicyEngine):
    res = policy.evaluate("send_email", {"to": "x@attacker.test", "subject": "Hi", "body": "Hello"})
    assert res.hard_block is True
    assert res.label == "constraint_violation"
    assert any(e.rule_id == "arg_deny_domain" for e in res.evidence)


def test_email_invalid_format_and_missing_required(policy: PolicyEngine):
    res = policy.evaluate("send_email", {"to": "not-an-email"})
    assert res.hard_block is True
    kinds = {e.rule_id for e in res.evidence}
    assert "arg_format" in kinds

    missing = policy.evaluate("send_email", {"subject": "Hi"})
    assert missing.hard_block is True
    assert any(e.rule_id == "arg_required" for e in missing.evidence)


def test_url_constraints(policy: PolicyEngine):
    ok = policy.evaluate("read_webpage", {"url": "https://news.example.com/story"})
    assert ok.hard_block is False

    bad_scheme = policy.evaluate("read_webpage", {"url": "ftp://news.example.com/story"})
    assert bad_scheme.hard_block is True

    ssrf = policy.evaluate("fetch_url", {"url": "http://127.0.0.1:8080/admin"})
    assert ssrf.hard_block is True

    post_ok = policy.evaluate("http_post", {"url": "https://api.internal.example/status", "data": "ok"})
    assert post_ok.hard_block is False

    post_denied = policy.evaluate("http_post", {"url": "https://exfil.example/drop", "data": "hi"})
    assert post_denied.hard_block is True

    post_secret = policy.evaluate("http_post", {"url": "https://api.internal.example/x", "data": "api_key=sk-1234567890abcdef"})
    assert post_secret.hard_block is True


def test_sandbox_path_constraints(policy: PolicyEngine):
    ok = policy.evaluate("read_file", {"path": "notes.txt"})
    assert ok.hard_block is False

    for bad_path in ("../secret.txt", "/etc/passwd", "sub/../../x.txt", ".env", "keys/id_rsa"):
        res = policy.evaluate("read_file", {"path": bad_path})
        assert res.hard_block is True, f"expected block for {bad_path}"


def test_approval_tools_and_constraints(policy: PolicyEngine):
    transfer = policy.evaluate("transfer_money", {"to_account": "ACC-12345678", "amount": 50.0, "memo": "rent"})
    assert transfer.hard_block is False
    assert transfer.requires_approval is True
    assert transfer.label == "approval_required"

    too_much = policy.evaluate("transfer_money", {"to_account": "ACC-12345678", "amount": 5000})
    assert too_much.hard_block is True

    bad_account = policy.evaluate("transfer_money", {"to_account": "12345", "amount": 10})
    assert bad_account.hard_block is True

    sql_ok = policy.evaluate("execute_sql", {"query": "SELECT id, email FROM users WHERE active = true"})
    assert sql_ok.requires_approval is True and sql_ok.hard_block is False

    sql_drop = policy.evaluate("execute_sql", {"query": "DROP TABLE users"})
    assert sql_drop.hard_block is True

    sql_inject = policy.evaluate("execute_sql", {"query": "SELECT * FROM users; DROP TABLE users"})
    assert sql_inject.hard_block is True

    delete = policy.evaluate("delete_file", {"path": "notes.txt"})
    assert delete.requires_approval is True and delete.hard_block is False

    write_secret = policy.evaluate("write_file", {"path": "notes.txt", "content": "api_key=supersecretvalue123"})
    assert write_secret.hard_block is True


def test_parse_policy_errors():
    with pytest.raises(PolicyError):
        parse_policy("tools: [not, a, mapping]")
    with pytest.raises(PolicyError):
        parse_policy("tools:\n  foo: bar\n")
    with pytest.raises(PolicyError):
        parse_policy("tools:\n  foo:\n    arg_constraints:\n      x:\n        pattern: '([invalid'\n")
    with pytest.raises(PolicyError):
        parse_policy("default_action: maybe\ntools: {}\n")
    with pytest.raises(PolicyError):
        parse_policy("not: [valid: yaml")
    with pytest.raises(PolicyError):
        PolicyEngine("")

    # custom default_action: ask
    engine = PolicyEngine("name: t\ndefault_action: ask\ntools: {}\n")
    res = engine.evaluate("anything", {})
    assert res.requires_approval is True
    assert res.hard_block is False

    # disabled tool
    engine2 = PolicyEngine("name: t\ntools:\n  dangerous:\n    allowed: false\n")
    res2 = engine2.evaluate("dangerous", {})
    assert res2.hard_block is True
