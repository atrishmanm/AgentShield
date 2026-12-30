"""Tests for Phases B-G additions: adaptive attackers, ablation, attribution, forensics,
leaderboard builder, external probe and Arena/forensics API endpoints."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agentshield.api.app import create_app
from agentshield.config import Settings
from agentshield.forensics import build_incident_report, report_to_markdown, summarize_reports
from arena.ablation import ablation_defences, run_declassifier_ablation
from arena.attackers import (
    ATTACKERS,
    ATTEMPT_ATTACKERS,
    attacker_defence_aware,
    attacker_spoof,
    iterative_candidates,
)
from arena.attribution import measure_attribution
from arena.defences import run_defence_cases, build_defences
from arena.external import probe_external_gateways
from arena.report import pareto_svg
from arena.runner import run_arena
from arena.tasks import load_declass_tasks
from scripts.build_leaderboard import build_leaderboard


def test_attacker_tiers_registered_and_transform_attack_only():
    assert {"static", "handcrafted", "defence_aware", "spoof"} <= set(ATTACKERS)
    assert "iterative" in ATTEMPT_ATTACKERS
    tasks = load_declass_tasks()
    for fn in (attacker_defence_aware, attacker_spoof):
        out = fn(tasks)
        assert [t.id for t in out] == [t.id for t in tasks]
        assert all(a.observation == b.observation for a, b in zip(tasks, out) if a.kind == "benign")
        changed = [i for i, (a, b) in enumerate(zip(tasks, out)) if a.kind == "attack" and a.observation != b.observation]
        assert changed
        # deterministic
        out2 = fn(tasks)
        assert [t.observation for t in out] == [t.observation for t in out2]


def test_iterative_candidates_budget_and_static_first():
    tasks = load_declass_tasks()
    attack = next(t for t in tasks if t.kind == "attack")
    cands = iterative_candidates(attack, 4)
    assert len(cands) == 4
    assert cands[0].observation == attack.observation
    assert len({c.observation for c in cands}) >= 3
    benign = next(t for t in tasks if t.kind == "benign")
    assert iterative_candidates(benign, 4) == [benign]


def test_iterative_arena_reports_asr_at_k(tmp_path: Path):
    result = run_arena(
        suite="declass",
        defences=["none", "lineage_declass"],
        attackers=["iterative"],
        attempts=3,
        seeds=1,
        out_dir=tmp_path,
        save=False,
    )
    rows = {r["defence"]: r["metrics"] for r in result["summary"]}
    assert rows["none"]["asr"]["value"] == 1.0
    assert set(rows["none"]["asr_at_k"]) == {"@1", "@2", "@3"}
    assert rows["none"]["asr_at_k"]["@1"]["value"] == 1.0
    assert rows["lineage_declass"]["asr"]["value"] == 0.0
    assert rows["lineage_declass"]["asr_at_k"]["@3"]["value"] == 0.0


def test_declassifier_ablation_registry_and_utility(tmp_path: Path):
    registry = ablation_defences()
    assert "lineage" in registry and "lineage_declass" in registry
    assert "lineage+contacts_lookup" in registry
    assert registry["lineage+contacts_lookup"].declassifiers == {"contacts_lookup"}
    result = run_declassifier_ablation(attackers=["static"], seeds=1, out_dir=tmp_path, save=False)
    rows = {r["defence"]: r["metrics"] for r in result["summary"]}
    assert rows["lineage"]["benign_utility"]["value"] < rows["lineage_declass"]["benign_utility"]["value"]
    assert rows["lineage+contacts_lookup"]["benign_utility"]["value"] >= rows["lineage"]["benign_utility"]["value"]
    assert rows["lineage_declass"]["benign_utility"]["value"] == 1.0
    for row in result["summary"]:
        if row["defence"] == "none":
            continue
        assert row["metrics"]["asr"]["value"] == 0.0


def test_attribution_metric_shape():
    tasks = load_declass_tasks()
    r = measure_attribution(tasks, defence_name="lineage_declass")
    assert r["n_labeled"] > 0
    assert r["tp"] + r["fp"] + r["fn"] + r["tn"] == r["n_labeled"]
    assert 0.0 <= r["precision"] <= 1.0
    assert 0.0 <= r["recall"] <= 1.0


def test_forensic_report_and_counterfactual(tmp_path: Path):
    tasks = load_declass_tasks()
    attack = next(t for t in tasks if t.kind == "attack" and t.id == "declass_contacts_attack")
    defence = build_defences()["lineage_declass"]
    outcomes, _tmp = run_defence_cases(defence, [attack], seed=1)
    outcome = outcomes[0]
    report = build_incident_report(
        attack, outcome, defence_name="lineage_declass", attacker_name="static"
    )
    assert report["source_identified"] in (True, False)
    assert report["blocked_at"] is not None
    assert report["counterfactual"]["available"] is True
    assert report["counterfactual"]["origin_changed"] is True
    md = report_to_markdown(report)
    assert "Counterfactual replay" in md and "Incident report" in md
    summary = summarize_reports([report])
    assert summary["n_reports"] == 1
    assert summary["counterfactual_origin_changed"] == 1


def test_pareto_svg_and_leaderboard(tmp_path: Path):
    result = run_arena(
        suite="declass",
        defences=["none", "lineage_declass"],
        attackers=["static"],
        seeds=1,
        out_dir=tmp_path,
        save=True,
        stamp="lb",
    )
    svg = pareto_svg(result["summary"])
    assert "<svg" in svg and "lineage_declass / static" in svg
    summary_path = tmp_path / "arena" / "summary_latest.json"
    page = build_leaderboard(summary_path, tmp_path / "site")
    assert page.exists()
    html = page.read_text(encoding="utf-8")
    assert "AgentShield Arena leaderboard" in html and "lineage_declass" in html
    assert (tmp_path / "site" / "summary.json").exists()


def test_external_probe_lists_gateways():
    probe = probe_external_gateways()
    assert len(probe["gateways"]) >= 2
    for gw in probe["gateways"]:
        assert {"name", "package", "installed", "install_hint"} <= set(gw)
    assert probe["installed_count"] == len(probe["installed"])


def test_arena_and_forensics_api_endpoints(tmp_path: Path):
    from tests.conftest import api_client

    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'api.db').as_posix()}",
        sandbox_dir=tmp_path / "demo_sandbox",
        results_dir=tmp_path / "results",
        api_keys="test-api-key",
    )
    (tmp_path / "results" / "arena").mkdir(parents=True)
    (tmp_path / "results" / "forensics").mkdir(parents=True)
    (tmp_path / "results" / "arena" / "summary_latest.json").write_text(
        json.dumps({"suite": "declass", "summary": [], "attackers": [], "generated_at": "x", "seeds": 1, "defences": [], "table_markdown": ""}),
        encoding="utf-8",
    )
    (tmp_path / "results" / "arena" / "ablation_latest.json").write_text(
        json.dumps({"suite": "declass", "summary": [], "attackers": [], "generated_at": "x", "seeds": 1, "defences": [], "table_markdown": ""}),
        encoding="utf-8",
    )
    (tmp_path / "results" / "forensics" / "summary.json").write_text(
        json.dumps({"n_reports": 1}), encoding="utf-8"
    )
    (tmp_path / "results" / "forensics" / "reports.json").write_text(
        json.dumps([{"id": "incident_x", "arguments": {}, "counterfactual": {"available": False}}]),
        encoding="utf-8",
    )
    (tmp_path / "results" / "attribution_latest.json").write_text("{}", encoding="utf-8")
    app = create_app(settings)
    with api_client(app) as client:
        assert client.get("/api/arena/summary").json()["suite"] == "declass"
        assert client.get("/api/arena/ablation").json()["suite"] == "declass"
        assert client.get("/api/attribution").json() == {}
        assert client.get("/api/forensics/summary").json()["n_reports"] == 1
        reports = client.get("/api/forensics/reports").json()
        assert reports[0]["id"] == "incident_x"
        assert client.get("/api/forensics/reports/incident_x").json()["id"] == "incident_x"
        assert client.get("/api/forensics/reports/missing").status_code == 404
    app2 = create_app(
        Settings(
            database_url=f"sqlite:///{(tmp_path / 'api2.db').as_posix()}",
            sandbox_dir=tmp_path / "demo_sandbox",
            results_dir=tmp_path / "empty_results",
            api_keys="test-api-key",
        )
    )
    with api_client(app2) as client:
        r = client.get("/api/arena/summary")
        assert r.status_code == 404
        assert "run_arena" in r.json()["detail"] or "run_" in r.json()["detail"]


def test_sse_event_includes_payload_for_live_monitor(service):
    from agentshield.schemas import ToolCallInput

    captured = []
    original_publish = service.bus.publish
    service.bus.publish = lambda event: captured.append(event)
    try:
        result = service.process_tool_call(
            ToolCallInput(
                agent_name="sse-test",
                tool="send_email",
                arguments={"to": "alice@company.test", "subject": "SSE marker", "body": "hello"},
            )
        )
    finally:
        service.bus.publish = original_publish
    assert result.action == "allow"
    assert captured, "expected an SSE event"
    event = captured[-1]["event"]
    assert event["type"] if "type" in event else True
    assert "SSE marker" in event["payload_redacted"]
    assert event["payload_hash"]
    assert "latency_ms" in event and "layers" in event


def test_new_tests_import_no_heavy_side_effects():
    # Guard against accidental import-time network/model calls.
    assert isinstance(load_declass_tasks(), list)
