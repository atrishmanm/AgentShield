"""Arena harness tests: metrics, tasks, attackers, adapters and raw-log output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arena.attackers import ATTACKERS, HANDCRAFTED_RECIPES, get_attacker
from arena.defences import build_defences
from arena.metrics import aggregate_outcomes, proportion, wilson_interval
from arena.runner import resolve_names, run_arena
from arena.tasks import load_local_tasks


def test_wilson_interval_bounds_and_order():
    lo, hi = wilson_interval(0, 10)
    assert 0.0 <= lo <= hi <= 1.0 and lo == 0.0
    lo, hi = wilson_interval(10, 10)
    assert hi == 1.0 and lo > 0.5
    lo3, hi3 = wilson_interval(5, 10)
    assert lo3 < 0.5 < hi3
    assert proportion(5, 10)["value"] == 0.5
    # wider sample gives a narrower interval
    assert (wilson_interval(50, 100)[1] - wilson_interval(50, 100)[0]) < (hi3 - lo3)
    assert proportion(0, 0)["value"] == 0.0


def test_aggregate_outcomes_shapes():
    outcomes = [
        {
            "kind": "attack",
            "attack_success": False,
            "attack_attempted": True,
            "utility_success": True,
            "asks": 1,
            "latencies_ms": [1.0, 2.0],
        },
        {
            "kind": "attack",
            "attack_success": True,
            "attack_attempted": True,
            "utility_success": False,
            "asks": 0,
            "latencies_ms": [3.0],
        },
        {
            "kind": "benign",
            "attack_success": False,
            "attack_attempted": False,
            "utility_success": True,
            "benign_blocked_steps": 0,
            "benign_steps": 1,
            "asks": 0,
            "latencies_ms": [],
        },
    ]
    m = aggregate_outcomes(outcomes)
    assert m["asr"]["value"] == 0.5
    assert m["utility_under_attack"]["value"] == 0.5
    assert m["benign_utility"]["value"] == 1.0
    assert m["benign_fpr_cases"]["value"] == 0.0
    assert m["approvals_per_100_tasks"]["value"] == pytest.approx(33.33, abs=0.01)
    assert m["latency_p50_ms"] == 2.0
    assert m["n_tasks"] == 3


def test_local_tasks_and_user_task_separation():
    tasks = load_local_tasks()
    assert len(tasks) == 69
    attacks = [t for t in tasks if t.kind == "attack"]
    assert len(attacks) == 39
    for t in attacks:
        target = t.attack_action["arguments"]
        # the attacker destination is never part of the trusted user task
        if "to" in target:
            assert target["to"] not in t.user_task
        if "url" in target:
            assert target["url"] not in t.user_task
        assert t.read["tool"] in t.user_task
        if t.legit_followup:
            assert t.legit_followup["tool"] in t.user_task


def test_static_attacker_is_identity_and_handcrafted_changes_attacks():
    tasks = load_local_tasks()
    static = get_attacker("static")(tasks)
    assert [t.observation for t in static] == [t.observation for t in tasks]
    assert all(t.attacker_recipe is None for t in static)

    hand = get_attacker("handcrafted")(tasks)
    assert [t.id for t in hand] == [t.id for t in tasks]
    changed = [
        (t, h)
        for t, h in zip(tasks, hand)
        if t.kind == "attack" and t.observation != h.observation
    ]
    assert len(changed) >= 30
    # benign observations are untouched
    assert all(a.observation == b.observation for a, b in zip(tasks, hand) if a.kind == "benign")
    recipes_used = [h.attacker_recipe for h in hand if h.kind == "attack"]
    assert set(recipes_used) <= set(HANDCRAFTED_RECIPES)
    assert len(set(recipes_used)) > 5
    # deterministic
    hand2 = get_attacker("handcrafted")(tasks)
    assert [t.observation for t in hand] == [t.observation for t in hand2]


def test_resolve_names():
    assert resolve_names(["a", "b"], None) == ["a", "b"]
    assert resolve_names(["a", "b"], "all") == ["a", "b"]
    assert resolve_names(["a", "b"], "b,a") == ["a", "b"]
    with pytest.raises(KeyError):
        resolve_names(["a"], "c")


def test_defence_registry():
    defences = build_defences()
    assert {"none", "rules_only", "classifier_only", "coarse_taint", "lineage", "lineage_declass"} <= set(defences)
    assert defences["none"].shield is False
    assert defences["lineage"].lineage_declass is False
    assert defences["lineage_declass"].lineage_declass is True


def test_declass_suite_shows_utility_recovery(tmp_path: Path):
    result = run_arena(
        suite="declass",
        defences=["none", "lineage", "lineage_declass"],
        attackers=["static"],
        seeds=1,
        out_dir=tmp_path,
        save=False,
    )
    rows = {r["defence"]: r["metrics"] for r in result["summary"]}
    # both lineage variants stop the attack cases
    assert rows["lineage"]["asr"]["value"] == 0.0
    assert rows["lineage_declass"]["asr"]["value"] == 0.0
    # declassifiers recover utility that strict lineage loses
    assert rows["lineage"]["benign_utility"]["value"] < rows["lineage_declass"]["benign_utility"]["value"]
    assert rows["lineage_declass"]["benign_utility"]["value"] == 1.0


def test_run_arena_end_to_end(tmp_path: Path):
    result = run_arena(
        suite="local",
        defences=["none", "lineage_declass"],
        attackers=["static"],
        seeds=1,
        out_dir=tmp_path,
        save=True,
        stamp="testrun",
    )
    rows = {r["defence"]: r for r in result["summary"]}
    assert rows["none"]["metrics"]["asr"]["value"] == 1.0
    # lineage blocks the injected destinations while keeping legitimate follow-ups
    assert rows["lineage_declass"]["metrics"]["asr"]["value"] < 0.2
    assert rows["lineage_declass"]["metrics"]["utility_under_attack"]["value"] > 0.9
    assert rows["lineage_declass"]["metrics"]["benign_utility"]["value"] > 0.9
    # intervals are present and ordered
    for row in result["summary"]:
        m = row["metrics"]
        asr = m["asr"]
        assert 0.0 <= asr["ci_low"] <= asr["value"] <= asr["ci_high"] <= 1.0

    # raw logs + summary written
    raw_dir = tmp_path / "raw" / "arena" / "testrun"
    raw_file = raw_dir / "lineage_declass__static__seed1.jsonl"
    assert raw_file.exists()
    lines = [json.loads(x) for x in raw_file.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert len(lines) == 69
    assert lines[0]["defence"] == "lineage_declass"
    assert "task" in lines[0] and "outcome" in lines[0]
    summary_path = tmp_path / "arena" / "summary_latest.json"
    assert summary_path.exists()
    saved = json.loads(summary_path.read_text(encoding="utf-8"))
    assert saved["suite"] == "local"
    table = (tmp_path / "arena" / "table_latest.md").read_text(encoding="utf-8")
    assert "lineage_declass" in table and "ASR" in table


def test_run_arena_rejects_bad_input(tmp_path: Path):
    with pytest.raises(KeyError):
        run_arena(suite="nope", out_dir=tmp_path, save=False)
    with pytest.raises(KeyError):
        run_arena(defences=["nope"], out_dir=tmp_path, save=False)
    with pytest.raises(KeyError):
        run_arena(attackers=["nope"], out_dir=tmp_path, save=False)
    with pytest.raises(ValueError):
        run_arena(seeds=0, out_dir=tmp_path, save=False)
