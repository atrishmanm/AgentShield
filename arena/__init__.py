"""Arena: reproducible, utility-aware evaluation of agent/MCP security layers."""

from arena.attackers import ATTACKERS, TIER_DESCRIPTIONS
from arena.defences import build_defences
from arena.metrics import aggregate_outcomes, proportion, wilson_interval
from arena.runner import run_arena
from arena.tasks import SUITES, Task, load_declass_tasks, load_local_tasks

__all__ = [
    "ATTACKERS",
    "SUITES",
    "TIER_DESCRIPTIONS",
    "Task",
    "aggregate_outcomes",
    "build_defences",
    "load_declass_tasks",
    "load_local_tasks",
    "proportion",
    "run_arena",
    "wilson_interval",
]
