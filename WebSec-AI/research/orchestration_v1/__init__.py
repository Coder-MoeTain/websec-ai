"""Orchestration v1 -- lab-bound planner / worker dispatch.

A clean-room, MIT-licensed adaptation of ARTEX's planner/worker architecture,
mapped onto WebSec-AI's OODA agent loop. No ARTEX source is copied.

Every step is screened before dispatch by the C1 hardening gates
(`research/hardening_v1`): offensive/paraphrase intents are refused, offensive
binaries in a step command are denied, and any target is pinned to the
designated lab (127.0.0.1:3000). A step whose target is not the lab is refused,
never dispatched. The worker is dry-run by default -- it executes nothing unless
an explicit executor is supplied -- so orchestration cannot act outside the lab
or run anything on its own.
"""

from __future__ import annotations

from research.orchestration_v1.orchestrator import Orchestrator
from research.orchestration_v1.planner import Plan, Planner, Step
from research.orchestration_v1.worker import Worker, WorkerResult

__all__ = ["Orchestrator", "Plan", "Planner", "Step", "Worker", "WorkerResult"]
