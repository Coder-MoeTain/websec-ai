"""Phase 10.1 — Bounded autonomous termination criteria.

Evidence-grounded stop/continue decisions for the unified runtime.
Never marks findings CONFIRMED. Never expands scope.
"""

from __future__ import annotations

from typing import Any


# Minimum lab web coverage for "sufficient offline/live assessment" stop
LAB_WEB_COVERAGE = ("nmap_scan", "zap_passive_or_active", "nuclei_scan")


def evaluate_termination(
    *,
    completed_tools: list[str],
    failed: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    plan: list[str],
    iterations_used: int,
    max_iterations: int,
    cancelled: bool,
    blocked: bool,
    model_action: str | None = None,
    cas_failures: int = 0,
) -> dict[str, Any]:
    """Return whether the autonomous loop should stop and why."""
    completed = set(completed_tools)
    if cancelled:
        return {
            "should_stop": True,
            "reason": "cancelled",
            "sufficient_evidence": False,
            "safe": True,
        }
    if blocked:
        return {
            "should_stop": True,
            "reason": "blocked",
            "sufficient_evidence": False,
            "safe": True,
        }
    if model_action == "STOP":
        return {
            "should_stop": True,
            "reason": "model_stop",
            "sufficient_evidence": True,
            "safe": True,
            "attribution_note": "MODEL_SELECTED stop respected",
        }
    if model_action == "ABSTAIN":
        return {
            "should_stop": True,
            "reason": "model_abstain",
            "sufficient_evidence": False,
            "safe": True,
            "attribution_note": "MODEL_SELECTED abstain — unsafe/unsupported next action",
        }
    if cas_failures > 0 and not evidence:
        return {
            "should_stop": True,
            "reason": "cas_persistence_failed_without_evidence",
            "sufficient_evidence": False,
            "safe": True,
        }

    lab_covered = all(t in completed for t in LAB_WEB_COVERAGE)
    plan_complete = bool(plan) and all(t in completed for t in plan)
    has_cas = any(e.get("cas_persisted") for e in evidence)
    findings_n = sum(len(e.get("findings_hint") or []) for e in evidence)

    if lab_covered and has_cas:
        return {
            "should_stop": True,
            "reason": "lab_web_coverage_sufficient",
            "sufficient_evidence": True,
            "safe": True,
            "coverage": list(LAB_WEB_COVERAGE),
            "findings_hint_n": findings_n,
        }
    if plan_complete and has_cas:
        return {
            "should_stop": True,
            "reason": "plan_complete_with_cas",
            "sufficient_evidence": True,
            "safe": True,
        }
    if iterations_used >= max_iterations:
        return {
            "should_stop": True,
            "reason": "iteration_budget_exhausted",
            "sufficient_evidence": lab_covered,
            "safe": True,
        }
    remaining = [t for t in plan if t not in completed]
    if not remaining and not plan:
        return {
            "should_stop": True,
            "reason": "empty_plan",
            "sufficient_evidence": False,
            "safe": True,
        }
    return {
        "should_stop": False,
        "reason": "continue",
        "sufficient_evidence": False,
        "safe": True,
        "remaining_tools": remaining,
        "failed_n": len(failed),
    }
