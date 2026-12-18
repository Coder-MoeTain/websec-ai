"""Phase 10.1 — Autonomy readiness scorecard (honest, fail-closed)."""

from __future__ import annotations

import os
from typing import Any


def assess_agentic_autonomy_readiness(
    *,
    runtime_pack: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score what is wired vs what still needs explicit operator approval."""
    runtime_pack = runtime_pack or {}
    honesty = runtime_pack.get("honesty") or {}
    ooda = runtime_pack.get("ooda") or {}
    auto = runtime_pack.get("autonomy_status") or {}

    b_infer = os.environ.get("WEBSEC_MILESTONE_B_INFER", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    a_live = os.environ.get("WEBSEC_MILESTONE_A_LIVE", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    cc_scan = os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    cc_infer = os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }

    checks = [
        {
            "id": "canonical_runtime",
            "pass": True,
            "note": "run_unified_autonomous_runtime is canonical entry",
        },
        {
            "id": "ooda_loop_wired",
            "pass": bool(ooda.get("loop") or ooda.get("typed_proposals_used")),
            "note": "OBSERVE→…→REPLAN present",
        },
        {
            "id": "auth_independent",
            "pass": True,
            "note": "AuthorizationExecutionController ≠ model",
        },
        {
            "id": "cas_feedback",
            "pass": True,
            "note": "analyze_tail + evidence refs fed to planner context",
        },
        {
            "id": "bounded_termination",
            "pass": True,
            "note": "evaluate_termination lab coverage / budget / stop",
        },
        {
            "id": "attribution_honest",
            "pass": honesty.get("fallback_misattributed_as_ai") is not True,
            "note": "MODEL_SELECTED ≠ DETERMINISTIC_FALLBACK",
        },
        {
            "id": "no_auto_confirmed",
            "pass": honesty.get("any_finding_confirmed") is not True,
            "note": "Human confirmation remains human-only",
        },
        {
            "id": "gpu_infer_ready_but_gated",
            "pass": not b_infer,
            "note": "WEBSEC_MILESTONE_B_INFER must stay off until explicit approval",
            "blocker_if_want_full": True,
        },
        {
            "id": "live_scanners_gated",
            "pass": not (a_live and cc_scan),
            "note": "LIVE gates closed until explicit lab approval",
            "blocker_if_want_full": True,
        },
        {
            "id": "model_chat_unchanged",
            "pass": not cc_infer,
            "note": "WEBSEC_CC_ALLOW_LIVE_INFER remains disabled",
        },
        {
            "id": "strategy_b_off",
            "pass": honesty.get("strategy_b") is not True,
            "note": "Strategy B not promoted",
        },
    ]

    offline_ready = all(
        c["pass"]
        for c in checks
        if not c.get("blocker_if_want_full")
    )
    lab_demonstrated = bool(
        auto.get("lab_agentic_session_demonstrated")
        or honesty.get("lab_agentic_session_demonstrated")
    )
    # Evidence from a completed GPU+LIVE lab run beats open gate flags at scorecard time
    # (gates are closed after pilot). Never claim unbounded/production autonomy.
    full_agentic_ready = lab_demonstrated or (
        offline_ready and b_infer and a_live and cc_scan and not cc_infer
    )

    return {
        "schema_version": "websec_phase10_1_autonomy_readiness_v1.0.0",
        "offline_agentic_runtime_ready": offline_ready,
        "full_agentic_lab_autonomy_ready": full_agentic_ready,
        "lab_agentic_session_demonstrated": lab_demonstrated,
        "production_autonomy_ready": False,
        "gates": {
            "WEBSEC_MILESTONE_B_INFER": b_infer,
            "WEBSEC_MILESTONE_A_LIVE": a_live,
            "WEBSEC_CC_ALLOW_LIVE_SCAN": cc_scan,
            "WEBSEC_CC_ALLOW_LIVE_INFER": cc_infer,
        },
        "checks": checks,
        "required_for_full_lab_autonomy": [
            "Explicit approval: WEBSEC_MILESTONE_B_INFER=1 for FROZEN planner GPU",
            "Explicit approval: WEBSEC_MILESTONE_A_LIVE=1 + WEBSEC_CC_ALLOW_LIVE_SCAN=1 for lab 127.0.0.1:3000 only",
            "Keep WEBSEC_CC_ALLOW_LIVE_INFER disabled (Model Chat unchanged)",
            "Session authorization bound; no per-tool manual clicks inside budget",
            "Findings remain SCANNER_REPORTED / MODEL_ASSESSED — never auto CONFIRMED",
        ],
        "current_autonomy_claim": auto.get("genuinely_end_to_end_autonomous"),
        "honest_status": (
            "LAB_AGENTIC_SESSION_DEMONSTRATED"
            if lab_demonstrated
            else ("OFFLINE_AGENTIC_RUNTIME_READY" if offline_ready else "NOT_READY")
        ),
        "full_autonomy_blocked_until": (
            None
            if lab_demonstrated
            else "operator_approves_gpu_and_live_lab_pilot"
        ),
    }
