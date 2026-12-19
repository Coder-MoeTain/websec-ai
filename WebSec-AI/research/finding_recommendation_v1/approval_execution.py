"""Phase 8.10 — human selection → authorization → gated execution.

Lifecycle is fail-closed:
  AI recommendation ≠ human selection ≠ approved action ≠ actual execution.

Default execute mode is DRY_RUN (records intent; does not launch scanners).
Live scanner execution requires env gate + AgentAuthorization.allow_real_scanner_execution.
LLM/model cannot issue authorization.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Literal

from research.authorization_v1.boundary import enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.finding_recommendation_v1.store import STORE
from research.finding_recommendation_v1.validate import known_tool_ids, validate_recommended_tool
from research.tool_registry_v1.status import WEB_LAB_OUT_OF_SCOPE_IDS, WEB_LAB_TARGET

ExecuteMode = Literal["DRY_RUN", "LIVE"]

# Extend boundary action-class coverage for recommendation tools (local map for 8.10).
# enforce_authorization uses TOOL_ACTION_CLASS; we keep a parallel allowlist for dry-run
# approval records and require live tools to pass enforce_authorization.
REC_TOOL_ACTION_HINT: dict[str, str] = {
    "echo_probe": "offline_probe",
    "mock_scanner_fixture": "offline_probe",
    "httpx_probe": "passive_web",
    "whatweb_scan": "passive_web",
    "nuclei_scan": "template_web_safe",
    "nikto_scan": "passive_web",
    "zap_passive_or_active": "passive_web",
    "wafw00f_detect": "passive_web",
    "katana_crawl": "passive_web",
    "ffuf_scan": "passive_web",
    "dalfox_scan": "passive_web",
    "sqlmap_scan": "passive_web",  # still requires allow_real_scanner_execution for LIVE
    "testssl_scan": "passive_web",
    "nmap_scan": "network_discovery",
}


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def live_scan_gate_open() -> bool:
    return os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _get_rec(recommendation_id: str) -> dict[str, Any]:
    rec = STORE.get(recommendation_id)
    if not rec:
        raise KeyError(f"recommendation_not_found:{recommendation_id}")
    return rec


def _put(rec: dict[str, Any]) -> dict[str, Any]:
    STORE.put(rec)
    return rec


def select_tool(
    recommendation_id: str,
    *,
    selected_tool_id: str,
    operator_id: str,
    note: str = "",
) -> dict[str, Any]:
    """Human selects a registry tool for a recommendation. Does not approve or execute."""
    rec = _get_rec(recommendation_id)
    if rec.get("recommendation_status") in {
        "REJECTED_UNKNOWN_TOOL",
        "REJECTED_INVALID_EVIDENCE",
        "REJECTED_OUT_OF_SCOPE",
        "ABSTAINED",
    }:
        return {
            "ok": False,
            "error": "recommendation_not_selectable",
            "recommendation_status": rec.get("recommendation_status"),
        }
    ok, status, reason = validate_recommended_tool(selected_tool_id)
    if not ok:
        return {
            "ok": False,
            "error": "selected_tool_rejected",
            "validation_status": status,
            "reason": reason,
        }
    if selected_tool_id in WEB_LAB_OUT_OF_SCOPE_IDS:
        return {"ok": False, "error": "tool_out_of_scope_for_web_lab", "tool_id": selected_tool_id}

    selection = {
        "selected_tool_id": selected_tool_id,
        "operator_id": operator_id,
        "selected_at": _utc(),
        "note": note,
        "ai_recommended_tool_id": (rec.get("ai_recommendation") or {}).get("tool_id")
        or rec.get("recommended_tool_id"),
        "differs_from_ai": selected_tool_id
        != ((rec.get("ai_recommendation") or {}).get("tool_id") or rec.get("recommended_tool_id")),
    }
    rec = dict(rec)
    rec["human_selection"] = selection
    rec["recommendation_status"] = "HUMAN_SELECTED"
    # Keep recommended_tool_id as AI proposal; selection is separate
    rec["is_execution"] = False
    rec["approved_action"] = None
    rec["actual_tool_execution"] = None
    _put(rec)
    STORE.append_activity(
        category="HUMAN_TOOL_SELECTED",
        summary=f"Operator selected tool={selected_tool_id} for {recommendation_id}",
        component="phase8_10_approval_execution",
        component_class="AUTHORIZATION",
        outcome="SUCCESS",
        tool_name=selected_tool_id,
        details={
            "recommendation_id": recommendation_id,
            "human_selection": selection,
            "is_execution": False,
        },
        links={"proposal_id": recommendation_id, "finding_id": rec.get("finding_id")},
    )
    return {"ok": True, "recommendation": rec, "executes_tools": False}


def approve_action(
    recommendation_id: str,
    *,
    authorization: AgentAuthorization | dict[str, Any],
    operator_id: str,
    target_url: str = WEB_LAB_TARGET,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bind human selection to a user-issued AgentAuthorization. Does not execute."""
    rec = _get_rec(recommendation_id)
    selection = rec.get("human_selection")
    if not selection or not selection.get("selected_tool_id"):
        return {"ok": False, "error": "human_selection_required"}

    if isinstance(authorization, dict):
        auth = AgentAuthorization.model_validate(authorization)
    else:
        auth = authorization

    if auth.issuer.lower() in {"llm", "model", "agent", "frozen", "ai"}:
        return {"ok": False, "error": "llm_cannot_issue_authorization"}

    tool_id = str(selection["selected_tool_id"])
    args = dict(arguments or {})
    args.setdefault("target", target_url)
    args.setdefault("target_url", target_url)
    args.setdefault("operation", "scan")

    decision = enforce_authorization(
        auth=auth,
        tool_id=tool_id,
        arguments=args,
        session_id=auth.session_id,
    )
    # For DRY_RUN approval we still require auth object validity basics even if
    # action_class map is incomplete — record decision transparently.
    approved = {
        "authorization_id": auth.authorization_id,
        "approval_ref": auth.approval_ref,
        "operator_id": operator_id,
        "approved_at": _utc(),
        "tool_id": tool_id,
        "target_url": target_url,
        "arguments": args,
        "session_id": auth.session_id,
        "allow_real_scanner_execution": bool(auth.allow_real_scanner_execution),
        "authorization_decision": decision.to_dict(),
        "authorization_allowed_for_live": bool(decision.allowed),
        "note": (
            "Approval recorded. LIVE execution still requires decision.allowed "
            "and WEBSEC_CC_ALLOW_LIVE_SCAN. DRY_RUN does not launch scanners."
        ),
    }

    # Allow recording approval even when live would be denied — dry-run path uses this.
    # But revoked/expired/session mismatch/LLM issuer already rejected above / via decision.
    hard_block = any(
        r.startswith(p)
        for r in decision.reasons
        for p in (
            "authorization_missing",
            "authorization_revoked",
            "authorization_expired",
            "session_mismatch",
            "approval_ref_required",
            "tool_not_permitted",
            "unknown_tool",
        )
    )
    if hard_block:
        STORE.append_activity(
            category="AUTHORIZATION_CHECKED",
            summary=f"Approval denied for {recommendation_id}: {decision.reasons}",
            component="authorization_v1",
            component_class="AUTHORIZATION",
            outcome="REJECTED",
            tool_name=tool_id,
            details={"recommendation_id": recommendation_id, "decision": decision.to_dict()},
            links={"proposal_id": recommendation_id},
        )
        return {
            "ok": False,
            "error": "authorization_denied",
            "decision": decision.to_dict(),
        }

    rec = dict(rec)
    rec["approved_action"] = approved
    rec["recommendation_status"] = "APPROVED_PENDING_EXECUTION"
    rec["is_execution"] = False
    rec["actual_tool_execution"] = None
    _put(rec)
    STORE.append_activity(
        category="AUTHORIZATION_CHECKED",
        summary=f"Action approved (pending execution) tool={tool_id}",
        component="authorization_v1",
        component_class="AUTHORIZATION",
        outcome="SUCCESS",
        tool_name=tool_id,
        details={
            "recommendation_id": recommendation_id,
            "approved_action": {
                k: v for k, v in approved.items() if k != "arguments"
            },
            "is_execution": False,
        },
        links={
            "proposal_id": recommendation_id,
            "authorization_id": auth.authorization_id,
            "finding_id": rec.get("finding_id"),
        },
    )
    return {"ok": True, "recommendation": rec, "executes_tools": False}


def execute_approved(
    recommendation_id: str,
    *,
    mode: ExecuteMode = "DRY_RUN",
    operator_id: str,
) -> dict[str, Any]:
    """Execute only after human selection + approval.

    DRY_RUN (default): records execution intent; scanners_executed=false.
    LIVE: requires env gate + authorization_decision.allowed + allow_real_scanner_execution.
    """
    rec = _get_rec(recommendation_id)
    selection = rec.get("human_selection")
    approved = rec.get("approved_action")
    if not selection:
        return {"ok": False, "error": "human_selection_required"}
    if not approved:
        return {"ok": False, "error": "approved_action_required"}

    tool_id = str(selection["selected_tool_id"])
    if tool_id != approved.get("tool_id"):
        return {"ok": False, "error": "selection_approval_tool_mismatch"}

    if mode == "DRY_RUN":
        execution = {
            "execution_id": f"exec_dry_{uuid.uuid4().hex[:12]}",
            "mode": "DRY_RUN",
            "tool_id": tool_id,
            "operator_id": operator_id,
            "started_at": _utc(),
            "finished_at": _utc(),
            "scanners_executed": False,
            "status": "DRY_RUN_RECORDED",
            "authorization_id": approved.get("authorization_id"),
            "target_url": approved.get("target_url"),
            "note": "Dry-run only — no scanner process launched.",
        }
        rec = dict(rec)
        rec["actual_tool_execution"] = execution
        rec["recommendation_status"] = "EXECUTED_DRY_RUN"
        rec["is_execution"] = False  # recommendation object still not "an execution"
        _put(rec)
        STORE.append_activity(
            category="TOOL_EXECUTION_DRY_RUN",
            summary=f"Dry-run execution recorded for {tool_id} (no scanner)",
            component="phase8_10_approval_execution",
            component_class="ORCHESTRATOR",
            outcome="SUCCESS",
            tool_name=tool_id,
            details={
                "recommendation_id": recommendation_id,
                "execution": execution,
                "scanners_executed": False,
            },
            links={
                "proposal_id": recommendation_id,
                "execution_id": execution["execution_id"],
                "authorization_id": approved.get("authorization_id"),
            },
        )
        return {
            "ok": True,
            "mode": "DRY_RUN",
            "scanners_executed": False,
            "recommendation": rec,
            "execution": execution,
        }

    # LIVE path
    if not live_scan_gate_open():
        return {
            "ok": False,
            "error": "live_scan_gate_closed",
            "hint": "Set WEBSEC_CC_ALLOW_LIVE_SCAN=1 only when explicitly authorized",
        }
    if not approved.get("allow_real_scanner_execution"):
        return {"ok": False, "error": "authorization_disallows_real_scanner_execution"}
    if not approved.get("authorization_allowed_for_live"):
        return {
            "ok": False,
            "error": "authorization_decision_not_allowed_for_live",
            "decision": approved.get("authorization_decision"),
        }

    # LIVE: lab-only via Command Center live session recheck (127.0.0.1:3000).
    try:
        from research.phase8_command_center_v1.live_orchestrator import run_finding_recheck
        from research.phase8_command_center_v1.live_session import STORE as LIVE_SESSIONS
        from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs

        reg = UnifiedToolRegistry(build_default_specs())
        if reg.get(tool_id) is None:
            return {"ok": False, "error": f"unknown_tool:{tool_id}"}

        live_session_id = str(
            approved.get("live_session_id")
            or selection.get("live_session_id")
            or rec.get("live_session_id")
            or ""
        ).strip()
        if not live_session_id:
            return {
                "ok": False,
                "error": "live_session_id_required",
                "note": (
                    "LIVE recommendation execute requires an authorized Command Center "
                    "live_session_id bound to http://127.0.0.1:3000."
                ),
                "scanners_executed": False,
            }
        sess = LIVE_SESSIONS.get(live_session_id)
        if sess is None:
            return {"ok": False, "error": "live_session_not_found", "scanners_executed": False}

        result = run_finding_recheck(
            sess,
            finding_id=str(rec.get("finding_id") or ""),
            tool_id=tool_id,
        )
        scanners = bool(
            sess.authorization and sess.authorization.allow_real_scanner_execution
        ) and live_scan_gate_open()
        execution = {
            "execution_id": f"exec_live_{uuid.uuid4().hex[:12]}",
            "mode": "LIVE",
            "tool_id": tool_id,
            "operator_id": operator_id,
            "started_at": _utc(),
            "finished_at": _utc(),
            "scanners_executed": scanners,
            "status": str((result.get("session") or {}).get("status") or "COMPLETED"),
            "authorization_id": approved.get("authorization_id"),
            "target_url": "http://127.0.0.1:3000",
            "live_session_id": live_session_id,
            "note": "LIVE lab recheck via Command Center session — never auto-CONFIRMED.",
        }
        rec = dict(rec)
        rec["actual_tool_execution"] = execution
        rec["recommendation_status"] = "EXECUTED_LIVE"
        rec["is_execution"] = True
        _put(rec)
        STORE.append_activity(
            category="TOOL_EXECUTION_LIVE",
            summary=f"LIVE lab recheck executed for {tool_id}",
            component="phase8_10_approval_execution",
            component_class="ORCHESTRATOR",
            outcome="SUCCESS",
            tool_name=tool_id,
            details={
                "recommendation_id": recommendation_id,
                "execution": execution,
                "scanners_executed": scanners,
            },
            links={
                "proposal_id": recommendation_id,
                "execution_id": execution["execution_id"],
                "authorization_id": approved.get("authorization_id"),
            },
        )
        return {
            "ok": True,
            "mode": "LIVE",
            "scanners_executed": scanners,
            "recommendation": rec,
            "execution": execution,
            "session": result.get("session"),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"live_execution_failed:{exc}", "scanners_executed": False}


def build_lab_demo_authorization(
    *,
    session_id: str,
    operator_id: str,
    tool_ids: list[str],
    allow_real_scanner_execution: bool = False,
    hours_valid: float = 2.0,
) -> AgentAuthorization:
    """User-issued demo authorization for lab URL — never LLM-issued."""
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_8_10_{uuid.uuid4().hex[:10]}",
        approval_ref=f"phase8_10_operator_approval:{operator_id}",
        owner=operator_id,
        issuer=operator_id,
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[WEB_LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=list(tool_ids),
        permitted_action_classes=[
            "offline_probe",
            "passive_web",
            "template_web_safe",
            "network_discovery",
            "detect",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=allow_real_scanner_execution,
        max_timeout_seconds=60.0,
        max_tool_invocations=6,
        expires_at=(now + timedelta(hours=hours_valid)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={
            "phase": "8.10",
            "operator_id": operator_id,
            "note": "Explicit operator-issued authorization for lab target",
        },
        notes="Phase 8.10 human-approved execution demo authorization",
    )


def lifecycle_snapshot(recommendation_id: str) -> dict[str, Any]:
    rec = _get_rec(recommendation_id)
    return {
        "recommendation_id": recommendation_id,
        "recommendation_status": rec.get("recommendation_status"),
        "ai_recommendation": rec.get("ai_recommendation"),
        "human_selection": rec.get("human_selection"),
        "approved_action": (
            {k: v for k, v in (rec.get("approved_action") or {}).items() if k != "arguments"}
            if rec.get("approved_action")
            else None
        ),
        "actual_tool_execution": rec.get("actual_tool_execution"),
        "is_execution": rec.get("is_execution"),
        "distinctions_held": {
            "ai_set": bool(rec.get("ai_recommendation") or rec.get("recommended_tool_id")),
            "human_selected": rec.get("human_selection") is not None,
            "approved": rec.get("approved_action") is not None,
            "executed_record": rec.get("actual_tool_execution") is not None,
            "scanners_executed": bool(
                (rec.get("actual_tool_execution") or {}).get("scanners_executed")
            ),
        },
    }
