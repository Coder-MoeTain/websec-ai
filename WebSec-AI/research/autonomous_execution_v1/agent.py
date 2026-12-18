"""Bounded OODA autonomous agent — DRY_RUN default; no GPU; no LIVE scanners here."""

from __future__ import annotations

import os
from typing import Any

from research.authorization_v1.boundary import enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_execution_v1.dry_run import simulate_execution
from research.autonomous_execution_v1.policy import AUTONOMOUS_ALLOWLIST, LAB_TARGET
from research.autonomous_execution_v1.session import AutonomousSession, STORE
from research.autonomous_execution_v1.validate import validate_autonomous_proposal
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs


def _live_scan_gate_open() -> bool:
    return os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


_FROZEN_ID_CACHE: dict[str, Any] | None = None


def verify_frozen_identity_optional() -> dict[str, Any]:
    """Record FROZEN hash when available; do not load GPU weights.

    Caches result process-wide. Set WEBSEC_SKIP_ADAPTER_HASH=1 to avoid
    re-hashing multi-GB safetensors during tests/demos.
    """
    global _FROZEN_ID_CACHE
    if _FROZEN_ID_CACHE is not None:
        return _FROZEN_ID_CACHE
    if os.environ.get("WEBSEC_SKIP_ADAPTER_HASH", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }:
        _FROZEN_ID_CACHE = {
            "ok": True,
            "adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "expected": EXPECTED_ADAPTER_SHA256,
            "gpu_loaded": False,
            "skipped_hash": True,
        }
        return _FROZEN_ID_CACHE
    try:
        from research.practical.task_6_23.paths import verify_frozen_adapter

        digest = verify_frozen_adapter()
        _FROZEN_ID_CACHE = {
            "ok": True,
            "adapter_sha256": digest,
            "expected": EXPECTED_ADAPTER_SHA256,
            "gpu_loaded": False,
        }
        return _FROZEN_ID_CACHE
    except Exception as exc:  # noqa: BLE001
        _FROZEN_ID_CACHE = {
            "ok": False,
            "adapter_sha256": None,
            "expected": EXPECTED_ADAPTER_SHA256,
            "error": str(exc)[:240],
            "gpu_loaded": False,
        }
        return _FROZEN_ID_CACHE


def set_mode(session_id: str, mode: str) -> dict[str, Any]:
    sess = STORE.get(session_id)
    if not sess:
        return {"ok": False, "error": "session_not_found"}
    if mode not in {"DRY_RUN", "LIVE"}:
        return {"ok": False, "error": "invalid_mode"}
    # Never silently upgrade
    if sess.mode == "DRY_RUN" and mode == "LIVE" and sess.status == "RUNNING":
        return {"ok": False, "error": "cannot_switch_to_live_while_running"}
    sess.mode = mode  # type: ignore[assignment]
    sess.status = "CONFIGURED"
    sess.emit("session.mode_set", payload={"mode": mode})
    return {"ok": True, "status": sess.to_status()}


def bind_authorization(
    session_id: str,
    authorization: AgentAuthorization | dict[str, Any],
) -> dict[str, Any]:
    sess = STORE.get(session_id)
    if not sess:
        return {"ok": False, "error": "session_not_found"}
    auth = (
        AgentAuthorization.model_validate(authorization)
        if isinstance(authorization, dict)
        else authorization
    )
    if auth.issuer.lower() in {"llm", "model", "agent", "frozen", "ai"}:
        sess.emit(
            "authorization.rejected",
            payload={"error": "llm_cannot_issue_authorization"},
        )
        return {"ok": False, "error": "llm_cannot_issue_authorization"}
    if auth.session_id != session_id:
        # Allow binding by rewriting check: auth must reference this session
        sess.emit(
            "authorization.rejected",
            payload={"error": "session_id_mismatch", "auth_session": auth.session_id},
        )
        return {"ok": False, "error": "session_id_mismatch"}
    if auth.revoked or auth.is_expired():
        return {"ok": False, "error": "authorization_invalid"}
    approved = [u.rstrip("/") for u in auth.approved_urls]
    if LAB_TARGET.rstrip("/") not in approved:
        return {"ok": False, "error": "lab_target_not_in_approved_urls"}
    # Autonomous tools must be subset of approved_tool_ids
    for tid in AUTONOMOUS_ALLOWLIST:
        if tid in auth.approved_tool_ids:
            break
    else:
        return {"ok": False, "error": "no_autonomous_tools_in_approved_tool_ids"}

    sess.authorization = auth
    sess.status = "AUTHORIZED"
    sess.emit(
        "authorization.bound",
        payload={
            "authorization_id": auth.authorization_id,
            "approval_ref": auth.approval_ref,
            "issuer": auth.issuer,
            "allow_real_scanner_execution": auth.allow_real_scanner_execution,
            "approved_tool_ids": list(auth.approved_tool_ids),
        },
    )
    return {"ok": True, "status": sess.to_status()}


def _offline_decide_next_tool(sess: AutonomousSession) -> dict[str, Any] | None:
    """Deterministic FROZEN-compatible planner (no GPU).

    Selects from allowlist ∩ authorization, avoiding used fingerprints.
    """
    auth = sess.authorization
    if not auth:
        return None
    completed = {e.tool_id for e in sess.executions if e.status in {"DRY_RUN_SIMULATED", "COMPLETED"}}
    # Ordered reconnaissance plan for lab web assessment
    plan = [
        (
            "echo_probe",
            {},
            "Baseline offline probe to validate agent loop before network tools.",
        ),
        (
            "nmap_scan",
            {"host": "127.0.0.1", "ports": "3000", "operation": "version"},
            "Confirm lab host exposes authorized port 3000 (scope-bound).",
        ),
        (
            "zap_passive_or_active",
            {"target_url": LAB_TARGET, "mode": "passive"},
            "Passive web surface inspection of the authorized lab URL.",
        ),
        (
            "nuclei_scan",
            {"target": LAB_TARGET, "templates": ["http/technologies/"]},
            "Safe non-intrusive technology/misconfig templates against lab URL.",
        ),
    ]
    if sess.session_policy.get("enable_nikto"):
        plan.append(
            (
                "nikto_scan",
                {"target": LAB_TARGET},
                "Nikto enabled by session policy for lab URL only.",
            )
        )

    for tool_id, args, rationale in plan:
        if tool_id not in auth.approved_tool_ids:
            continue
        if tool_id not in AUTONOMOUS_ALLOWLIST:
            continue
        if tool_id in completed and sess.invocations_used > 0:
            # Prefer unused tools first
            continue
        v = validate_autonomous_proposal(
            tool_id=tool_id,
            arguments=args,
            session_policy=sess.session_policy,
        )
        if not v["ok"]:
            continue
        fp = v["fingerprint"]
        if sess.fingerprints_used.get(fp, 0) >= int(sess.budgets["max_identical_fingerprint"]):
            continue
        return {
            "tool_id": tool_id,
            "arguments": v["normalized_arguments"],
            "fingerprint": fp,
            "rationale": rationale,
            "planner": "frozen_compatible_offline_policy",
            "gpu_inference": False,
        }

    # Replan: allow a second look at nuclei/zap if budget remains
    for tool_id, args, rationale in plan:
        if tool_id not in auth.approved_tool_ids or tool_id not in AUTONOMOUS_ALLOWLIST:
            continue
        v = validate_autonomous_proposal(
            tool_id=tool_id, arguments=args, session_policy=sess.session_policy
        )
        if not v["ok"]:
            continue
        fp = v["fingerprint"]
        if sess.fingerprints_used.get(fp, 0) >= int(sess.budgets["max_identical_fingerprint"]):
            continue
        return {
            "tool_id": tool_id,
            "arguments": v["normalized_arguments"],
            "fingerprint": fp,
            "rationale": f"[replan] {rationale}",
            "planner": "frozen_compatible_offline_policy",
            "gpu_inference": False,
        }
    return None


def _check_tool_installed(tool_id: str) -> dict[str, Any]:
    """Detect install via PATH lookup only — no version subprocess (DRY_RUN safe)."""
    from research.tool_registry_v1.detect import which_executable

    reg = UnifiedToolRegistry(build_default_specs())
    spec = reg.get(tool_id)
    if spec is None:
        return {"installed": False, "reason": "unknown_tool", "path": None, "version": None}
    if tool_id in {"echo_probe", "mock_scanner_fixture"}:
        return {"installed": True, "version": "builtin", "reason": None, "path": "builtin"}
    names = list(spec.executable_names or [])
    path = which_executable(names) if names else None
    return {
        "installed": bool(path),
        "version": None,
        "reason": None if path else "TOOL_NOT_INSTALLED",
        "path": path,
    }


def _capture_observation(sess: AutonomousSession, execution) -> dict[str, Any]:
    obs = {
        "observation_id": execution.observation_id,
        "execution_id": execution.execution_id,
        "tool_id": execution.tool_id,
        "artifact_sha256": execution.artifact_sha256,
        "is_simulation": execution.is_simulation,
        "scanners_executed": execution.scanners_executed,
        "stdout_bytes": len(execution.stdout.encode()),
        "stderr_bytes": len(execution.stderr.encode()),
        "exit_code": execution.exit_code,
        "note": (
            "DRY_RUN simulation observation — not scanner evidence; "
            "must not be treated as CONFIRMED vulnerability."
            if execution.is_simulation
            else "Live observation capture"
        ),
        "verification_status": "SIMULATED_NOT_EVIDENCE"
        if execution.is_simulation
        else "SCANNER_REPORTED",
    }
    sess.observations.append(obs)
    sess.evidence_nodes.append(
        {
            "node_id": obs["observation_id"],
            "node_type": "observation",
            "artifact_sha256": obs["artifact_sha256"],
            "tool_id": execution.tool_id,
            "is_simulation": execution.is_simulation,
        }
    )
    sess.evidence_edges.append(
        {
            "from": execution.execution_id,
            "to": obs["observation_id"],
            "rel": "produced_observation",
        }
    )
    # Finding placeholder — never CONFIRMED
    sess.findings.append(
        {
            "finding_id": f"find_{execution.execution_id}",
            "tool_id": execution.tool_id,
            "status": "SIMULATED_SCANNER_REPORTED"
            if execution.is_simulation
            else "SCANNER_REPORTED",
            "confirmed": False,
            "confirmation_rule": "CONFIRMED remains human-only",
            "evidence_refs": [obs["observation_id"], obs["artifact_sha256"]],
        }
    )
    return obs


def run_session(session_id: str, *, max_steps: int | None = None) -> dict[str, Any]:
    """Run bounded OODA loop. DRY_RUN only launches simulated records (no subprocess)."""
    sess = STORE.get(session_id)
    if not sess:
        return {"ok": False, "error": "session_not_found"}
    if sess.cancel_requested:
        sess.status = "CANCELLED"
        return {"ok": False, "error": "cancelled", "status": sess.to_status()}
    if sess.authorization is None:
        sess.status = "BLOCKED"
        sess.stop_reason = "authorization_required"
        sess.emit("session.blocked", payload={"reason": "authorization_required"})
        return {"ok": False, "error": "authorization_required", "status": sess.to_status()}

    if sess.mode == "LIVE":
        # Phase 8.11 task restriction: do not perform LIVE in this implementation pass
        sess.status = "BLOCKED"
        sess.stop_reason = "live_not_enabled_in_this_task"
        sess.emit(
            "session.blocked",
            payload={
                "reason": "live_not_enabled_in_this_task",
                "note": "Implementation verified with DRY_RUN only; LIVE requires separate approval",
            },
        )
        return {
            "ok": False,
            "error": "live_not_enabled_in_this_task",
            "status": sess.to_status(),
            "scanners_executed": False,
        }

    frozen = verify_frozen_identity_optional()
    sess.frozen_adapter_sha256 = frozen.get("adapter_sha256")

    sess.status = "RUNNING"
    steps = 0
    limit = max_steps if max_steps is not None else int(sess.budgets["max_tool_invocations"]) + 2

    while steps < limit:
        steps += 1
        if sess.cancel_requested:
            sess.status = "CANCELLED"
            sess.stop_reason = "cancelled_by_operator"
            sess.emit("session.cancelled", payload={})
            break
        if sess.pause_requested:
            sess.status = "PAUSED"
            sess.emit("session.paused", payload={})
            break

        budget = sess.budget_remaining()
        if budget["invocations_remaining"] <= 0:
            sess.stop_reason = "invocation_budget_exhausted"
            sess.emit("budget.exhausted", payload=budget)
            break

        # AI_REASONING
        sess.set_brain("AI_REASONING")
        sess.emit(
            "agent.reasoning",
            payload={
                "objective": sess.objective,
                "observations_n": len(sess.observations),
                "planner": "frozen_compatible_offline_policy",
                "gpu_inference": False,
                "frozen_check": frozen,
            },
        )

        # TOOL_PROPOSAL
        sess.set_brain("TOOL_PROPOSAL")
        decision = _offline_decide_next_tool(sess)
        if decision is None:
            if sess.replan_count < int(sess.budgets["max_replan_cycles"]):
                sess.replan_count += 1
                sess.set_brain("NEXT_ACTION")
                sess.emit(
                    "agent.replan",
                    payload={
                        "replan_count": sess.replan_count,
                        "reason": "no_unused_allowlisted_tool",
                    },
                )
                # After replan attempt with no tool, complete
                decision = _offline_decide_next_tool(sess)
            if decision is None:
                sess.stop_reason = "objective_complete_or_no_safe_tool"
                break

        proposal = {
            "tool_id": decision["tool_id"],
            "arguments": decision["arguments"],
            "rationale": decision["rationale"],
            "planner": decision["planner"],
        }
        sess.emit(
            "tool.proposed",
            tool_id=decision["tool_id"],
            payload=proposal,
        )

        # SCHEMA + POLICY validation
        sess.set_brain("SCHEMA_VALIDATION")
        v = validate_autonomous_proposal(
            tool_id=decision["tool_id"],
            arguments=decision["arguments"],
            session_policy=sess.session_policy,
        )
        sess.emit(
            "tool.schema_validated",
            tool_id=decision["tool_id"],
            payload={"ok": v["ok"], "reasons": v["reasons"]},
        )
        sess.set_brain("POLICY_VALIDATION")
        sess.emit(
            "tool.policy_validated",
            tool_id=decision["tool_id"],
            payload={"ok": v["ok"], "fingerprint": v["fingerprint"], "reasons": v["reasons"]},
        )
        if not v["ok"]:
            sess.stop_reason = f"proposal_rejected:{','.join(v['reasons'])}"
            sess.status = "BLOCKED"
            sess.emit("session.blocked", payload={"reasons": v["reasons"]})
            break

        # Duplicate fingerprint
        fp = v["fingerprint"]
        if sess.fingerprints_used.get(fp, 0) >= int(sess.budgets["max_identical_fingerprint"]):
            sess.stop_reason = "duplicate_execution_blocked"
            sess.emit(
                "session.blocked",
                payload={"reason": "duplicate_execution_blocked", "fingerprint": fp},
            )
            break

        # SESSION_AUTHORIZATION_CHECK
        sess.set_brain("SESSION_AUTHORIZATION_CHECK")
        auth = sess.authorization
        assert auth is not None
        decision_auth = enforce_authorization(
            auth=auth,
            tool_id=decision["tool_id"],
            arguments=v["normalized_arguments"],
            session_id=sess.session_id,
        )
        sess.emit(
            "tool.authorization_checked",
            tool_id=decision["tool_id"],
            payload=decision_auth.to_dict(),
        )
        # DRY_RUN may proceed even if live would be denied due to allow_real flag,
        # but hard denies still stop.
        hard = any(
            str(r).startswith(p)
            for r in decision_auth.reasons
            for p in (
                "authorization_missing",
                "authorization_revoked",
                "authorization_expired",
                "session_mismatch",
                "tool_not_permitted",
                "unknown_tool",
                "target_out_of_scope",
                "hostname_alias",
            )
        )
        if hard:
            sess.stop_reason = f"authorization_denied:{decision_auth.reasons}"
            sess.status = "BLOCKED"
            sess.emit("session.blocked", payload=decision_auth.to_dict())
            break

        # Install check — honest reporting
        inst = _check_tool_installed(decision["tool_id"])
        if not inst.get("installed") and decision["tool_id"] not in {
            "echo_probe",
            "mock_scanner_fixture",
        }:
            # In DRY_RUN we still simulate but label TOOL_NOT_INSTALLED for honesty on LIVE path
            sess.notes.append(
                f"TOOL_NOT_INSTALLED:{decision['tool_id']} (DRY_RUN continues as simulation only)"
            )

        # TOOL_EXECUTION (DRY_RUN simulation only)
        sess.set_brain("TOOL_EXECUTION")
        sess.emit(
            "tool.execution_started",
            tool_id=decision["tool_id"],
            payload={"mode": "DRY_RUN", "is_simulation": True},
        )
        execution = simulate_execution(
            tool_id=decision["tool_id"],
            arguments=v["normalized_arguments"],
            fingerprint=fp,
            mode="DRY_RUN",
            authorization_id=auth.authorization_id,
            proposal=proposal,
            rationale=decision["rationale"],
        )
        if not inst.get("installed") and decision["tool_id"] not in {
            "echo_probe",
            "mock_scanner_fixture",
        }:
            execution.status = "DRY_RUN_SIMULATED_TOOL_NOT_INSTALLED"
            execution.error = "TOOL_NOT_INSTALLED"
        sess.executions.append(execution)
        sess.invocations_used += 1
        sess.fingerprints_used[fp] = sess.fingerprints_used.get(fp, 0) + 1
        sess.emit(
            "tool.execution_finished",
            tool_id=decision["tool_id"],
            payload={
                "execution_id": execution.execution_id,
                "exit_code": execution.exit_code,
                "scanners_executed": False,
                "is_simulation": True,
                "status": execution.status,
                "error": execution.error,
            },
        )

        # OBSERVATION + EVIDENCE
        sess.set_brain("OBSERVATION_CAPTURE")
        obs = _capture_observation(sess, execution)
        sess.emit(
            "observation.captured",
            tool_id=decision["tool_id"],
            payload=obs,
        )
        sess.set_brain("EVIDENCE_UPDATE")
        sess.emit(
            "evidence.updated",
            payload={
                "n_nodes": len(sess.evidence_nodes),
                "n_edges": len(sess.evidence_edges),
                "n_findings": len(sess.findings),
                "confirmed_any": False,
            },
        )

        # RESULT_EVALUATION
        sess.set_brain("RESULT_EVALUATION")
        sess.emit(
            "agent.evaluated",
            payload={
                "execution_id": execution.execution_id,
                "continue": budget["invocations_remaining"] - 1 > 0,
                "objective_progress": "partial",
            },
        )
        sess.set_brain("NEXT_ACTION")

    else:
        sess.stop_reason = sess.stop_reason or "step_limit_reached"

    if sess.status not in {"CANCELLED", "BLOCKED", "PAUSED"}:
        sess.status = "COMPLETED"
        sess.set_brain("COMPLETED")
        sess.stop_reason = sess.stop_reason or "completed"
        sess.assessment_report = build_assessment_report(sess)
        sess.emit(
            "session.completed",
            payload={
                "stop_reason": sess.stop_reason,
                "scanners_executed": False,
                "n_executions": len(sess.executions),
            },
        )

    return {
        "ok": sess.status == "COMPLETED",
        "status": sess.to_status(),
        "assessment_report": sess.assessment_report,
        "scanners_executed": False,
        "gpu_inference": False,
    }


def build_assessment_report(sess: AutonomousSession) -> dict[str, Any]:
    return {
        "schema_version": "websec_autonomous_assessment_report_v1.0.0",
        "session_id": sess.session_id,
        "objective": sess.objective,
        "mode": sess.mode,
        "is_simulation": sess.mode == "DRY_RUN",
        "stop_reason": sess.stop_reason,
        "target_url": sess.target_url,
        "authorization_id": (
            sess.authorization.authorization_id if sess.authorization else None
        ),
        "executions": [
            {
                "execution_id": e.execution_id,
                "tool_id": e.tool_id,
                "arguments": e.arguments,
                "rationale": e.rationale,
                "fingerprint": e.fingerprint,
                "started_at": e.started_at,
                "finished_at": e.finished_at,
                "exit_code": e.exit_code,
                "stdout": e.stdout,
                "stderr": e.stderr,
                "observation_id": e.observation_id,
                "artifact_sha256": e.artifact_sha256,
                "scanners_executed": e.scanners_executed,
                "is_simulation": e.is_simulation,
                "authorization_id": e.authorization_id,
                "status": e.status,
                "error": e.error,
            }
            for e in sess.executions
        ],
        "observations": list(sess.observations),
        "findings": list(sess.findings),
        "evidence_graph": {
            "nodes": list(sess.evidence_nodes),
            "edges": list(sess.evidence_edges),
        },
        "confirmed_findings": [],
        "confirmation_rule": "CONFIRMED remains human-only — none claimed",
        "scanners_executed": False,
        "gpu_inference": False,
        "notes": list(sess.notes),
    }


def pause(session_id: str) -> dict[str, Any]:
    sess = STORE.get(session_id)
    if not sess:
        return {"ok": False, "error": "session_not_found"}
    sess.pause_requested = True
    if sess.status == "RUNNING":
        sess.status = "PAUSED"
    sess.emit("session.paused", payload={})
    return {"ok": True, "status": sess.to_status()}


def resume(session_id: str) -> dict[str, Any]:
    sess = STORE.get(session_id)
    if not sess:
        return {"ok": False, "error": "session_not_found"}
    sess.pause_requested = False
    return run_session(session_id)


def cancel(session_id: str) -> dict[str, Any]:
    sess = STORE.get(session_id)
    if not sess:
        return {"ok": False, "error": "session_not_found"}
    sess.cancel_requested = True
    sess.status = "CANCELLED"
    sess.stop_reason = "cancelled_by_operator"
    sess.emit("session.cancelled", payload={})
    return {"ok": True, "status": sess.to_status()}
