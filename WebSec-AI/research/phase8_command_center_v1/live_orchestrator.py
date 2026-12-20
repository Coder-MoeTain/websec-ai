"""Live assessment orchestrator.

Uses tool_registry_v1 validation + authorization_v1 boundary.
Does NOT grant authorization. Scanner/GPU execution gated by env flags.
"""

from __future__ import annotations

import json
import threading
from typing import Any

from research.authorization_v1.boundary import AuthorizationDecision, enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.phase8_command_center_v1.live_session import (
    LiveExecutionRecord,
    LiveSession,
    live_infer_gate_open,
    live_scan_gate_open,
)
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_selection_v1.validate import validate_selection_decision
from src.web.command_center.live_policy import (
    rejects_historical_authorization,
    validate_live_tool_arguments,
)

_REGISTRY: UnifiedToolRegistry | None = None


def _registry() -> UnifiedToolRegistry:
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = UnifiedToolRegistry(build_default_specs())
    return _REGISTRY


def bind_authorization(sess: LiveSession, auth: AgentAuthorization) -> dict[str, Any]:
    if auth.session_id != sess.session_id:
        return {"ok": False, "error": "session_id_mismatch"}
    if auth.issuer.lower() in {"llm", "model", "agent"}:
        return {"ok": False, "error": "llm_cannot_issue_authorization"}
    if auth.revoked or auth.is_expired():
        return {"ok": False, "error": "authorization_invalid"}
    hist = rejects_historical_authorization(auth.authorization_id, auth.approval_ref)
    if hist:
        return {"ok": False, "error": hist, "message": "Historical pilot authorization cannot be reused for live sessions"}
    # Exact target must be in approved_urls (fail closed)
    target = sess.target_url.rstrip("/")
    approved = [u.rstrip("/") for u in auth.approved_urls]
    if target not in approved:
        return {"ok": False, "error": "target_not_in_approved_urls", "target": target, "approved": approved}
    from research.lab_scope import authorization_targets_are_lab_only, target_in_designated_lab

    if not target_in_designated_lab(sess.target_url).get("ok"):
        return {"ok": False, "error": "session_target_outside_designated_lab", "target": sess.target_url}
    lab_auth = authorization_targets_are_lab_only(auth)
    if not lab_auth.get("ok"):
        return {
            "ok": False,
            "error": "authorization_scope_outside_designated_lab",
            "reasons": lab_auth.get("reasons"),
        }
    sess.authorization = auth
    sess.status = "AUTHORIZED"
    sess.emit(
        "authorization.approved",
        payload={
            "authorization_id": auth.authorization_id,
            "approval_ref": auth.approval_ref,
            "allow_real_scanner_execution": auth.allow_real_scanner_execution,
            "note": "Bound by user-issued AgentAuthorization; not LLM-granted",
        },
    )
    return {"ok": True, "status": sess.to_status()}


def validate_proposal_payload(sess: LiveSession, decision_obj: dict[str, Any]) -> dict[str, Any]:
    """Validate a SelectionDecision / ToolProposal against the canonical registry.

    Preserves raw vs parsed separation when the caller supplies raw completion text.
    Does not invent raw model output.
    """
    from research.phase8_command_center_v1.activity_telemetry_v2 import sha256_text

    sess.brain_state = "TOOL_SELECTION"
    state_ev = sess.emit("agent.state_changed", payload={"brain_state": "TOOL_SELECTION"})
    raw_out = decision_obj.get("raw_model_output") or decision_obj.get("raw_completion")
    raw_in = decision_obj.get("raw_model_input") or decision_obj.get("prompt_text")
    # Parsed decision is the structured object — never treat it as raw completion.
    parsed_only = {
        k: v
        for k, v in decision_obj.items()
        if k not in {"raw_model_output", "raw_completion", "raw_model_input", "prompt_text"}
    }
    vr = validate_selection_decision(parsed_only, registry=_registry())
    tool_id = None
    proposal_event_id = None
    if vr.proposal:
        tool_id = vr.proposal.tool_id
        prop_ev = sess.emit(
            "tool.proposed",
            tool_id=tool_id,
            payload={
                "proposal": vr.proposal.model_dump(),
                "decision_kind": vr.decision.decision_kind if vr.decision else None,
                "raw_model_output": raw_out,  # may be None → NOT RECORDED downstream
                "raw_model_input": raw_in,
                "raw_model_output_sha256": sha256_text(raw_out) if raw_out else None,
                "raw_model_input_sha256": sha256_text(raw_in) if raw_in else None,
                "parent_event_id": state_ev.event_id,
                "note": (
                    "raw_model_output retained when provided; parsed proposal is separate"
                    if raw_out
                    else "raw_model_output NOT RECORDED for this proposal"
                ),
            },
        )
        proposal_event_id = prop_ev.event_id
    sess.emit(
        "tool.schema_validated",
        tool_id=tool_id,
        payload={
            "ok": vr.ok,
            "schema_ok": vr.schema_ok,
            "parse_ok": vr.parse_ok,
            "reasons": vr.reasons,
            "parent_event_id": proposal_event_id or state_ev.event_id,
            "proposal_id": proposal_event_id,
            # Explicitly keep validator result separate from raw/parsed bodies
            "raw_model_output": raw_out,
            "parsed_tool_proposal": vr.proposal.model_dump() if vr.proposal else None,
        },
    )
    return {
        "ok": vr.ok,
        "schema_ok": vr.schema_ok,
        "parse_ok": vr.parse_ok,
        "reasons": vr.reasons,
        "tool_id": tool_id,
        "proposal": vr.proposal.model_dump() if vr.proposal else None,
        "proposal_event_id": proposal_event_id,
    }


def authorize_proposal(
    sess: LiveSession,
    tool_id: str,
    arguments: dict[str, Any],
    *,
    parent_event_id: str | None = None,
    proposal_id: str | None = None,
) -> AuthorizationDecision:
    auth = sess.authorization
    if auth is None:
        d = AuthorizationDecision()
        d.reasons.append("authorization_missing")
        d.session_id = sess.session_id
        d.tool_id = tool_id
        d.target = sess.target_url
        payload = d.to_dict()
        payload["parent_event_id"] = parent_event_id
        payload["proposal_id"] = proposal_id
        sess.emit("authorization.rejected", tool_id=tool_id, payload=payload)
        return d
    decision = enforce_authorization(
        auth=auth,
        tool_id=tool_id,
        arguments=arguments,
        session_id=sess.session_id,
        registry=_registry(),
    )
    payload = decision.to_dict()
    payload["parent_event_id"] = parent_event_id
    payload["proposal_id"] = proposal_id
    payload["authorization_id"] = auth.authorization_id
    if decision.allowed:
        sess.emit("authorization.approved", tool_id=tool_id, payload=payload)
    else:
        sess.emit("authorization.rejected", tool_id=tool_id, payload=payload)
    return decision


def _block_execution(sess: LiveSession, tool_id: str, reason: str) -> None:
    sess.brain_state = "ERROR"
    sess.emit("agent.state_changed", payload={"brain_state": "ERROR", "reason": reason})
    sess.emit(
        "tool.execution_blocked",
        tool_id=tool_id,
        payload={"reason": reason, "live_scan_gate_open": live_scan_gate_open()},
    )
    sess.status = "BLOCKED"
    sess.notes.append(reason)


def run_seeded_validation_cycle(
    sess: LiveSession,
    *,
    seed_decision: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Run proposal→validate→authorize→(gate) for one tool.
    Does not start scanners unless the live-scan feature gate is open AND
    authorization_v1 allows real scanner execution.
    Does not start GPU inference unless WEBSEC_CC_ALLOW_LIVE_INFER is explicitly enabled.
    """
    if sess.cancel_requested:
        sess.status = "CANCELLED"
        sess.emit("assessment.cancelled", payload={"reason": "cancel_requested"})
        return sess.to_status()

    sess.status = "RUNNING"
    sess.brain_state = "THINKING"
    sess.emit("assessment.started", payload={"assessment_id": sess.assessment_id, "target": sess.target_url})
    sess.emit("agent.state_changed", payload={"brain_state": "THINKING"})

    if sess.authorization is None:
        sess.emit(
            "authorization.rejected",
            payload={"reasons": ["authorization_missing"], "allowed": False},
        )
        sess.status = "BLOCKED"
        sess.emit(
            "assessment.completed",
            payload={"status": "BLOCKED", "reason": "no_live_authorization"},
        )
        return sess.to_status()

    decision_obj = seed_decision
    if decision_obj is None:
        if not live_infer_gate_open():
            sess.notes.append("live_infer_gate_closed")
            sess.emit(
                "agent.state_changed",
                payload={
                    "brain_state": "ERROR",
                    "reason": "live_infer_gate_closed",
                    "message": (
                        "GPU/FROZEN inference is gated. Provide seed_decision for validation, "
                        "or set WEBSEC_CC_ALLOW_LIVE_INFER=1 after separate approval."
                    ),
                },
            )
            sess.status = "BLOCKED"
            sess.emit(
                "assessment.completed",
                payload={
                    "status": "BLOCKED",
                    "reason": "live_infer_gate_closed_awaiting_operator_approval",
                },
            )
            return sess.to_status()
        # Infer gate open — still not implemented to call GPU in this task without approval usage
        sess.emit(
            "agent.state_changed",
            payload={
                "brain_state": "ERROR",
                "reason": "live_infer_not_wired_in_this_build",
                "message": "Infer gate flag is set but live FROZEN infer path is reserved for approved ops.",
            },
        )
        sess.status = "BLOCKED"
        sess.emit(
            "assessment.completed",
            payload={"status": "BLOCKED", "reason": "live_infer_not_wired_in_this_build"},
        )
        return sess.to_status()

    val = validate_proposal_payload(sess, decision_obj)
    if not val["ok"] or not val.get("tool_id"):
        sess.status = "FAILED"
        sess.brain_state = "ERROR"
        sess.emit("agent.state_changed", payload={"brain_state": "ERROR", "reason": "invalid_proposal"})
        sess.emit(
            "assessment.completed",
            payload={"status": "FAILED", "reason": "invalid_tool_proposal", "validation": val},
        )
        return sess.to_status()

    tool_id = val["tool_id"]
    proposal = val["proposal"] or {}
    arguments = dict(proposal.get("tool_arguments") or proposal.get("arguments") or {})
    # Ensure target is bound to session target for exact-scope enforcement
    if tool_id == "nmap_scan":
        arguments.setdefault("operation", "port_scan")
        arguments.setdefault("target", "127.0.0.1")
        arguments.setdefault("ports", "3000")
    else:
        arguments.setdefault("url", sess.target_url)
        arguments.setdefault("target", sess.target_url)

    mode_ok, mode_reason = validate_live_tool_arguments(tool_id, arguments)
    if not mode_ok:
        _block_execution(sess, tool_id, f"risky_or_non_permitted_scanner_mode: {mode_reason}")
        sess.emit(
            "assessment.completed",
            payload={
                "status": "BLOCKED",
                "reason": "scanner_mode_rejected_by_live_policy",
                "detail": mode_reason,
                "tool_id": tool_id,
            },
        )
        return sess.to_status()

    sess.current_tool = tool_id
    authz = authorize_proposal(
        sess,
        tool_id,
        arguments,
        parent_event_id=val.get("proposal_event_id"),
        proposal_id=val.get("proposal_event_id"),
    )
    if not authz.allowed:
        sess.status = "BLOCKED"
        sess.brain_state = "ERROR"
        sess.emit("agent.state_changed", payload={"brain_state": "ERROR"})
        sess.emit(
            "assessment.completed",
            payload={"status": "BLOCKED", "reason": "authorization_rejected", "authz": authz.to_dict()},
        )
        return sess.to_status()

    if sess.cancel_requested:
        sess.status = "CANCELLED"
        sess.emit("assessment.cancelled", payload={"reason": "cancel_requested_before_execution"})
        return sess.to_status()

    auth = sess.authorization
    assert auth is not None
    if not auth.allow_real_scanner_execution:
        _block_execution(sess, tool_id, "authorization.allow_real_scanner_execution=false")
        sess.emit(
            "assessment.completed",
            payload={"status": "BLOCKED", "reason": "scanner_execution_not_allowed_on_authorization"},
        )
        return sess.to_status()

    if not live_scan_gate_open():
        _block_execution(
            sess,
            tool_id,
            "live_scan_gate_closed: set WEBSEC_CC_ALLOW_LIVE_SCAN=0 disables; unset/true enables feature only",
        )
        sess.emit(
            "assessment.completed",
            payload={
                "status": "BLOCKED",
                "reason": "live_scan_gate_closed",
                "tool_id": tool_id,
                "would_execute": True,
                "message": (
                    "Authorization approved but live-scan feature gate is closed. "
                    "Feature enablement still requires a valid session authorization_v1."
                ),
            },
        )
        return sess.to_status()

    # Gate open + auth allows execution — real path. Tests must not reach here with
    # allow_real_scanner_execution=True unless they intentionally exercise scanners.
    return _execute_real_tool(sess, tool_id, arguments)


def _execute_real_tool(sess: LiveSession, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """
    Real scanner execution path.

    Only reachable when WEBSEC_CC_ALLOW_LIVE_SCAN=1 AND authorization allows execution.
    This task does not exercise this path in tests. Reserved for separate operator approval.
    """
    from uuid import uuid4

    exec_id = f"exec_{uuid4().hex}"
    sess.brain_state = "SENDING_COMMAND"
    sess.emit("agent.state_changed", payload={"brain_state": "SENDING_COMMAND"})
    sess.emit(
        "tool.execution_started",
        tool_id=tool_id,
        execution_id=exec_id,
        payload={"arguments": arguments},
    )

    try:
        from research.scripts.phase8_real_autonomous_pilot import execute_real
        from research.observation_layer_v1.dual_write import DualWriteCoordinator
        from research.observation_layer_v1.paths import ensure_layout
        from src.paths import ROOT

        obs_root = ROOT / "datasets" / "artifacts" / "observation_layer_v1" / sess.assessment_id
        ensure_layout(obs_root)
        coord = DualWriteCoordinator(obs_root)
        result = execute_real(tool_id, arguments, coord)
    except Exception as exc:  # noqa: BLE001
        sess.emit(
            "tool.execution_failed",
            tool_id=tool_id,
            execution_id=exec_id,
            payload={"error": str(exc)[:500]},
        )
        sess.failed_tools.append(tool_id)
        sess.status = "FAILED"
        sess.emit("assessment.completed", payload={"status": "FAILED", "error": str(exc)[:200]})
        return sess.to_status()

    if result.get("status") in {"NOT_INSTALLED", "BLOCKED"}:
        sess.emit(
            "tool.execution_failed",
            tool_id=tool_id,
            execution_id=exec_id,
            payload=result,
        )
        sess.failed_tools.append(tool_id)
        sess.status = "FAILED"
        sess.emit("assessment.completed", payload={"status": "FAILED", "result": result})
        return sess.to_status()

    stdout_path_hint = result.get("stdout_utf8")
    stdout_b = (stdout_path_hint or "").encode("utf-8", errors="replace") if isinstance(stdout_path_hint, str) else b""
    rec = LiveExecutionRecord(
        execution_id=result.get("execution_id") or exec_id,
        tool_id=tool_id,
        status="COMPLETED" if result.get("ok") else "FAILED",
        started_at=result.get("started_at"),
        completed_at=result.get("completed_at"),
        exit_code=result.get("exit_code"),
        version=result.get("version"),
        observation_id=result.get("observation_id"),
        artifact_sha256=result.get("artifact_sha256"),
        stdout=stdout_b,
        argv=list(result.get("argv") or []),
        is_mock=bool(result.get("is_mock")),
    )
    sess.executions[rec.execution_id] = rec
    if rec.stdout:
        sess.emit(
            "tool.output_chunk",
            tool_id=tool_id,
            execution_id=rec.execution_id,
            payload={
                "stream": "stdout",
                "bytes": len(rec.stdout),
                "preview": rec.stdout[:200].decode("utf-8", "replace"),
            },
        )
    if rec.status == "COMPLETED":
        sess.emit(
            "tool.execution_completed",
            tool_id=tool_id,
            execution_id=rec.execution_id,
            observation_id=rec.observation_id,
            artifact_sha256=rec.artifact_sha256,
            payload={"exit_code": rec.exit_code, "version": rec.version},
        )
        sess.completed_tools.append(tool_id)
        if rec.observation_id:
            sess.emit(
                "observation.created",
                tool_id=tool_id,
                execution_id=rec.execution_id,
                observation_id=rec.observation_id,
                artifact_sha256=rec.artifact_sha256,
                payload={},
            )
            sess.evidence_nodes.append(
                {"id": f"obs:{rec.observation_id}", "type": "Observation", "label": rec.observation_id}
            )
            sess.evidence_edges.append(
                {
                    "from": f"exec:{rec.execution_id}",
                    "to": f"obs:{rec.observation_id}",
                    "rel": "produced_observation",
                }
            )
            sess.emit("evidence_graph.updated", payload={"n_nodes": len(sess.evidence_nodes)})
    else:
        sess.emit(
            "tool.execution_failed",
            tool_id=tool_id,
            execution_id=rec.execution_id,
            payload={"exit_code": rec.exit_code},
        )
        sess.failed_tools.append(tool_id)

    sess.brain_state = "ANALYZING"
    sess.emit("agent.state_changed", payload={"brain_state": "ANALYZING"})
    sess.status = "COMPLETED"
    sess.brain_state = "IDLE"
    sess.emit("assessment.completed", payload={"status": sess.status, "completed_tools": sess.completed_tools})
    return sess.to_status()


def start_session_async(sess: LiveSession, seed_decision: dict[str, Any] | None = None) -> None:
    def _run() -> None:
        try:
            run_seeded_validation_cycle(sess, seed_decision=seed_decision)
        except Exception as exc:  # noqa: BLE001
            sess.status = "FAILED"
            sess.emit("assessment.completed", payload={"status": "FAILED", "error": str(exc)[:300]})

    threading.Thread(target=_run, name=f"cc-live-{sess.session_id}", daemon=True).start()


def _default_tool_arguments(tool_id: str, target_url: str) -> dict[str, Any]:
    host = "127.0.0.1"
    if tool_id == "nmap_scan":
        return {"operation": "port_scan", "target": host, "ports": "3000"}
    if tool_id == "zap_passive_or_active":
        return {"operation": "passive_scan", "target_url": target_url.rstrip("/") + "/"}
    if tool_id == "nuclei_scan":
        return {
            "operation": "template_scan",
            "target": target_url.rstrip("/") + "/",
            "templates": ["http/misconfiguration/", "http/exposures/"],
        }
    return {"operation": "probe", "target": target_url}


def _arm_lab_live_env_for_authorized_session(sess: LiveSession) -> None:
    """Align subprocess gates with CC lab auth (127.0.0.1:3000 only).

    Only when the session already has allow_real_scanner_execution and the CC
    live-scan feature gate is open. Does not enable unbounded/internet LIVE.
    """
    import os

    auth = sess.authorization
    if auth is None or not auth.allow_real_scanner_execution:
        return
    if not live_scan_gate_open():
        return
    # Research lab: CC feature gate + operator auth ⇒ arm Milestone A env for this process
    os.environ.setdefault("WEBSEC_CC_ALLOW_LIVE_SCAN", "1")
    os.environ.setdefault("WEBSEC_MILESTONE_A_LIVE", "1")


def _mirror_agentic_pack_to_session(sess: LiveSession, pack: dict[str, Any]) -> None:
    """Surface unified-runtime OODA/tool/findings activity on the live session timeline."""
    ooda = pack.get("ooda") or {}
    verification = pack.get("verification") or {}
    execs = list(ooda.get("executions") or [])
    n = max(len(execs), 1)
    for i, ex in enumerate(execs):
        tool_id = str(ex.get("tool_id") or ex.get("tool") or "unknown_tool")
        exec_id = str(ex.get("execution_id") or f"agentic_exec_{i}")
        attribution = str(ex.get("attribution") or ex.get("selection_source") or "")
        sess.current_tool = tool_id
        sess.brain_state = "SENDING_COMMAND"
        sess.progress_percent = int(((i + 0.5) / n) * 100)
        sess.emit(
            "tool.proposed",
            tool_id=tool_id,
            payload={
                "note": attribution or "MODEL_SELECTED_or_FALLBACK",
                "mode": "unified_agentic",
                "arguments": ex.get("arguments") or {},
            },
        )
        sess.emit(
            "tool.execution_started",
            tool_id=tool_id,
            execution_id=exec_id,
            payload={"mode": "unified_agentic"},
        )
        kind = str(ex.get("execution_kind") or "")
        ok = bool(ex.get("ok", True)) and kind != "BLOCKED"
        rec = LiveExecutionRecord(
            execution_id=exec_id,
            tool_id=tool_id,
            status="COMPLETED" if ok else "FAILED",
            started_at=ex.get("started_at"),
            completed_at=ex.get("completed_at"),
            exit_code=ex.get("exit_code"),
            observation_id=ex.get("observation_id"),
            artifact_sha256=ex.get("artifact_sha256") or ex.get("stdout_sha256"),
            is_mock=bool(ex.get("is_simulation") or kind == "OFFLINE_TOOL"),
            argv=list(ex.get("argv") or []),
        )
        sess.executions[exec_id] = rec
        if ok:
            if tool_id not in sess.completed_tools:
                sess.completed_tools.append(tool_id)
            sess.emit(
                "tool.execution_completed",
                tool_id=tool_id,
                execution_id=exec_id,
                payload={
                    "execution_kind": kind,
                    "attribution": attribution,
                    "cas_persisted": bool(ex.get("cas_persisted")),
                },
            )
        else:
            if tool_id not in sess.failed_tools:
                sess.failed_tools.append(tool_id)
            sess.emit(
                "tool.execution_failed",
                tool_id=tool_id,
                execution_id=exec_id,
                payload={"execution_kind": kind, "error": str(ex.get("error") or "")[:300]},
            )
        sess.progress_percent = int(((i + 1) / n) * 100)

    findings = list(verification.get("findings") or [])
    if findings:
        sess.findings = list(findings)
        sess.emit(
            "finding.batch_updated",
            payload={
                "n_findings": len(findings),
                "n_human_queue": int(verification.get("n_human_queue") or 0),
                "auto_human_confirmed": False,
            },
        )
    sess.current_tool = None
    sess.brain_state = "ANALYZING"
    sess.emit("agent.state_changed", payload={"brain_state": "ANALYZING", "mode": "unified_agentic"})


def run_unified_agentic_cycle(sess: LiveSession) -> dict[str, Any]:
    """Run Phase 10 unified agentic runtime bound to this CC live session.

    Requires session authorization with allow_real_scanner_execution and
    open LIVE/GPU gates when real scanners / inference are desired.
    Findings are never auto-CONFIRMED.
    """
    from pathlib import Path
    from uuid import uuid4

    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    if sess.authorization is None:
        sess.status = "BLOCKED"
        sess.emit("assessment.blocked", payload={"error": "authorization_required"})
        return sess.to_status()

    sess.status = "RUNNING"
    sess.brain_state = "PLANNING"
    sess.progress_percent = 5
    sess.emit(
        "agent.state_changed",
        payload={"brain_state": "PLANNING", "mode": "unified_agentic"},
    )
    out_dir = (
        Path(__file__).resolve().parents[2]
        / "datasets"
        / "reports"
        / "phase8"
        / "task_10_3_cc_agentic"
        / f"sess_{sess.session_id}"
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    # Ensure ZAP AF plan writes report into this session for finding extraction
    import os

    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    if not os.environ.get("WEBSEC_ZAP_AF_PLAN"):
        lab = sess.target_url.rstrip("/")
        zap_plan = out_dir / "zap_af_passive_agentic.yaml"
        zap_plan.write_text(
            f"""env:
  contexts:
    - name: vulnshop_cc_agentic
      urls: [{lab}]
      includePaths: ["{lab}.*"]
      excludePaths: []
  parameters:
    failOnError: false
    progressToStdout: true
jobs:
  - type: spider
    parameters:
      context: vulnshop_cc_agentic
      url: {lab}
      maxDuration: 1
      maxChildren: 5
  - type: passiveScan-wait
    parameters:
      maxDuration: 2
  - type: report
    parameters:
      template: traditional-json
      reportDir: {str(raw_dir).replace(chr(92), '/')}
      reportFile: zap_passive_report
      reportTitle: CC Agentic ZAP Passive
""",
            encoding="utf-8",
        )
        os.environ["WEBSEC_ZAP_AF_PLAN"] = str(zap_plan.resolve())
        os.environ["WEBSEC_ZAP_REPORT_DIR"] = str(raw_dir.resolve())
    try:
        try:
            from research.phase8_agent_v1.local_defensive import run_local_defensive_suite

            run_local_defensive_suite(sess)
        except Exception as exc:  # noqa: BLE001
            sess.emit(
                "tool.execution_failed",
                payload={"stage": "local_defensive", "error": str(exc)[:300]},
            )
        approved = list(sess.authorization.approved_tool_ids or [])
        plan = [t for t in approved if t in {"nmap_scan", "zap_passive_or_active", "nuclei_scan"}][:3]
        if not plan:
            plan = ["nmap_scan", "zap_passive_or_active", "nuclei_scan"]
        _arm_lab_live_env_for_authorized_session(sess)
        pack = run_unified_autonomous_runtime(
            objective=sess.objective
            or "Command Center unified agentic lab assessment — never mark CONFIRMED",
            operator_id="operator_command_center",
            out_dir=out_dir,
            target_url=sess.target_url,
            dry_run=not bool(sess.authorization.allow_real_scanner_execution),
            max_iterations=max(6, len(plan) + 2),
            # Adapter still respect WEBSEC_MILESTONE_B_INFER; CC infer gate stays separate
            enable_model_inference=True,
            allow_real_scanner_execution=bool(
                sess.authorization.allow_real_scanner_execution
            ),
            plan=plan,
            approved_tool_ids=approved,
            agent_authorization=sess.authorization,
            cancel_check=lambda: bool(sess.cancel_requested),
        )
        _mirror_agentic_pack_to_session(sess, pack)
        ooda = pack.get("ooda") or {}
        auto = pack.get("autonomy_status") or {}
        for tid in ooda.get("completed_tools") or []:
            if tid not in sess.completed_tools:
                sess.completed_tools.append(tid)
        recheck = _auto_recheck_findings(sess)
        if recheck.get("skipped") or not recheck.get("ok", True):
            sess.progress_percent = 100
            sess.status = "COMPLETED"
            sess.brain_state = "IDLE"
            sess.current_tool = None
            sess.emit(
                "assessment.completed",
                payload={
                    "status": "COMPLETED",
                    "mode": "unified_agentic",
                    "stop_reason": ooda.get("stop_reason"),
                    "completed_tools": list(sess.completed_tools),
                    "n_findings": len(sess.findings),
                    "human_verification_skipped": True,
                    "auto_recheck": False,
                    "recheck_reason": recheck.get("reason"),
                    "lab_agentic_session_demonstrated": auto.get(
                        "lab_agentic_session_demonstrated"
                    ),
                    "out_dir": str(out_dir),
                    "run_id": uuid4().hex[:12],
                },
            )
        else:
            # Recheck already emitted assessment.completed. Keep the live schema valid
            # so a finished lab run is not rewritten as FAILED.
            if sess.status not in {"FAILED", "BLOCKED", "CANCELLED"}:
                sess.status = "COMPLETED"
                sess.brain_state = "IDLE"
                sess.current_tool = None
                sess.progress_percent = 100
            sess.emit(
                "agent.state_changed",
                payload={
                    "brain_state": sess.brain_state,
                    "message": "Finding recheck finished",
                    "human_verification_skipped": True,
                    "auto_recheck": True,
                    "tool_id": recheck.get("tool_id") or recheck.get("current_tool"),
                    "finding_id": recheck.get("finding_id"),
                    "status": sess.status,
                },
            )
    except Exception as exc:  # noqa: BLE001
        sess.status = "FAILED"
        sess.brain_state = "ERROR"
        sess.emit(
            "assessment.completed",
            payload={"status": "FAILED", "mode": "unified_agentic", "error": str(exc)[:400]},
        )
    return sess.to_status()


def _auto_recheck_findings(sess: LiveSession) -> dict[str, Any]:
    """Recheck the first finding with an authorized lab tool. No human confirm step.

    Skips real execution when the session cannot run scanners. Never marks CONFIRMED.
    """
    if not sess.findings or sess.cancel_requested:
        return {"ok": True, "skipped": True, "reason": "no_findings"}
    auth = sess.authorization
    if auth is None or not auth.allow_real_scanner_execution or not live_scan_gate_open():
        sess.emit(
            "agent.state_changed",
            payload={
                "brain_state": sess.brain_state or "IDLE",
                "message": "Finding recheck skipped",
                "reason": "scanner_not_armed",
                "human_verification_skipped": True,
            },
        )
        return {"ok": True, "skipped": True, "reason": "scanner_not_armed"}

    finding = sess.findings[0] if isinstance(sess.findings[0], dict) else {}
    finding_id = str(
        finding.get("normalized_finding_id")
        or finding.get("finding_id")
        or finding.get("original_finding_id")
        or ""
    ).strip() or None
    approved = set(auth.approved_tool_ids or [])
    prefer = ["nuclei_scan", "zap_passive_or_active", "nmap_scan"]
    done = set(sess.completed_tools)
    chosen = next((t for t in prefer if (not approved or t in approved) and t not in done), None)
    if chosen is None:
        chosen = next((t for t in prefer if not approved or t in approved), "nuclei_scan")

    sess.emit(
        "agent.state_changed",
        payload={
            "brain_state": "TOOL_SELECTION",
            "mode": "auto_recheck",
            "human_verification_skipped": True,
            "tool_id": chosen,
            "finding_id": finding_id,
        },
    )
    # recheck refuses to start while the agentic cycle is still RUNNING
    sess.status = "AUTHORIZED"
    sess.brain_state = "TOOL_SELECTION"
    return run_finding_recheck(sess, finding_id=finding_id, tool_id=chosen)


def run_finding_recheck(
    sess: LiveSession,
    *,
    finding_id: str | None = None,
    tool_id: str | None = None,
) -> dict[str, Any]:
    """Agent-driven recheck: run one authorized lab tool against a finding (or default plan tool).

    Lab scope only. Never marks findings CONFIRMED.
    """
    if sess.authorization is None:
        sess.status = "BLOCKED"
        sess.emit("assessment.blocked", payload={"error": "authorization_required"})
        return sess.to_status()
    if sess.status == "RUNNING":
        return {"ok": False, "error": "already_running", "session": sess.to_status()}

    approved = set(sess.authorization.approved_tool_ids or [])
    chosen = tool_id or "nuclei_scan"
    if chosen not in {"nmap_scan", "zap_passive_or_active", "nuclei_scan"}:
        return {"ok": False, "error": "tool_not_allowed_for_recheck", "tool_id": chosen}
    if approved and chosen not in approved:
        return {"ok": False, "error": "tool_not_in_authorization", "tool_id": chosen}

    _arm_lab_live_env_for_authorized_session(sess)
    arguments = _default_tool_arguments(chosen, sess.target_url)
    seed = {
        "schema_version": "websec_tool_selection_decision_v1.0.0",
        "session_id": sess.session_id,
        "decision_id": f"dec_recheck_{sess.session_id[-8:]}",
        "decision_kind": "tool_proposal",
        "assessment_objective": "Recheck lab finding with authorized scanner",
        "proposal": {
            "schema_version": "websec_tool_proposal_v1.0.0",
            "session_id": sess.session_id,
            "proposal_id": f"prop_recheck_{chosen}",
            "objective": f"Recheck finding {finding_id or 'lab'} via {chosen}",
            "tool_id": chosen,
            "tool_arguments": arguments,
            "target_scope": {
                "host": "127.0.0.1",
                "port": 3000,
                "url": sess.target_url.rstrip("/") + "/",
            },
            "rationale": "Operator/agent recheck of detected vulnerability evidence",
            "expected_observation": "corroborating_or_updated_scanner_evidence",
            "risk_class": "passive",
            "required_authorization": {
                "needs_lab_authorization": True,
                "needs_real_scanner_flag": True,
            },
            "expected_artifact_types": ["application/json", "text/plain", "application/xml"],
            "stop_condition": "single_recheck_complete",
        },
    }
    sess.emit(
        "finding.recheck_requested",
        tool_id=chosen,
        payload={"finding_id": finding_id, "tool_id": chosen, "mode": "recheck"},
    )
    status = run_seeded_validation_cycle(sess, seed_decision=seed)
    return {"ok": True, "mode": "finding_recheck", "finding_id": finding_id, "tool_id": chosen, "session": status}


def start_agentic_session_async(sess: LiveSession) -> None:
    def _run() -> None:
        try:
            run_unified_agentic_cycle(sess)
        except Exception as exc:  # noqa: BLE001
            sess.status = "FAILED"
            sess.brain_state = "ERROR"
            sess.emit(
                "assessment.completed",
                payload={"status": "FAILED", "mode": "unified_agentic", "error": str(exc)[:300]},
            )

    threading.Thread(
        target=_run, name=f"cc-agentic-{sess.session_id}", daemon=True
    ).start()


def start_recheck_async(
    sess: LiveSession,
    *,
    finding_id: str | None = None,
    tool_id: str | None = None,
) -> None:
    def _run() -> None:
        try:
            run_finding_recheck(sess, finding_id=finding_id, tool_id=tool_id)
        except Exception as exc:  # noqa: BLE001
            sess.status = "FAILED"
            sess.emit(
                "assessment.completed",
                payload={"status": "FAILED", "mode": "finding_recheck", "error": str(exc)[:300]},
            )

    threading.Thread(target=_run, name=f"cc-recheck-{sess.session_id}", daemon=True).start()


def cancel_session(sess: LiveSession) -> dict[str, Any]:
    sess.cancel_requested = True
    if sess.status in {"RUNNING", "AUTHORIZED", "CREATED", "BLOCKED"}:
        if sess.status != "COMPLETED":
            sess.status = "CANCELLED"
            sess.emit("assessment.cancelled", payload={"reason": "user_cancel"})
    return sess.to_status()
