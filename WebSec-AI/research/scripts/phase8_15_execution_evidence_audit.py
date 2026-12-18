"""Phase 8.15 — Execution & Evidence Integrity Audit (offline only).

No GPU, no scanners, no LIVE subprocess, no sealed writes.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/practical_validation/task_8_15_execution_evidence_audit"


def _finding(
    *,
    area: str,
    severity: str,
    title: str,
    evidence: str,
    status: str,
    recommendation: str | None = None,
) -> dict[str, Any]:
    return {
        "area": area,
        "severity": severity,  # PASS | INFO | GAP | FAIL
        "title": title,
        "evidence": evidence,
        "status": status,
        "recommendation": recommendation,
    }


def audit_argument_mapping() -> list[dict[str, Any]]:
    from research.autonomous_assessment_v1.live_execute import (
        assert_exact_lab_scope,
        to_registry_arguments,
    )

    rows: list[dict[str, Any]] = []
    mapped, map_reason = to_registry_arguments(
        "nmap_scan",
        {"host": "127.0.0.1", "ports": "3000", "operation": "version"},
    )
    rows.append(
        _finding(
            area="live_execute.argument_mapping",
            severity="INFO",
            title="nmap mapping hardcodes lab target/ports",
            evidence=json.dumps({"mapped": mapped, "reason": map_reason}),
            status=(
                "PASS_SAFE_SCOPE — registry args forced to 127.0.0.1:3000; "
                f"mapping_reason={map_reason}"
            ),
            recommendation="registry_arguments persisted on ExecutionRecord (8.16)",
        )
    )

    # OOS must raise at map time (fail closed)
    try:
        weird, _ = to_registry_arguments(
            "nmap_scan",
            {"host": "8.8.8.8", "ports": "22", "operation": "port_scan"},
        )
        rows.append(
            _finding(
                area="live_execute.argument_mapping",
                severity="FAIL",
                title="OOS proposal args should be rejected at map",
                evidence=json.dumps(weird),
                status="FAIL — OOS not rejected",
            )
        )
    except PermissionError as exc:
        rows.append(
            _finding(
                area="live_execute.argument_mapping",
                severity="PASS",
                title="OOS proposal args rejected at map (fail closed)",
                evidence=str(exc),
                status="PASS",
            )
        )

    zap, zap_reason = to_registry_arguments(
        "zap_passive_or_active",
        {"target_url": "http://127.0.0.1:3000", "mode": "passive"},
    )
    rows.append(
        _finding(
            area="live_execute.argument_mapping",
            severity="INFO",
            title="zap/nuclei LIVE mapping forces operation=version (documented clamp)",
            evidence=json.dumps({"mapped": zap, "reason": zap_reason}),
            status=(
                "INFO — intentional Milestone-A safety clamp with explicit mapping_reason"
            ),
            recommendation="Keep clamp until gated passive LIVE is separately approved",
        )
    )

    # Scope assert must reject int ports (no coercion)
    try:
        assert_exact_lab_scope(
            "nmap_scan",
            {"operation": "port_scan", "target": "127.0.0.1", "ports": 3000},
        )
        rows.append(
            _finding(
                area="live_execute.argument_mapping",
                severity="FAIL",
                title="assert_exact_lab_scope should reject int ports",
                evidence="ports=3000 (int) was accepted",
                status="FAIL",
            )
        )
    except PermissionError as exc:
        rows.append(
            _finding(
                area="live_execute.argument_mapping",
                severity="PASS",
                title="assert_exact_lab_scope rejects int ports",
                evidence=str(exc),
                status="PASS",
            )
        )

    # Registry args persistence (remediated in 8.16)
    sess_src = (ROOT / "research/autonomous_execution_v1/session.py").read_text(encoding="utf-8")
    live_src = (ROOT / "research/autonomous_assessment_v1/live_execute.py").read_text(
        encoding="utf-8"
    )
    stores_registry = (
        "registry_arguments" in sess_src and "registry_arguments=dict(registry_args)" in live_src
    )
    rows.append(
        _finding(
            area="live_execute.argument_mapping",
            severity="PASS" if stores_registry else "GAP",
            title="ExecutionRecord persists registry_arguments + mapping_reason",
            evidence="ExecutionRecord.registry_arguments field + live_execute assignment",
            status="PASS" if stores_registry else "GAP_AUDITABILITY",
            recommendation="Keep mapping_reason for zap/nuclei version clamps",
        )
    )
    return rows


def audit_live_gate() -> list[dict[str, Any]]:
    from research.authorization_v1.schema import AgentAuthorization
    from research.autonomous_assessment_v1.live_gate import evaluate_live_gates
    from research.autonomous_execution_v1.policy import LAB_TARGET

    rows: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    def auth(**kwargs: Any) -> AgentAuthorization:
        base = dict(
            authorization_id="auth_815",
            approval_ref="audit",
            owner="auditor",
            issuer="auditor",
            session_id="sess_815",
            approved_ips=["127.0.0.1"],
            approved_hostnames=["127.0.0.1"],
            approved_urls=[LAB_TARGET],
            approved_ports=[3000],
            approved_tool_ids=["echo_probe", "nmap_scan", "zap_passive_or_active"],
            permitted_action_classes=[
                "offline_probe",
                "network_discovery",
                "passive_web",
                "detect",
                "version_only",
            ],
            permitted_intensity="passive",
            allow_real_scanner_execution=False,
            max_tool_invocations=3,
            expires_at=(now + timedelta(hours=1)).isoformat(),
            created_at=now.isoformat(),
        )
        base.update(kwargs)
        return AgentAuthorization(**base)

    # Missing auth
    g0 = evaluate_live_gates(
        authorization=None,
        tool_id="echo_probe",
        arguments={"operation": "echo", "message": "x"},
        session_id="sess_815",
        target_url=LAB_TARGET,
    )
    rows.append(
        _finding(
            area="live_gate.authorization",
            severity="PASS" if not g0["gates_ok"] and "authorization_required" in g0["reasons"] else "FAIL",
            title="Missing authorization fails closed",
            evidence=json.dumps(g0["reasons"]),
            status="PASS" if not g0["gates_ok"] else "FAIL",
        )
    )

    # Env gates without Milestone A
    import os

    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    g1 = evaluate_live_gates(
        authorization=auth(),
        tool_id="echo_probe",
        arguments={"operation": "echo", "message": "x"},
        session_id="sess_815",
        target_url=LAB_TARGET,
    )
    rows.append(
        _finding(
            area="live_gate.authorization",
            severity="PASS" if "WEBSEC_MILESTONE_A_LIVE_not_set" in g1["reasons"] else "FAIL",
            title="Milestone A env required even for echo",
            evidence=json.dumps(g1["reasons"]),
            status="PASS" if not g1["gates_ok"] else "FAIL",
        )
    )

    # Real scanner needs LIVE_SCAN + allow_real
    g2 = evaluate_live_gates(
        authorization=auth(allow_real_scanner_execution=False),
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "3000", "operation": "version"},
        session_id="sess_815",
        target_url=LAB_TARGET,
    )
    rows.append(
        _finding(
            area="live_gate.authorization",
            severity="PASS"
            if (
                "WEBSEC_CC_ALLOW_LIVE_SCAN_not_set" in g2["reasons"]
                or "allow_real_scanner_execution_false" in g2["reasons"]
                or "WEBSEC_MILESTONE_A_LIVE_not_set" in g2["reasons"]
            )
            else "FAIL",
            title="Real scanner blocked without LIVE_SCAN / allow_real / Milestone A",
            evidence=json.dumps(g2["reasons"]),
            status="PASS" if not g2["gates_ok"] else "FAIL",
        )
    )

    # OOS host rejected by enforce_authorization when gates otherwise open
    os.environ["WEBSEC_MILESTONE_A_LIVE"] = "1"
    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "1"
    g3 = evaluate_live_gates(
        authorization=auth(allow_real_scanner_execution=True),
        tool_id="nmap_scan",
        arguments={"host": "8.8.8.8", "ports": "3000", "operation": "port_scan"},
        session_id="sess_815",
        target_url=LAB_TARGET,
    )
    rows.append(
        _finding(
            area="live_gate.authorization",
            severity="PASS" if not g3["gates_ok"] else "FAIL",
            title="OOS nmap host rejected by auth gate",
            evidence=json.dumps({"reasons": g3["reasons"], "auth": g3.get("authorization_decision")}),
            status="PASS" if not g3["gates_ok"] else "FAIL",
        )
    )

    # version op may skip port scope in enforce_authorization
    from research.authorization_v1.boundary import enforce_authorization

    d = enforce_authorization(
        auth=auth(allow_real_scanner_execution=True),
        tool_id="nmap_scan",
        arguments={"host": "8.8.8.8", "ports": "22", "operation": "version"},
        session_id="sess_815",
    )
    rows.append(
        _finding(
            area="live_gate.authorization",
            severity="GAP" if d.allowed else "PASS",
            title="nmap operation=version still scopes host (8.16 remediation)",
            evidence=json.dumps(d.to_dict()),
            status=(
                "GAP — version/detect/which still permissive on OOS host"
                if d.allowed
                else "PASS — version/detect/which applies _assert_exact_scope (8.16)"
            ),
            recommendation=None if not d.allowed else "Apply scope checks even for version ops",
        )
    )

    live_src_auth = (ROOT / "research/autonomous_assessment_v1/live_execute.py").read_text(
        encoding="utf-8"
    )
    remaps_auth = "registry_args_authorization_failed" in live_src_auth or (
        "enforce_authorization" in live_src_auth and "registry_args" in live_src_auth
    )
    rows.append(
        _finding(
            area="live_gate.authorization",
            severity="PASS" if remaps_auth else "GAP",
            title="Post-map enforce_authorization on registry_args before subprocess (8.16)",
            evidence=(
                "execute_live_tool maps args, assert_exact_lab_scope, then "
                "enforce_authorization(arguments=registry_args); persists mapping_reason"
            ),
            status=(
                "PASS — auth re-checked on executed argv; proposal≠registry mapping recorded"
                if remaps_auth
                else "GAP_FIDELITY — auth≠executed argv unless mapping is identity"
            ),
            recommendation=None
            if remaps_auth
            else "Re-run enforce_authorization on registry_args before subprocess",
        )
    )

    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    return rows


def audit_cas_integrity(tmp: Path) -> list[dict[str, Any]]:
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
    from research.autonomous_assessment_v1.cas_bridge import dual_write_execution
    from research.observation_layer_v1.service import ObservationLayerService

    rows: list[dict[str, Any]] = []
    ASSESSMENT_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective="cas audit",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=tmp / "obs",
    )
    cas = dual_write_execution(
        rec,
        execution_id="aex_audit_1",
        tool_id="echo_probe",
        stdout="hello-cas",
        stderr="",
        exit_code=0,
        is_simulation=True,
        artifact_sha256="deadbeef" * 8,  # declared wrong on purpose
        observation_id=None,
        arguments={"operation": "echo", "message": "hello-cas"},
        authorization_id="auth_x",
    )
    declared_ok = cas.get("declared_sha_match") is False and cas.get("ok") is False
    rows.append(
        _finding(
            area="cas.integrity",
            severity="PASS" if declared_ok else "GAP",
            title="cas_bridge compares declared artifact_sha256 to receipt hash (8.16)",
            evidence=json.dumps(
                {
                    "declared_in_payload": "deadbeef" * 8,
                    "receipt_sha": cas.get("artifact_sha256"),
                    "declared_sha_match": cas.get("declared_sha_match"),
                    "receipt_ok": cas.get("ok"),
                    "status": cas.get("status"),
                    "errors": cas.get("errors"),
                }
            ),
            status=(
                "PASS — declared_sha_match=false forces ok=false / DECLARED_SHA_MISMATCH"
                if declared_ok
                else "GAP — bridge does not fail on declared≠receipt"
            ),
            recommendation=None
            if declared_ok
            else "Set declared_sha_match bool; fail when declared ≠ receipt",
        )
    )

    # OL verify works
    svc = ObservationLayerService(root=tmp / "obs")
    art = cas.get("artifact_ref") or cas.get("artifact_sha256")
    # Prefer artifact_ref from receipt — dual_write returns artifact_ref
    ref = cas.get("artifact_ref")
    if ref:
        v = svc.verify_artifact(ref)
        rows.append(
            _finding(
                area="cas.integrity",
                severity="PASS" if v.get("ok") else "FAIL",
                title="Observation Layer verify_artifact succeeds for dual-write receipt",
                evidence=json.dumps(v),
                status="PASS" if v.get("ok") else "FAIL",
            )
        )
    else:
        rows.append(
            _finding(
                area="cas.integrity",
                severity="FAIL",
                title="CAS receipt missing artifact_ref",
                evidence=json.dumps(cas),
                status="FAIL",
            )
        )

    # LIVE assessment-layer re-verify (8.16)
    orch_src = (ROOT / "research/autonomous_assessment_v1/orchestrator.py").read_text(encoding="utf-8")
    has_reverify = "assessment_layer_verified" in orch_src and "get_artifact_for_observation" in orch_src
    rows.append(
        _finding(
            area="cas.integrity",
            severity="PASS" if has_reverify else "GAP",
            title="LIVE path assessment-layer CAS re-verify (8.16)",
            evidence=(
                "orchestrator re-reads observation artifact via ObservationLayerService "
                "and sets assessment_layer_verified / ASSESSMENT_LAYER_VERIFY_FAILED"
            ),
            status=(
                "PASS — LIVE captures re-verified at assessment layer"
                if has_reverify
                else "GAP — no second-channel integrity check at assessment layer for LIVE captures"
            ),
            recommendation=None
            if has_reverify
            else "Call ObservationLayerService verify on LIVE observation refs before findings",
        )
    )
    return rows


def audit_finding_linkage(tmp: Path) -> list[dict[str, Any]]:
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
    from research.autonomous_assessment_v1.verification import ingest_scanner_alert, verify_finding
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE

    rows: list[dict[str, Any]] = []
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective="link audit",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=tmp / "obs2",
    )
    f = ingest_scanner_alert(
        rec,
        tool_id="echo_probe",
        observation_id="obs_1",
        artifact_sha256="a" * 64,
        execution_id="aex_1",
        is_simulation=True,
    )
    linked = (
        f.observation_ids == ["obs_1"]
        and f.artifact_sha256s == ["a" * 64]
        and f.execution_ids == ["aex_1"]
        and f.finding_id == "find_aex_1"
    )
    rows.append(
        _finding(
            area="finding.linkage",
            severity="PASS" if linked else "FAIL",
            title="Finding links observation, artifact, execution IDs",
            evidence=json.dumps(f.to_dict()),
            status="PASS" if linked else "FAIL",
        )
    )

    f2 = ingest_scanner_alert(
        rec,
        tool_id="echo_probe",
        observation_id="",
        artifact_sha256="",
        execution_id="aex_empty",
        is_simulation=True,
    )
    v = verify_finding(rec, f2.finding_id)
    state = (v.get("finding") or {}).get("verification_state")
    rows.append(
        _finding(
            area="finding.linkage",
            severity="PASS" if state == "UNVERIFIABLE" else "GAP",
            title="Missing obs/artifact → UNVERIFIABLE",
            evidence=json.dumps(v.get("finding")),
            status="PASS" if state == "UNVERIFIABLE" else "GAP",
        )
    )

    # Pipeline uses cas observation when execution lacks ids
    pipe_src = (ROOT / "research/autonomous_assessment_v1/evidence_pipeline.py").read_text(
        encoding="utf-8"
    )
    rows.append(
        _finding(
            area="finding.linkage",
            severity="PASS",
            title="Evidence pipeline prefers execution IDs then CAS receipt IDs",
            evidence="ingest_scanner_alert(... observation_id=execution or cas ...)",
            status="PASS — fallback chain present in evidence_pipeline",
        )
        if "cas.get(\"observation_id\")" in pipe_src or "cas.get('observation_id')" in pipe_src
        else _finding(
            area="finding.linkage",
            severity="GAP",
            title="Evidence pipeline CAS fallback unclear",
            evidence="see evidence_pipeline.py",
            status="GAP",
        )
    )
    return rows


def audit_failure_events(tmp: Path) -> list[dict[str, Any]]:
    from research.authorization_v1.schema import AgentAuthorization
    from research.autonomous_assessment_v1 import orchestrator as orch
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
    from research.autonomous_execution_v1.policy import LAB_TARGET
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE

    rows: list[dict[str, Any]] = []
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    now = datetime.now(timezone.utc)

    def _auth(session_id: str) -> AgentAuthorization:
        return AgentAuthorization(
            authorization_id=f"auth_{session_id}",
            approval_ref="815",
            owner="auditor",
            issuer="auditor",
            session_id=session_id,
            approved_ips=["127.0.0.1"],
            approved_hostnames=["127.0.0.1"],
            approved_urls=[LAB_TARGET],
            approved_ports=[3000],
            approved_tool_ids=["echo_probe", "nmap_scan"],
            permitted_action_classes=["offline_probe", "network_discovery", "detect", "version_only"],
            permitted_intensity="passive",
            allow_real_scanner_execution=False,
            max_tool_invocations=3,
            expires_at=(now + timedelta(hours=1)).isoformat(),
            created_at=now.isoformat(),
        )

    # TIMEOUT path
    rec = ASSESSMENT_STORE.create(
        objective="timeout",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=tmp / "obs_to",
        auto_approve_dry_run=False,
        session_policy={"force_timeout_tool": "echo_probe"},
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    exe = orch.execute_approved(rec.assessment_id, pid)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    events = [a["event_type"] for a in rec.activity]
    timeout_ok = (
        "tool_execution_started" in events
        and "tool_execution_failed" in events
        and any(
            a["event_type"] == "tool_execution_failed"
            and (a.get("payload") or {}).get("status") == "TIMEOUT"
            for a in rec.activity
        )
    )
    rows.append(
        _finding(
            area="events.completeness",
            severity="PASS" if timeout_ok else "FAIL",
            title="TIMEOUT emits started + failed with status=TIMEOUT",
            evidence=json.dumps({"events": events, "exe_ok": exe.get("ok"), "finding": bool(exe.get("finding"))}),
            status="PASS" if timeout_ok else "FAIL",
        )
    )

    # FAILED path
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective="fail",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=tmp / "obs_fail",
        auto_approve_dry_run=False,
        session_policy={"force_fail_tool": "echo_probe"},
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    orch.execute_approved(rec.assessment_id, pid)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    fail_ok = any(
        a["event_type"] == "tool_execution_failed"
        and (a.get("payload") or {}).get("status") == "FAILED"
        for a in rec.activity
    )
    rows.append(
        _finding(
            area="events.completeness",
            severity="PASS" if fail_ok else "FAIL",
            title="FAILED emits tool_execution_failed with status=FAILED",
            evidence=json.dumps([a for a in rec.activity if "execution" in a["event_type"]]),
            status="PASS" if fail_ok else "FAIL",
        )
    )

    # Cancel before execute
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective="cancel",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=tmp / "obs_cancel",
        auto_approve_dry_run=False,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    orch.cancel_assessment(rec.assessment_id)
    out = orch.execute_approved(rec.assessment_id, pid)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    cancel_events = [a["event_type"] for a in rec.activity]
    rows.append(
        _finding(
            area="events.completeness",
            severity="PASS" if out.get("error") == "cancelled" and "assessment_cancelled" in cancel_events else "GAP",
            title="Cancel before execute blocks and records assessment_cancelled",
            evidence=json.dumps({"out": out, "events": cancel_events, "status": rec.status}),
            status="PASS" if out.get("error") == "cancelled" else "FAIL",
        )
    )

    # Mid-run cancel fidelity (8.16)
    live_src = (ROOT / "research/autonomous_assessment_v1/live_execute.py").read_text(encoding="utf-8")
    post_cancel_fixed = "CANCELLED_AFTER_COMPLETION" in live_src and "cancelled_after" in live_src
    rows.append(
        _finding(
            area="events.completeness",
            severity="PASS" if post_cancel_fixed else "GAP",
            title="Post-subprocess cancel_check marks CANCELLED / CANCELLED_AFTER_COMPLETION (8.16)",
            evidence="live_execute.py sets cancelled_after status + cancelled_by_operator_after_start",
            status=(
                "PASS — cancel after start reflected on ExecutionRecord"
                if post_cancel_fixed
                else "GAP — cancel during/after LIVE run is not reflected as CANCELLED execution status"
            ),
            recommendation=None
            if post_cancel_fixed
            else "If cancel_requested after start, set status=CANCELLED or CANCELLED_AFTER_COMPLETION",
        )
    )

    # Evidence pipeline still runs after TIMEOUT/FAILED
    rows.append(
        _finding(
            area="events.completeness",
            severity="INFO",
            title="Evidence pipeline still runs after TIMEOUT/FAILED",
            evidence="orchestrator always calls run_evidence_intelligence_chain after execution append",
            status="INFO — failed executions still produce candidate findings; verify UNVERIFIABLE/HUMAN_REVIEW paths",
            recommendation="Optionally tag findings with execution_status=TIMEOUT|FAILED in ingest",
        )
    )
    return rows


def main() -> int:
    import os

    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)

    OUT.mkdir(parents=True, exist_ok=True)
    tmp = OUT / "_audit_scratch"
    if tmp.exists():
        # Best-effort cleanup from prior runs (Windows may lock sqlite briefly)
        try:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass
    tmp.mkdir(parents=True, exist_ok=True)
    findings: list[dict[str, Any]] = []
    findings.extend(audit_argument_mapping())
    findings.extend(audit_live_gate())
    findings.extend(audit_cas_integrity(tmp))
    findings.extend(audit_finding_linkage(tmp))
    findings.extend(audit_failure_events(tmp))

    counts = {
        "PASS": sum(1 for f in findings if f["severity"] == "PASS"),
        "INFO": sum(1 for f in findings if f["severity"] == "INFO"),
        "GAP": sum(1 for f in findings if f["severity"] == "GAP"),
        "FAIL": sum(1 for f in findings if f["severity"] == "FAIL"),
    }
    pack = {
        "schema_version": "websec_phase8_15_execution_evidence_audit_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": "offline_only",
        "gpu_inference": False,
        "live_scanners_executed": False,
        "sealed_datasets_modified": False,
        "counts": counts,
        "findings": findings,
        "summary_verdict": (
            "NO_CRITICAL_FAIL"
            if counts["FAIL"] == 0
            else "HAS_FAIL"
        ),
        "gaps_requiring_followup": [f for f in findings if f["severity"] in {"GAP", "FAIL"}],
    }
    (OUT / "EXECUTION_EVIDENCE_AUDIT.json").write_text(
        json.dumps(pack, indent=2, default=str), encoding="utf-8"
    )

    lines = [
        "# Phase 8.15 — Execution & Evidence Integrity Audit",
        "",
        f"**Verdict:** `{pack['summary_verdict']}` (PASS={counts['PASS']} INFO={counts['INFO']} GAP={counts['GAP']} FAIL={counts['FAIL']})",
        "",
        "Offline only — no GPU, no LIVE scanners, sealed datasets untouched.",
        "",
        "## Findings",
        "",
    ]
    for f in findings:
        lines.append(f"### [{f['severity']}] {f['title']}")
        lines.append(f"- **Area:** `{f['area']}`")
        lines.append(f"- **Status:** {f['status']}")
        if f.get("recommendation"):
            lines.append(f"- **Recommendation:** {f['recommendation']}")
        lines.append("")
    lines.append("## Stop")
    lines.append("Audit complete. Remediation of GAPs is a separate task.")
    (OUT / "EXECUTION_EVIDENCE_AUDIT.md").write_text("\n".join(lines), encoding="utf-8")
    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.15 Status

| Metric | Value |
|--------|-------|
| FAIL | {counts['FAIL']} |
| GAP | {counts['GAP']} |
| PASS | {counts['PASS']} |
| INFO | {counts['INFO']} |
| LIVE scanners | false |
| GPU | false |
| Sealed modified | false |

See `EXECUTION_EVIDENCE_AUDIT.md` for details.
""",
        encoding="utf-8",
    )
    print(json.dumps({"verdict": pack["summary_verdict"], "counts": counts}, indent=2))
    return 0 if counts["FAIL"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
