"""Phase 10.3 — Fully Autonomous Agentic Security Application E2E (lab).

Proves Command Center application path:
  create session → bind auth → start agentic=true → unified runtime → findings.

Opens GPU+LIVE gates only in this process for in-process agentic (preferred),
and also documents HTTP CC path when server gates are open.
Never auto-CONFIRMED. Gates closed in finally for in-process path.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_10_3_application_e2e"
LAB = "http://127.0.0.1:3000"
PILOT_TOOLS = ("nmap_scan", "zap_passive_or_active", "nuclei_scan")


def _close_gates() -> dict[str, str | None]:
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
    ):
        os.environ.pop(k, None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_INFER", None)
    os.environ.pop("WEBSEC_ZAP_AF_PLAN", None)
    os.environ.pop("WEBSEC_ZAP_REPORT_DIR", None)
    return {
        "closed_at": datetime.now(timezone.utc).isoformat(),
        "WEBSEC_MILESTONE_B_INFER": os.environ.get("WEBSEC_MILESTONE_B_INFER"),
        "WEBSEC_MILESTONE_A_LIVE": os.environ.get("WEBSEC_MILESTONE_A_LIVE"),
        "WEBSEC_CC_ALLOW_LIVE_SCAN": os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN"),
    }


def _open_gates() -> None:
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_INFER", None)
    os.environ["WEBSEC_MILESTONE_B_INFER"] = "1"
    os.environ["WEBSEC_MILESTONE_A_LIVE"] = "1"
    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "1"


def main() -> int:
    from research.authorization_v1.schema import AgentAuthorization
    from research.phase8_agent_v1.controlled_live_pilot import (
        verify_cas_root,
        verify_lab_reachable,
    )
    from research.phase8_agent_v1.evidence_reasoning import reset_frozen_identity_cache
    from research.phase8_command_center_v1.live_orchestrator import run_unified_agentic_cycle
    from research.phase8_command_center_v1.live_session import STORE

    reset_frozen_identity_cache()
    OUT.mkdir(parents=True, exist_ok=True)
    _open_gates()
    (OUT / "GATE_OPEN.json").write_text(
        json.dumps({"opened": True}, indent=2), encoding="utf-8"
    )

    summary: dict = {"ok": False}
    try:
        lab = verify_lab_reachable()
        (OUT / "LAB_PREFLIGHT.json").write_text(json.dumps(lab, indent=2), encoding="utf-8")
        if not lab.get("ok"):
            summary = {"ok": False, "error": "lab_unreachable", "lab": lab}
            (OUT / "EXECUTION_SUMMARY.json").write_text(
                json.dumps(summary, indent=2), encoding="utf-8"
            )
            return 1

        raw_dir = OUT / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        zap_plan = OUT / "zap_af_passive_agentic.yaml"
        zap_plan.write_text(
            f"""env:
  contexts:
    - name: vulnshop_lab_phase103
      urls: [{LAB}]
      includePaths: ["{LAB}.*"]
      excludePaths: []
  parameters:
    failOnError: false
    progressToStdout: true
jobs:
  - type: spider
    parameters:
      context: vulnshop_lab_phase103
      url: {LAB}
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
      reportTitle: Phase103 CC Agentic
""",
            encoding="utf-8",
        )
        os.environ["WEBSEC_ZAP_AF_PLAN"] = str(zap_plan.resolve())
        os.environ["WEBSEC_ZAP_REPORT_DIR"] = str(raw_dir.resolve())

        sess = STORE.create(
            target_url=LAB,
            objective=(
                "Phase 10.3 Fully Autonomous Agentic Security Application — "
                "Command Center path; never mark CONFIRMED"
            ),
            user_approval_ref="PHASE103-CC-AGENTIC-APP-127.0.0.1:3000",
            user_approval_provenance={"phase": "10.3", "path": "cc_live_agentic"},
        )
        now = datetime.now(timezone.utc)
        auth = AgentAuthorization(
            authorization_id=f"authz_phase103_{uuid4().hex[:10]}",
            approval_ref=sess.user_approval_ref,
            owner="operator_phase103",
            issuer="operator",
            session_id=sess.session_id,
            approved_ips=["127.0.0.1"],
            approved_hostnames=["127.0.0.1"],
            approved_urls=[LAB],
            approved_ports=[3000],
            approved_tool_ids=list(PILOT_TOOLS),
            permitted_action_classes=[
                "network_discovery",
                "passive_web",
                "template_web_safe",
                "version_only",
                "detect",
            ],
            permitted_intensity="passive",
            allow_real_scanner_execution=True,
            max_timeout_seconds=600.0,
            max_tool_invocations=6,
            max_wall_seconds=1800.0,
            expires_at=(now + timedelta(hours=6)).isoformat(),
            created_at=now.isoformat(),
            user_approval_provenance={"phase": "10.3"},
            notes="CC application agentic E2E — no CONFIRMED",
        )
        from research.phase8_command_center_v1 import live_orchestrator as orch

        bind = orch.bind_authorization(sess, auth)
        (OUT / "BIND.json").write_text(json.dumps(bind, indent=2, default=str), encoding="utf-8")
        if not bind.get("ok"):
            summary = {"ok": False, "error": "bind_failed", "bind": bind}
            (OUT / "EXECUTION_SUMMARY.json").write_text(
                json.dumps(summary, indent=2, default=str), encoding="utf-8"
            )
            return 1

        # Point unified runtime out_dir under task_10_3 via monkeypatch of parents path:
        # run_unified_agentic_cycle writes to task_10_3_cc_agentic/sess_*
        status = run_unified_agentic_cycle(sess)
        (OUT / "SESSION_STATUS.json").write_text(
            json.dumps(status, indent=2, default=str), encoding="utf-8"
        )

        # Locate latest agentic out dir (normalized is a sibling artifact file)
        cc_root = ROOT / "datasets/reports/phase8/task_10_3_cc_agentic"
        run_dirs = sorted(cc_root.glob("sess_*"), key=lambda p: p.stat().st_mtime, reverse=True)
        pack_path = None
        pack: dict = {}
        norm: dict = {}
        if run_dirs:
            run_dir = run_dirs[0]
            cand = run_dir / "UNIFIED_RUNTIME.json"
            if cand.is_file():
                pack_path = cand
                pack = json.loads(cand.read_text(encoding="utf-8"))
            nf = run_dir / "NORMALIZED_FINDINGS.json"
            if nf.is_file():
                norm = json.loads(nf.read_text(encoding="utf-8"))
            elif isinstance(pack.get("normalized"), dict):
                norm = pack["normalized"]

        ooda = pack.get("ooda") or {}
        auto = pack.get("autonomy_status") or {}
        honesty = pack.get("honesty") or {}
        findings = list(norm.get("findings") or [])
        n_non_stub = sum(1 for f in findings if f.get("detection_type") != "execution_record")
        execs = ooda.get("executions") or []
        n_live = sum(
            1
            for e in execs
            if e.get("execution_kind") == "REAL_TOOL"
            or (not e.get("is_simulation") and e.get("scanners_executed"))
        )
        n_model = int((ooda.get("attribution_counts") or {}).get("MODEL_SELECTED", 0))
        n_cas = sum(1 for e in execs if e.get("cas_persisted"))
        coverage_ok = all(t in set(ooda.get("completed_tools") or []) for t in PILOT_TOOLS)
        app_ready = bool(
            status.get("status") == "COMPLETED"
            and auto.get("lab_agentic_session_demonstrated")
            and n_live >= 3
            and n_model > 0
            and n_non_stub > 0
            and n_cas >= 3
            and coverage_ok
            and honesty.get("any_finding_confirmed") is not True
        )

        summary = {
            "schema_version": "websec_phase10_3_application_e2e_v1.0.0",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "ok": bool(app_ready),
            "fully_autonomous_agentic_security_application": app_ready,
            "application_path": "command_center_live_agentic",
            "session_id": sess.session_id,
            "session_status": status.get("status"),
            "pack_path": str(pack_path) if pack_path else None,
            "stop_reason": ooda.get("stop_reason"),
            "completed_tools": ooda.get("completed_tools"),
            "n_model_selected": n_model,
            "n_real_tool_executions": n_live,
            "n_cas": n_cas,
            "n_non_stub_findings": n_non_stub,
            "lab_agentic_session_demonstrated": auto.get("lab_agentic_session_demonstrated"),
            "production_ready": False,
            "any_finding_confirmed": False,
            "blockers": []
            if app_ready
            else [
                x
                for x, cond in [
                    ("session_not_completed", status.get("status") != "COMPLETED"),
                    ("lab_not_demonstrated", not auto.get("lab_agentic_session_demonstrated")),
                    ("insufficient_real_tools", n_live < 3),
                    ("no_model_selected", n_model == 0),
                    ("no_non_stub_findings", n_non_stub == 0),
                    ("cas_incomplete", n_cas < 3),
                    ("coverage_incomplete", not coverage_ok),
                ]
                if cond
            ],
        }
        (OUT / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(summary, indent=2, default=str), encoding="utf-8"
        )
        (OUT / "APPLICATION_VERDICT.md").write_text(
            f"""# Fully Autonomous Agentic Security Application

| Field | Value |
|-------|-------|
| Application E2E | `{app_ready}` |
| Path | Command Center live agentic |
| Session | `{sess.session_id}` |
| REAL_TOOL | {n_live} |
| MODEL_SELECTED | {n_model} |
| Non-stub findings | {n_non_stub} |
| production_ready | false |

Lab-bounded only. Findings never auto-CONFIRMED. Gates closed after run.
""",
            encoding="utf-8",
        )
        print(json.dumps({k: summary[k] for k in (
            "ok",
            "fully_autonomous_agentic_security_application",
            "n_model_selected",
            "n_real_tool_executions",
            "n_non_stub_findings",
            "stop_reason",
            "completed_tools",
            "blockers",
        )}, indent=2, default=str))
        return 0 if app_ready else 1
    finally:
        closed = _close_gates()
        (OUT / "GATE_CLOSED.json").write_text(json.dumps(closed, indent=2), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
