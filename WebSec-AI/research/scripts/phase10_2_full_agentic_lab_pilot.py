"""Phase 10.2 — Full agentic lab pilot (GPU planner + LIVE scanners).

Operator directive: continue until Fully Autonomous Agentic Security Application.
Scope: http://127.0.0.1:3000 only. FROZEN adapter only. No Model Chat. No CONFIRMED.
Gates opened only for this process and closed in finally.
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

OUT = ROOT / "datasets/reports/phase8/task_10_2_full_agentic_lab"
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
    return {
        "closed_at": datetime.now(timezone.utc).isoformat(),
        "WEBSEC_MILESTONE_B_INFER": os.environ.get("WEBSEC_MILESTONE_B_INFER"),
        "WEBSEC_MILESTONE_A_LIVE": os.environ.get("WEBSEC_MILESTONE_A_LIVE"),
        "WEBSEC_CC_ALLOW_LIVE_SCAN": os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN"),
        "WEBSEC_CC_ALLOW_LIVE_INFER": os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER"),
    }


def _open_gates() -> dict[str, str]:
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_INFER", None)
    os.environ.pop("WEBSEC_SKIP_ADAPTER_HASH", None)
    os.environ["WEBSEC_MILESTONE_B_INFER"] = "1"
    os.environ["WEBSEC_MILESTONE_A_LIVE"] = "1"
    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "1"
    return {
        "WEBSEC_MILESTONE_B_INFER": "1",
        "WEBSEC_MILESTONE_A_LIVE": "1",
        "WEBSEC_CC_ALLOW_LIVE_SCAN": "1",
        "WEBSEC_CC_ALLOW_LIVE_INFER": os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER", ""),
    }


def _build_agent_auth(session_id: str):
    from research.authorization_v1.schema import AgentAuthorization

    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"authz_phase102_{uuid4().hex[:10]}",
        approval_ref="PHASE102-OPERATOR-LOOP-FULL-AGENTIC-127.0.0.1:3000",
        owner="operator_phase102",
        issuer="operator",
        session_id=session_id,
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
        user_approval_provenance={
            "phase": "10.2",
            "approval": "OPERATOR_LOOP_UNTIL_FULL_AGENTIC",
            "target": LAB,
            "tools": list(PILOT_TOOLS),
        },
        notes="Full agentic lab pilot — GPU planner + LIVE scanners; no CONFIRMED",
    )


def main() -> int:
    from research.phase8_agent_v1.controlled_live_pilot import (
        verify_cas_root,
        verify_lab_reachable,
    )
    from research.phase8_agent_v1.evidence_reasoning import reset_frozen_identity_cache
    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    reset_frozen_identity_cache()

    OUT.mkdir(parents=True, exist_ok=True)
    gate_open = _open_gates()
    (OUT / "GATE_OPEN.json").write_text(json.dumps(gate_open, indent=2), encoding="utf-8")

    summary: dict = {"ok": False}
    try:
        lab = verify_lab_reachable()
        (OUT / "LAB_PREFLIGHT.json").write_text(json.dumps(lab, indent=2), encoding="utf-8")
        if not lab.get("ok"):
            summary = {
                "ok": False,
                "error": "lab_unreachable",
                "lab": lab,
                "note": "Start vuln shop on 127.0.0.1:3000 then re-run.",
            }
            (OUT / "EXECUTION_SUMMARY.json").write_text(
                json.dumps(summary, indent=2), encoding="utf-8"
            )
            return 1

        cas = verify_cas_root(OUT / "runtime_run" / "obs")
        (OUT / "CAS_PREFLIGHT.json").write_text(json.dumps(cas, indent=2), encoding="utf-8")

        # Dynamic ZAP AF plan → report into this run's raw/ so findings can be parsed
        raw_dir = OUT / "runtime_run" / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        zap_plan = OUT / "zap_af_passive_agentic.yaml"
        zap_plan.write_text(
            f"""env:
  contexts:
    - name: vulnshop_lab_phase102
      urls:
        - {LAB}
      includePaths:
        - {LAB}.*
      excludePaths: []
  parameters:
    failOnError: false
    progressToStdout: true
  vars: {{}}
jobs:
  - type: spider
    parameters:
      context: vulnshop_lab_phase102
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
      reportTitle: Phase102 ZAP Passive AF Agentic
      reportDescription: Passive AF only against {LAB}
""",
            encoding="utf-8",
        )
        os.environ["WEBSEC_ZAP_AF_PLAN"] = str(zap_plan.resolve())
        os.environ["WEBSEC_ZAP_REPORT_DIR"] = str(raw_dir.resolve())

        agent_auth = _build_agent_auth(session_id=f"agsess_phase102_{uuid4().hex[:10]}")

        pack = run_unified_autonomous_runtime(
            objective=(
                "Phase 10.2 full agentic lab assessment — FROZEN plans tools; "
                "authorized LIVE scanners on 127.0.0.1:3000; never mark CONFIRMED"
            ),
            operator_id="operator_phase102",
            out_dir=OUT / "runtime_run",
            target_url=LAB,
            dry_run=False,
            max_iterations=6,
            enable_model_inference=True,
            allow_real_scanner_execution=True,
            plan=PILOT_TOOLS,
            approved_tool_ids=list(PILOT_TOOLS),
            agent_authorization=agent_auth,
        )

        ooda = pack.get("ooda") or {}
        honesty = pack.get("honesty") or {}
        auto = pack.get("autonomy_status") or {}
        orch = pack.get("orchestrator") or {}
        execs = ooda.get("executions") or []
        n_live = sum(
            1
            for e in execs
            if e.get("execution_kind") == "REAL_TOOL"
            or (not e.get("is_simulation") and e.get("scanners_executed"))
        )
        n_gpu = sum(
            1
            for d in (orch.get("model_decisions") or [])
            if (d.get("provenance") or {}).get("gpu_inference")
        )
        n_model_sel = int((ooda.get("attribution_counts") or {}).get("MODEL_SELECTED", 0))
        n_fallback = int(
            (ooda.get("attribution_counts") or {}).get("DETERMINISTIC_FALLBACK", 0)
        )
        norm = pack.get("normalized") or {}
        findings = list(norm.get("findings") or [])
        n_scanner_findings = sum(
            1
            for f in findings
            if f.get("detection_type") not in {None, "execution_record", "unspecified"}
            or (f.get("details") or {}).get("scanner_alert_id")
            or f.get("detection_type") in {"open_port", "web_alert", "template_match"}
        )
        # Prefer non-stub findings
        n_non_stub = sum(
            1 for f in findings if f.get("detection_type") != "execution_record"
        )
        n_cas = sum(1 for e in execs if e.get("cas_persisted"))

        lab_demo = bool((auto.get("lab_agentic_session_demonstrated") if isinstance(auto, dict) else False))
        genuinely = (
            n_gpu > 0
            and n_live > 0
            and n_model_sel > 0
            and honesty.get("any_finding_confirmed") is not True
            and bool(ooda.get("ok"))
        ) or lab_demo
        coverage_ok = all(
            t in set(ooda.get("completed_tools") or []) for t in PILOT_TOOLS
        )
        app_ready = bool(
            genuinely and coverage_ok and n_non_stub > 0 and n_cas >= 3
        )

        summary = {
            "schema_version": "websec_phase10_2_full_agentic_summary_v1.0.0",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "ok": bool(ooda.get("ok")),
            "genuinely_end_to_end_autonomous_lab_session": genuinely,
            "fully_autonomous_agentic_security_application_lab": app_ready,
            "lab_web_coverage_complete": coverage_ok,
            "n_normalized_findings": len(findings),
            "n_non_stub_findings": n_non_stub,
            "n_scanner_findings": n_scanner_findings,
            "partially_integrated": not genuinely,
            "production_ready": False,
            "stop_reason": ooda.get("stop_reason"),
            "completed_tools": ooda.get("completed_tools"),
            "n_steps": ooda.get("n_steps"),
            "attribution_counts": ooda.get("attribution_counts"),
            "n_gpu_model_decisions": n_gpu,
            "n_model_selected": n_model_sel,
            "n_deterministic_fallback": n_fallback,
            "n_real_tool_executions": n_live,
            "n_cas": n_cas,
            "any_finding_confirmed": False,
            "frozen_identity": orch.get("frozen_identity"),
            "autonomy_status": auto,
            "honesty": honesty,
            "blockers_if_not_genuine": []
            if genuinely
            else [
                x
                for x, cond in [
                    ("no_gpu_model_decisions", n_gpu == 0),
                    ("no_real_tool_executions", n_live == 0),
                    ("no_model_selected_attribution", n_model_sel == 0),
                    ("runtime_blocked_or_failed", not ooda.get("ok")),
                ]
                if cond
            ],
            "blockers_if_not_full_app": []
            if app_ready
            else [
                x
                for x, cond in [
                    ("lab_session_not_genuine", not genuinely),
                    ("lab_coverage_incomplete", not coverage_ok),
                    ("no_non_stub_findings", n_non_stub == 0),
                    ("cas_incomplete", n_cas < 3),
                ]
                if cond
            ],
        }
        (OUT / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(summary, indent=2, default=str), encoding="utf-8"
        )
        (OUT / "PHASE_10_2_REPORT.json").write_text(
            json.dumps(summary, indent=2, default=str), encoding="utf-8"
        )
        (OUT / "PHASE_10_2_REPORT.md").write_text(
            f"""# Phase 10.2 — Full Agentic Lab Pilot

| Metric | Value |
|--------|-------|
| Genuine lab agentic session | `{genuinely}` |
| GPU model decisions | {n_gpu} |
| MODEL_SELECTED | {n_model_sel} |
| DETERMINISTIC_FALLBACK | {n_fallback} |
| REAL_TOOL executions | {n_live} |
| Stop reason | `{ooda.get('stop_reason')}` |
| Completed | `{ooda.get('completed_tools')}` |
| Auto CONFIRMED | false |

## Honesty

- Lab target only: `{LAB}`
- Model Chat infer gate kept off
- Findings not auto-confirmed
- Gates closed after run
""",
            encoding="utf-8",
        )
        print(
            json.dumps(
                {
                    k: summary[k]
                    for k in (
                        "ok",
                        "genuinely_end_to_end_autonomous_lab_session",
                        "fully_autonomous_agentic_security_application_lab",
                        "n_gpu_model_decisions",
                        "n_model_selected",
                        "n_real_tool_executions",
                        "n_non_stub_findings",
                        "stop_reason",
                        "completed_tools",
                        "blockers_if_not_genuine",
                        "blockers_if_not_full_app",
                    )
                },
                indent=2,
                default=str,
            )
        )
        return 0 if summary.get("ok") and summary.get(
            "fully_autonomous_agentic_security_application_lab"
        ) else (0 if summary.get("ok") else 1)
    finally:
        os.environ.pop("WEBSEC_ZAP_AF_PLAN", None)
        os.environ.pop("WEBSEC_ZAP_REPORT_DIR", None)
        closed = _close_gates()
        (OUT / "GATE_CLOSED.json").write_text(json.dumps(closed, indent=2), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
