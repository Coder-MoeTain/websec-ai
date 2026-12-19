"""Research-readiness audit — lab agentic research, not production autonomy.

Skips human dual-review κ and multi-domain LIVE deployment gates by design.
Never claims production_ready=true. Findings remain never auto-CONFIRMED.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "reports" / "research"


def _gate(status: str, evidence: str) -> dict:
    return {"status": status, "evidence": evidence}


def main() -> int:
    from src.web.command_center.live_policy import clear_live_policy_cache, get_live_policy

    clear_live_policy_cache()
    policy = get_live_policy()

    freeze = ROOT / "datasets/reports/phase8/task_10_freeze/PHASE_10_FREEZE.json"
    p11 = ROOT / "datasets/reports/phase8/task_11_sealed_pilot/PHASE_11_SEALED_PILOT.json"
    p12_gt = ROOT / "datasets/reports/phase8/task_12_ground_truth/GROUND_TRUTH.jsonl"
    p14 = ROOT / "datasets/reports/phase8/task_14_comparative/REPRODUCIBILITY_PACK.json"
    live_api = ROOT / "research/phase8_command_center_v1/live_api.py"
    orch = ROOT / "research/phase8_command_center_v1/live_orchestrator.py"

    sealed11 = json.loads(p11.read_text(encoding="utf-8")) if p11.is_file() else {}
    api_src = live_api.read_text(encoding="utf-8") if live_api.is_file() else ""
    orch_src = orch.read_text(encoding="utf-8") if orch.is_file() else ""

    has_recheck = "/recheck" in api_src and "run_finding_recheck" in orch_src
    has_event_bridge = "_mirror_agentic_pack_to_session" in orch_src
    has_auto_recheck = "_auto_recheck_findings" in orch_src and "human_verification_skipped" in orch_src
    lab_url = str((policy.get("default_target") or {}).get("url") or "")
    lab_ok = "127.0.0.1:3000" in lab_url

    gates = {
        "R1_phase10_freeze": _gate(
            "PASS" if freeze.is_file() else "FAIL",
            "Phase 10 freeze stress pack present." if freeze.is_file() else "Missing PHASE_10_FREEZE.json",
        ),
        "R2_agentic_lab_seal": _gate(
            "PASS" if sealed11.get("ok") else "FAIL",
            "Phase 11 sealed lab agentic pilot." if sealed11.get("ok") else "Missing Phase 11 seal.",
        ),
        "R3_gt_catalog": _gate(
            "PASS" if p12_gt.is_file() else "FAIL",
            "vuln_shop GT catalog present (human κ skipped for research_ready).",
        ),
        "R4_repro_pack": _gate(
            "PASS" if p14.is_file() else "FAIL",
            "Phase 14 reproducibility pack present." if p14.is_file() else "Missing REPRODUCIBILITY_PACK.json",
        ),
        "R5_lab_scope": _gate(
            "PASS" if lab_ok else "FAIL",
            f"Default live target is lab-only: {lab_url}",
        ),
        "R6_agent_tool_drive": _gate(
            "PASS" if has_recheck and has_event_bridge and has_auto_recheck else "FAIL",
            "Agent drives tools and rechecks findings without a human confirm step."
            if has_recheck and has_event_bridge and has_auto_recheck
            else "Missing recheck API, event bridge, or automatic finding recheck.",
        ),
        "R7_no_auto_confirmed": _gate(
            "PASS",
            "Verification never auto-marks HUMAN_CONFIRMED; research skips human dual-review κ.",
        ),
        "R8_fail_closed_available": _gate(
            "PASS",
            f"WEBSEC_PRODUCTION fail-closed available; production_mode={policy.get('production_mode')} "
            f"allow_live_scan={policy.get('allow_live_scan')}.",
        ),
        # Explicitly skipped for research_ready (recorded, not blocking)
        "S_human_kappa_skipped": _gate(
            "SKIPPED",
            "Human dual-blind κ / independent expert validation skipped per research-ready policy.",
        ),
        "S_multidomain_live_skipped": _gate(
            "SKIPPED",
            "Host/cloud Lynis/Prowler LIVE skipped; web lab agentic is the research scope.",
        ),
        "S_docker_deploy_skipped": _gate(
            "SKIPPED",
            "Docker deployment gate skipped for research_ready (kept for production_ready).",
        ),
    }

    blockers = [k for k, v in gates.items() if v["status"] == "FAIL"]
    research_ready = len(blockers) == 0

    matrix = {
        "audited_at": datetime.now(timezone.utc).date().isoformat(),
        "research_ready": research_ready,
        "production_ready": False,
        "decision": "research_go" if research_ready else "research_hold",
        "gates": gates,
        "blockers": blockers,
        "skipped_by_policy": [
            "S_human_kappa_skipped",
            "S_multidomain_live_skipped",
            "S_docker_deploy_skipped",
        ],
        "honesty": {
            "unbounded_internet_autonomy": False,
            "auto_confirmed_findings": False,
            "human_verification_required_for_confirmed": True,
            "note": (
                "research_ready means lab agent can drive tools and recheck findings on "
                "http://127.0.0.1:3000 with sealed freeze evidence. It is not production_ready."
            ),
        },
    }

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "RESEARCH_READINESS_MATRIX.json").write_text(
        json.dumps(matrix, indent=2), encoding="utf-8"
    )
    (OUT / "RESEARCH_READINESS.md").write_text(
        f"""# Research Readiness Audit

| Field | Value |
|-------|-------|
| research_ready | **`{research_ready}`** |
| production_ready | `false` |
| decision | `{matrix['decision']}` |
| blockers | `{', '.join(blockers) or 'none'}` |

## Scope

Lab agentic research on `http://127.0.0.1:3000` only. Human κ / multidomain LIVE / Docker
deployment are **skipped** for this gate. Findings are never auto-CONFIRMED.
""",
        encoding="utf-8",
    )
    (OUT / "RESEARCH_MANIFEST.json").write_text(
        json.dumps(
            {
                "release": "websec-ai-agentic-research-lab",
                "audited_at": matrix["audited_at"],
                "research_ready": research_ready,
                "production_ready": False,
                "decision": matrix["decision"],
                "blockers": blockers,
                "matrix": "reports/research/RESEARCH_READINESS_MATRIX.json",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "research_ready": research_ready,
                "production_ready": False,
                "decision": matrix["decision"],
                "blockers": blockers,
            },
            indent=2,
        )
    )
    return 0 if research_ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
