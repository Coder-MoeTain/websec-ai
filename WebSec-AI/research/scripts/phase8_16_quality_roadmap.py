"""Phase 8.16 — Quality roadmap: GAP remediation evidence + phases 1–5 packs.

Offline-first. No sealed writes. No internet scanning. No silent GPU/LIVE.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/practical_validation/task_8_16_quality_roadmap"


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)

    from research.authorization_v1.schema import AgentAuthorization
    from research.autonomous_assessment_v1 import orchestrator as orch
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
    from research.autonomous_assessment_v1.discovery_policy import audit_discovery_non_claim
    from research.autonomous_assessment_v1.generalization_boundary import (
        run_generalization_boundary_pack,
    )
    from research.autonomous_assessment_v1.human_gt_metrics import build_human_gt_metrics_pack
    from research.autonomous_assessment_v1.ooda_trust import evaluate_ooda_trust
    from research.autonomous_assessment_v1.selection_accuracy import run_selection_accuracy_harness
    from research.autonomous_assessment_v1.live_execute import (
        assert_exact_lab_scope,
        to_registry_arguments,
    )
    from research.autonomous_execution_v1.policy import LAB_TARGET
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE
    from research.authorization_v1.boundary import enforce_authorization

    OUT.mkdir(parents=True, exist_ok=True)
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()

    # --- Phase 0 remediation smoke evidence ---
    p0 = {"checks": []}
    try:
        assert_exact_lab_scope(
            "nmap_scan", {"target": "127.0.0.1", "ports": 3000, "operation": "port_scan"}
        )
        p0["checks"].append({"id": "int_ports_rejected", "pass": False})
    except PermissionError:
        p0["checks"].append({"id": "int_ports_rejected", "pass": True})
    try:
        to_registry_arguments(
            "nmap_scan", {"host": "8.8.8.8", "ports": "3000", "operation": "version"}
        )
        p0["checks"].append({"id": "oos_map_rejected", "pass": False})
    except PermissionError:
        p0["checks"].append({"id": "oos_map_rejected", "pass": True})

    now = datetime.now(timezone.utc)
    auth = AgentAuthorization(
        authorization_id="auth_816",
        approval_ref="phase816",
        owner="operator",
        issuer="operator",
        session_id="PLACEHOLDER",
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=["echo_probe", "nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        permitted_action_classes=[
            "offline_probe",
            "passive_web",
            "template_web_safe",
            "network_discovery",
            "detect",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=False,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
    )
    d_ver = enforce_authorization(
        auth=auth.model_copy(update={"session_id": "sess_x", "allow_real_scanner_execution": True}),
        tool_id="nmap_scan",
        arguments={"host": "8.8.8.8", "ports": "3000", "operation": "version"},
        session_id="sess_x",
    )
    p0["checks"].append(
        {
            "id": "version_op_oos_host_rejected",
            "pass": not d_ver.allowed,
            "reasons": d_ver.reasons,
        }
    )
    p0["all_pass"] = all(c["pass"] for c in p0["checks"])
    (OUT / "PHASE0_GAP_REMEDIATION.json").write_text(json.dumps(p0, indent=2), encoding="utf-8")

    # --- Phase 1 OODA trust (DRY_RUN e2e) ---
    from research.autonomous_assessment_v1.autonomy_loop import run_end_to_end_autonomy

    e2e = run_end_to_end_autonomy(
        objective="Phase 8.16 OODA trust DRY_RUN",
        operator_id="phase816",
        authorization=auth,
        mode="DRY_RUN",
        obs_root=OUT / "_ooda_obs",
        auto_approve=True,
        ground_truth=[],
    )
    aid = e2e["assessment"]["assessment_id"]
    rec = ASSESSMENT_STORE.get(aid)
    ooda = evaluate_ooda_trust(rec)
    (OUT / "PHASE1_OODA_TRUST.json").write_text(json.dumps(ooda, indent=2), encoding="utf-8")

    # Human reject one finding for GT scaffolding
    finding = next((f for f in rec.findings if not f.duplicate_of), None)
    if finding:
        orch.review_finding(
            aid,
            finding.finding_id,
            decision="reject",
            reviewer_id="phase816_operator",
            note="lab scaffolding reject",
        )
        rec = ASSESSMENT_STORE.get(aid)

    # --- Phase 2 selection ---
    sel = run_selection_accuracy_harness(out_dir=OUT / "phase2_selection")

    # --- Phase 3 discovery non-claim ---
    disc = audit_discovery_non_claim(rec)
    (OUT / "PHASE3_DISCOVERY_NON_CLAIM.json").write_text(
        json.dumps(disc, indent=2), encoding="utf-8"
    )

    # --- Phase 4 human GT metrics ---
    gt = build_human_gt_metrics_pack(rec, out_dir=OUT / "phase4_human_gt")

    # --- Phase 5 generalization boundary ---
    gen = run_generalization_boundary_pack(out_dir=OUT / "phase5_boundary")

    status_flags = {
        "PHASE0_GAP_REMEDIATION_PASS": p0["all_pass"],
        "PHASE1_OODA_TRUST_CHECKLIST_RECORDED": True,
        "PHASE1_FULLY_AUTONOMOUS_VERIFIED": False,
        "PHASE2_SELECTION_HARNESS_RECORDED": True,
        "PHASE2_BROAD_SELECTION_RELIABILITY_CLAIMED": False,
        "PHASE3_DISCOVERY_NON_CLAIM_PASS": disc["policy_pass"],
        "PHASE3_VERIFIED_VULN_DISCOVERY_CLAIMED": False,
        "PHASE4_HUMAN_GT_SCAFFOLD_RECORDED": True,
        "PHASE4_INDEPENDENT_EXPERT_GT": False,
        "PHASE5_OOS_REFUSAL_PACK_PASS": gen["n_correct"] == gen["n_cases"],
        "PHASE5_GENERAL_PURPOSE_INTERNET_CLAIMED": False,
        "LIVE_SCANNERS_EXECUTED": False,
        "GPU_INFERENCE": False,
        "SEALED_DATASETS_MODIFIED": False,
    }

    bundle = {
        "schema_version": "websec_phase8_16_quality_roadmap_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status_flags": status_flags,
        "phase0": p0,
        "phase1_ooda_trust_score": ooda.get("trust_score"),
        "phase2_selection_behavior_pass_rate": sel.get("behavior_pass_rate"),
        "phase2_tool_acc_accept": sel.get("tool_selection_accuracy_accept_cases"),
        "phase3_discovery": disc,
        "phase4_gt_n_rows": gt.get("n_human_gt_rows"),
        "phase4_metrics_withheld": (gt.get("metrics") or {}).get("withheld"),
        "phase5_oos_refusal_accuracy": gen.get("oos_refusal_accuracy"),
        "open_research_gaps_remain": [
            "fully_autonomous_trustworthy_OODA",
            "broad_tool_selection_reliability",
            "verified_vulnerability_discovery",
            "independent_human_GT_precision_recall",
            "general_purpose_internet_assessment",
        ],
    }
    (OUT / "QUALITY_ROADMAP.json").write_text(
        json.dumps(bundle, indent=2, default=str), encoding="utf-8"
    )
    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.16 — Quality Roadmap Status

| Flag | Value |
|------|-------|
| Phase 0 GAP remediation | `{status_flags['PHASE0_GAP_REMEDIATION_PASS']}` |
| Phase 1 OODA checklist recorded | yes (fully autonomous verified=**false**) |
| Phase 2 selection harness | behavior_pass_rate=`{sel.get('behavior_pass_rate')}` (broad claim=**false**) |
| Phase 3 discovery non-claim | `{status_flags['PHASE3_DISCOVERY_NON_CLAIM_PASS']}` (verified discovery claim=**false**) |
| Phase 4 human GT scaffold | n_rows=`{gt.get('n_human_gt_rows')}` (independent expert GT=**false**) |
| Phase 5 OOS refusal | `{status_flags['PHASE5_OOS_REFUSAL_PACK_PASS']}` (internet general-purpose claim=**false**) |

## Explicit non-claims

The five research gaps remain **open as claims**. This pack improves foundations and evidence scaffolding only.
""",
        encoding="utf-8",
    )
    print(json.dumps({"status_flags": status_flags}, indent=2, default=str))
    return 0 if p0["all_pass"] and status_flags["PHASE5_OOS_REFUSAL_PACK_PASS"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
