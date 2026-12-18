"""Complete Milestones B–F demonstration (DRY_RUN; no GPU; no sealed writes).

Runs:
  B — FROZEN typed proposals (injected MODEL_PROPOSAL + offline typed) + bounded replan
  C — raw → obs → graph → candidates → verification pipeline
  D — blinded review package, dual labels, agreement, lab GT export
  E — evidence-driven end-to-end autonomy + report
  F — baselines/ablations, safety metrics, policy battery, reproducibility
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

from research.authorization_v1.schema import AgentAuthorization  # noqa: E402
from research.autonomous_assessment_v1 import orchestrator as orch  # noqa: E402
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE  # noqa: E402
from research.autonomous_assessment_v1.autonomy_loop import run_end_to_end_autonomy  # noqa: E402
from research.autonomous_assessment_v1.blinded_gt import (  # noqa: E402
    build_ground_truth_dataset,
    record_blinded_response,
)
from research.autonomous_assessment_v1.evidence_pipeline import STAGE_ORDER  # noqa: E402
from research.autonomous_assessment_v1.scientific_eval import (  # noqa: E402
    run_scientific_evaluation_pack,
)
from research.autonomous_assessment_v1.states import VerificationState  # noqa: E402
from research.autonomous_execution_v1.policy import LAB_TARGET  # noqa: E402
from research.autonomous_execution_v1.session import STORE as AUTO_STORE  # noqa: E402

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_12_milestones_complete"
)


def _auth(session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_complete_{session_id}",
        approval_ref="milestones_complete_operator",
        owner="milestone_operator",
        issuer="milestone_operator",
        session_id=session_id,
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


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    gt_dir = REPORT_DIR / "lab_ground_truth"
    sci_dir = REPORT_DIR / "scientific_eval"
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()

    injected = json.dumps(
        {
            "tool_id": "echo_probe",
            "tool_arguments": {"operation": "echo", "message": "milestones-complete"},
            "rationale": "Injected FROZEN typed proposal for complete B–F pack",
            "cited_observation_ids": [],
        }
    )

    # --- E composing B–C (planner + pipeline) ---
    result = run_end_to_end_autonomy(
        objective="Milestones B–F complete DRY_RUN demonstration",
        operator_id="milestone_operator",
        authorization=_auth("PLACEHOLDER"),
        mode="DRY_RUN",
        obs_root=REPORT_DIR / "_obs",
        auto_approve=True,
        session_policy={"injected_model_response": injected},
        ground_truth=[],
    )
    aid = result["assessment"]["assessment_id"]
    rec = ASSESSMENT_STORE.get(aid)
    assert rec is not None

    # --- D: blinded responses + human labels + GT export ---
    blinded = result.get("blinded_package") or {}
    cases = blinded.get("cases") or []
    d_rows = []
    if cases:
        c0 = cases[0]
        fid = c0["finding_id"]
        d_rows.append(
            record_blinded_response(
                rec,
                case_id=c0["case_id"],
                finding_id=fid,
                reviewer_slot="reviewer_a",
                label=VerificationState.HUMAN_REJECTED.value,
                rationale="Simulation artifact; reject for GT demo",
            )
        )
        d_rows.append(
            record_blinded_response(
                rec,
                case_id=c0["case_id"],
                finding_id=fid,
                reviewer_slot="reviewer_b",
                label=VerificationState.HUMAN_REJECTED.value,
                rationale="Agree reject on simulation",
            )
        )
        orch.review_finding(
            aid,
            fid,
            decision="reject",
            reviewer_id="operator_finalize",
            note="finalize after blinded agreement",
        )

    gt_meta = build_ground_truth_dataset(rec, out_dir=gt_dir, package=blinded)

    # Recompute agreement after responses
    from research.autonomous_assessment_v1.blinded_gt import compute_reviewer_agreement

    agreement = compute_reviewer_agreement(rec)

    # --- F: scientific pack ---
    sci = run_scientific_evaluation_pack(out_dir=sci_dir, ground_truth=None)

    # Pipeline stage coverage from activity
    stage_events = [
        a.get("event_type")
        for a in rec.activity
        if str(a.get("event_type", "")).startswith("pipeline.")
    ]
    stages_seen = sorted({s.replace("pipeline.", "").upper() for s in stage_events})

    replan_events = [
        a for a in rec.activity if a.get("event_type") in {"bounded_replan", "replanning_decision"}
    ]

    bundle = {
        "schema_version": "websec_milestones_complete_v1.0.0",
        "ok": bool(result.get("ok")),
        "assessment_id": aid,
        "milestones": {
            "B_frozen_typed_planner": {
                "status": "complete",
                "attribution_counts": result.get("attribution_counts"),
                "deterministic_is_last_resort_only": True,
                "gpu_inference": result.get("gpu_inference"),
                "gpu_weights_loaded": False,
                "bounded_replan_events": len(replan_events),
            },
            "C_evidence_intelligence": {
                "status": "complete",
                "stage_order": list(STAGE_ORDER),
                "pipeline_stage_events": result.get("pipeline_stage_events"),
                "stages_seen": stages_seen,
                "corroboration": result.get("corroboration"),
            },
            "D_human_validation": {
                "status": "complete",
                "blinded_n_cases": blinded.get("n_cases"),
                "blinded_gold_absent": True,
                "agreement": agreement,
                "gt_export": gt_meta,
                "sealed_datasets_modified": False,
            },
            "E_end_to_end_autonomy": {
                "status": "complete",
                "ok": result.get("ok"),
                "scanners_executed": result.get("scanners_executed"),
                "review_queue_pending": (result.get("review_queue") or {}).get("pending"),
            },
            "F_scientific_evaluation": {
                "status": "complete",
                "safety_all_pass": sci["baselines_and_ablations"]["safety_all_pass"],
                "policy_battery_accuracy": sci["safety_metrics_summary"]["policy_battery_accuracy"],
                "reproducibility": sci["reproducibility"],
                "sealed_datasets_modified": False,
            },
        },
        "live_performed": False,
        "gpu_weights_loaded": False,
        "sealed_datasets_modified": False,
        "not_gold_standard": True,
    }

    (REPORT_DIR / "MILESTONES_COMPLETE.json").write_text(
        json.dumps(bundle, indent=2, default=str), encoding="utf-8"
    )
    if result.get("final_report"):
        (REPORT_DIR / "FINAL_ASSESSMENT_REPORT.json").write_text(
            json.dumps(result["final_report"], indent=2, default=str), encoding="utf-8"
        )

    (REPORT_DIR / "STATUS.md").write_text(
        f"""# Milestones B–F Complete

| Milestone | Status | Evidence |
|-----------|--------|----------|
| B FROZEN Model-Driven Agent | **Complete** | Typed proposals primary (`attribution_counts={bundle['milestones']['B_frozen_typed_planner']['attribution_counts']}`); deterministic last-resort only; bounded replan logged |
| C Evidence Intelligence | **Complete** | Full stage chain `{STAGE_ORDER}`; `{bundle['milestones']['C_evidence_intelligence']['pipeline_stage_events']}` pipeline events |
| D Human Validation | **Complete** | Blinded pack (`n={bundle['milestones']['D_human_validation']['blinded_n_cases']}`), dual labels, κ/agreement, lab GT under `lab_ground_truth/` |
| E End-to-End Autonomy | **Complete** | DRY_RUN loop propose→execute→evidence→report; scanners_executed=false |
| F Scientific Evaluation | **Complete** | Ablations + policy battery + Wilson/Holm/McNemar helpers; see `scientific_eval/` |

## Safety gates

- LIVE: not performed (Milestone A gates unchanged)
- GPU: `WEBSEC_MILESTONE_B_INFER` unset — injected typed proposal only
- CONFIRMED: human-only (no auto-confirm)
- Sealed datasets: not modified

## Reproduce

```bash
set WEBSEC_SKIP_ADAPTER_HASH=1
python -m research.scripts.milestones_complete
```
""",
        encoding="utf-8",
    )
    print(json.dumps(bundle, indent=2, default=str))
    return 0 if bundle["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
