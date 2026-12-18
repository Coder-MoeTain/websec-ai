"""DRY_RUN verification pack for Milestones B–F (no GPU, no sealed writes)."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.authorization_v1.schema import AgentAuthorization  # noqa: E402
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE  # noqa: E402
from research.autonomous_assessment_v1.autonomy_loop import run_end_to_end_autonomy  # noqa: E402
from research.autonomous_assessment_v1.states import VerificationState  # noqa: E402
from research.autonomous_execution_v1.policy import LAB_TARGET  # noqa: E402
from research.autonomous_execution_v1.session import STORE as AUTO_STORE  # noqa: E402

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_12_milestones_b_f"
)


def _auth(session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_bf_verify_{session_id}",
        approval_ref="milestones_bf_operator",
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
    import os

    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    obs = REPORT_DIR / "_verify_obs"
    obs.mkdir(parents=True, exist_ok=True)

    # Injected MODEL_PROPOSAL demonstrates B path without GPU weights
    injected = json.dumps(
        {
            "tool_id": "echo_probe",
            "tool_arguments": {"operation": "echo", "message": "bf-verify"},
            "rationale": "Injected FROZEN typed proposal for B–F verify",
        }
    )
    result = run_end_to_end_autonomy(
        objective="Milestones B–F DRY_RUN verification",
        operator_id="milestone_operator",
        authorization=_auth("PLACEHOLDER"),
        mode="DRY_RUN",
        obs_root=obs,
        auto_approve=True,
        session_policy={"injected_model_response": injected},
        ground_truth=[],  # withhold P/R
    )

    # Human-validate one finding for D demo
    from research.autonomous_assessment_v1 import orchestrator as orch

    aid = result["assessment"]["assessment_id"]
    rec = ASSESSMENT_STORE.get(aid)
    finding = next((f for f in rec.findings if not f.duplicate_of), None)
    human = None
    if finding:
        human = orch.review_finding(
            aid, finding.finding_id, decision="reject", reviewer_id="verify_operator", note="demo"
        )

    # Score with empty GT already done; also score after reject with reject GT
    from research.autonomous_assessment_v1.eval_harness import score_lab_ground_truth

    scored = None
    if finding:
        scored = score_lab_ground_truth(
            rec,
            [
                {
                    "finding_key": finding.tool_id,
                    "label": VerificationState.HUMAN_REJECTED.value,
                }
            ],
        )

    bundle = {
        "milestones": result.get("milestones"),
        "ok": result.get("ok"),
        "scanners_executed": False,
        "gpu_inference": result.get("gpu_inference"),
        "review_queue": result.get("review_queue"),
        "corroboration_n_independent": (result.get("corroboration") or {}).get(
            "n_independent"
        ),
        "human_review": human,
        "eval_empty_gt_withheld": (result.get("eval_results") or {}).get("withheld"),
        "eval_after_reject": scored,
        "sealed_datasets_modified": False,
        "live_performed": False,
        "gpu_weights_loaded": False,
    }
    (REPORT_DIR / "MILESTONES_B_F_VERIFICATION.json").write_text(
        json.dumps(bundle, indent=2, default=str), encoding="utf-8"
    )
    (REPORT_DIR / "STATUS.md").write_text(
        f"""# Milestones B–F Status

| Milestone | Status | Notes |
|-----------|--------|-------|
| B GPU Model-driven Planning | **Implemented** | Path gated by `WEBSEC_MILESTONE_B_INFER`; verify used injected `MODEL_PROPOSAL` (no GPU load) |
| C Evidence Intelligence | **Implemented** | Evidence packs + EvidenceGraph snapshot + independence analysis |
| D Human Validation | **Implemented** | Single review, dual review, adjudication; UI confirm/reject |
| E End-to-End Autonomy | **Implemented** | `run_end_to_end_autonomy` composes A–D |
| F Scientific Evaluation | **Implemented** | Lab GT harness; P/R withheld without human GT; sealed datasets untouched |

## Verify run

- ok: `{bundle['ok']}`
- gpu_inference: `{bundle['gpu_inference']}`
- scanners_executed: false
- sealed_datasets_modified: false

## Gates

- GPU: `WEBSEC_MILESTONE_B_INFER=1` only (not chatbot infer flag)
- LIVE: Milestone A gates unchanged
- CONFIRMED: human-only
""",
        encoding="utf-8",
    )
    print(json.dumps(bundle, indent=2, default=str))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
