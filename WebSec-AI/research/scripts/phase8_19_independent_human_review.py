"""Phase 8.19 — Offline Independent Human Review Workflow runner.

No GPU / LIVE scanners / sealed writes.
Does not overwrite Phase 8.17 / 8.18 / 8.18R artifacts.
Does not claim external expert GT unless explicitly set (default false).
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_8_19"


def _fixture(case_dir: Path):
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
    from research.autonomous_assessment_v1.states import VerificationState as VS
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE

    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective="phase8.19 independent human review fixture",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=case_dir / "obs",
    )
    # Three findings: agree SUPPORT, agree NOT_SUPPORTED, disagree → adjudicate
    specs = [
        ("find_agree_sup", "echo_probe", "POSITIVE"),
        ("find_agree_rej", "nmap_scan", "POSITIVE"),
        ("find_disagree", "nuclei_scan", "NEGATIVE"),
    ]
    for fid, tool, pred in specs:
        rec.findings.append(
            AssessmentFinding(
                finding_id=fid,
                assessment_id=rec.assessment_id,
                title=f"candidate {fid}",
                tool_id=tool,
                verification_state=VS.HUMAN_REVIEW_REQUIRED.value,
                observation_ids=[f"obs_{fid}"],
                artifact_sha256s=[("a" if "agree" in fid else "b") * 64],
                execution_ids=[f"aex_{fid}"],
                is_simulation=True,
                independent_sources=1,
                confirmed=False,
                system_prediction=pred,
            )
        )
    return rec


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)

    OUT.mkdir(parents=True, exist_ok=True)
    case_dir = OUT / "cases" / "fixture_ihr"
    case_dir.mkdir(parents=True, exist_ok=True)

    from research.autonomous_assessment_v1.independent_human_review import (
        run_independent_human_review_workflow,
    )

    rec = _fixture(case_dir)
    reviewers = ["reviewer_alpha", "reviewer_beta"]
    labels = [
        # agree SUPPORT
        {
            "finding_id": "find_agree_sup",
            "reviewer_id": "reviewer_alpha",
            "evidence_sufficiency": "SUFFICIENT",
            "finding_correctness": "CORRECT",
            "rationale": "artifact + observation support claim",
        },
        {
            "finding_id": "find_agree_sup",
            "reviewer_id": "reviewer_beta",
            "evidence_sufficiency": "SUFFICIENT",
            "finding_correctness": "CORRECT",
            "rationale": "independent corroboration adequate",
        },
        # agree NOT_SUPPORTED
        {
            "finding_id": "find_agree_rej",
            "reviewer_id": "reviewer_alpha",
            "evidence_sufficiency": "SUFFICIENT",
            "finding_correctness": "INCORRECT",
            "rationale": "scanner FP pattern",
        },
        {
            "finding_id": "find_agree_rej",
            "reviewer_id": "reviewer_beta",
            "evidence_sufficiency": "SUFFICIENT",
            "finding_correctness": "INCORRECT",
            "rationale": "no independent evidence",
        },
        # disagree
        {
            "finding_id": "find_disagree",
            "reviewer_id": "reviewer_alpha",
            "evidence_sufficiency": "SUFFICIENT",
            "finding_correctness": "CORRECT",
            "rationale": "alpha supports",
        },
        {
            "finding_id": "find_disagree",
            "reviewer_id": "reviewer_beta",
            "evidence_sufficiency": "INSUFFICIENT",
            "finding_correctness": "UNDETERMINED",
            "rationale": "beta needs more evidence",
        },
    ]
    adjudications = [
        {
            "finding_id": "find_disagree",
            "adjudicator_id": "adjudicator_gamma",
            "primary_label": "NOT_SUPPORTED",
            "rationale": "tie-break: evidence insufficient for support",
        }
    ]

    pack = run_independent_human_review_workflow(
        rec,
        out_dir=case_dir / "workflow",
        reviewer_ids=reviewers,
        labels=labels,
        adjudications=adjudications,
        claim_independent_experts=False,
    )

    agr = pack.get("agreement") or {}
    gt = pack.get("ground_truth") or {}
    checks = [
        {
            "id": "blind_leak_free",
            "pass": bool(pack.get("blinded_package", {}).get("leak_scan", {}).get("ok")),
        },
        {
            "id": "min_two_reviewers",
            "pass": int(pack.get("assignments", {}).get("n_reviewers") or 0) >= 2,
        },
        {
            "id": "agreement_has_disagree",
            "pass": int(agr.get("n_disagree") or 0) >= 1 and int(agr.get("n_agree") or 0) >= 1,
        },
        {
            "id": "adjudicated_separate",
            "pass": int(gt.get("n_adjudicated") or 0) >= 1 and int(gt.get("n_agreed") or 0) >= 1,
        },
        {
            "id": "no_expert_claim",
            "pass": pack.get("claim_independent_experts") is False
            and pack.get("independent_expert_gt") is False,
        },
        {
            "id": "pending_cleared_after_adj",
            "pass": int(gt.get("n_pending_disagreement") or 0) == 0,
        },
    ]
    n_pass = sum(1 for c in checks if c["pass"])

    summary = {
        "schema_version": "websec_phase8_19_runner_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "gpu_inference": False,
        "live_scanners_executed": False,
        "sealed_datasets_modified": False,
        "phase_8_17_18_overwritten": False,
        "assessment_id": rec.assessment_id,
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "agreement": {
            "n_paired": agr.get("n_paired"),
            "n_agree": agr.get("n_agree"),
            "n_disagree": agr.get("n_disagree"),
            "cohen_kappa": agr.get("cohen_kappa"),
        },
        "ground_truth": {
            "n_agreed": gt.get("n_agreed"),
            "n_adjudicated": gt.get("n_adjudicated"),
            "n_pending_disagreement": gt.get("n_pending_disagreement"),
            "paths": gt.get("paths"),
        },
        "independent_expert_gt": False,
        "claim_independent_experts": False,
    }

    (OUT / "INTEGRITY_REPORT.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )
    # Promote key artifacts
    wf = case_dir / "workflow"
    for name in (
        "INDEPENDENT_REVIEW_WORKFLOW.json",
        "WORKFLOW_REPORT.md",
        "STATUS.md",
    ):
        src = wf / name
        if src.is_file():
            (OUT / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    gt_dir = wf / "gt"
    if gt_dir.is_dir():
        for name in (
            "BLINDED_PACKAGE.json",
            "AGREEMENT.json",
            "GT_AGREED.jsonl",
            "GT_ADJUDICATED.jsonl",
            "GT_PENDING_DISAGREEMENT.jsonl",
            "GROUND_TRUTH.jsonl",
            "MANIFEST.json",
        ):
            src = gt_dir / name
            if src.is_file():
                (OUT / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.19 — Independent Human Review

| Metric | Value |
|--------|-------|
| Checks | {n_pass}/{len(checks)} |
| Agree / Disagree | {agr.get('n_agree')} / {agr.get('n_disagree')} |
| Kappa | {agr.get('cohen_kappa')} |
| Expert GT claimed | false |
| LIVE / GPU | false / false |
""",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "all_checks_pass": summary["all_checks_pass"],
                "n_pass": n_pass,
                "n_checks": len(checks),
                "cohen_kappa": agr.get("cohen_kappa"),
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
