"""Phase 8.18 — Offline end-to-end evidence integrity audit runner.

Builds fixture assessments (no GPU / LIVE / sealed), runs integrity packs,
writes reports under datasets/reports/phase8/task_8_18/.
Does not overwrite Phase 8.17 artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_8_18"


def _write_cas_blob(obs_root: Path, raw: bytes) -> tuple[str, str]:
    """Write a minimal CAS blob+manifest for hash recompute tests."""
    from research.observation_layer_v1.paths import ensure_layout

    root = ensure_layout(obs_root)
    sha = hashlib.sha256(raw).hexdigest()
    blob_dir = root / "cas" / sha[:2] / sha[2:4]
    blob_dir.mkdir(parents=True, exist_ok=True)
    blob = blob_dir / sha
    if not blob.is_file():
        blob.write_bytes(raw)
    manifest = blob_dir / f"{sha}.manifest.json"
    if not manifest.is_file():
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": "websec_artifact_manifest_v1",
                    "sha256": sha,
                    "byte_size": len(raw),
                    "media_type": "application/json",
                    "artifact_ref": f"sha256:{sha}",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    return sha, f"sha256:{sha}"


def _build_fixture(case_dir: Path) -> tuple[object, list[dict]]:
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
    from research.autonomous_assessment_v1.evidence_integrity_audit import snapshot_predictions
    from research.autonomous_assessment_v1.states import VerificationState as VS
    from research.autonomous_assessment_v1.verification import human_review_decision
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE

    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    obs_root = case_dir / "obs"
    rec = ASSESSMENT_STORE.create(
        objective="phase8.18 evidence integrity fixture",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=obs_root,
    )

    # Real CAS blob for finding A
    sha_a, ref_a = _write_cas_blob(
        obs_root, b'{"tool":"echo_probe","fixture":"a","phase":"8.18"}'
    )
    # Real CAS blob for finding B (same tool, distinct evidence)
    sha_b, ref_b = _write_cas_blob(
        obs_root, b'{"tool":"echo_probe","fixture":"b","phase":"8.18"}'
    )
    # Declared sha with no blob (missing artifact)
    sha_missing = "c" * 64

    f_a = AssessmentFinding(
        finding_id="find_exec_a",
        assessment_id=rec.assessment_id,
        title="candidate A",
        tool_id="echo_probe",
        verification_state=VS.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=["obs_a"],
        artifact_sha256s=[sha_a],
        execution_ids=["aex_a"],
        is_simulation=True,
        independent_sources=1,
        system_prediction="POSITIVE",
    )
    f_b = AssessmentFinding(
        finding_id="find_exec_b",
        assessment_id=rec.assessment_id,
        title="candidate B",
        tool_id="echo_probe",
        verification_state=VS.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=["obs_b"],
        artifact_sha256s=[sha_b],
        execution_ids=["aex_b"],
        is_simulation=True,
        independent_sources=1,
        system_prediction="POSITIVE",
    )
    f_c = AssessmentFinding(
        finding_id="find_exec_c",
        assessment_id=rec.assessment_id,
        title="candidate C missing blob",
        tool_id="nmap_scan",
        verification_state=VS.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=["obs_c"],
        artifact_sha256s=[sha_missing],
        execution_ids=["aex_c"],
        is_simulation=True,
        independent_sources=1,
        system_prediction="NEGATIVE",
    )
    # Duplicate of A — distinct id, retained provenance
    f_dup = AssessmentFinding(
        finding_id="find_exec_a_dup",
        assessment_id=rec.assessment_id,
        title="duplicate of A",
        tool_id="echo_probe",
        verification_state=VS.SCANNER_REPORTED.value,
        observation_ids=["obs_a"],
        artifact_sha256s=[sha_a],
        execution_ids=["aex_a_dup"],
        is_simulation=True,
        independent_sources=0,
        duplicate_of="find_exec_a",
        system_prediction="POSITIVE",
    )
    rec.findings.extend([f_a, f_b, f_c, f_dup])

    # Provenance activity for candidates
    for fid, tool in [
        ("find_exec_a", "echo_probe"),
        ("find_exec_b", "echo_probe"),
        ("find_exec_c", "nmap_scan"),
    ]:
        rec.append_activity(
            "evidence_extracted",
            summary=f"Scanner-reported candidate {fid}",
            payload={"finding_id": fid, "state": VS.SCANNER_REPORTED.value},
            tool_id=tool,
        )

    # Real write-proof receipts for A/B; projected receipt for C
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_a",
            "artifact_ref": ref_a,
            "artifact_sha256": sha_a,
            "status": "SUCCESS",
            "is_mock": True,
            "errors": [],
        }
    )
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_b",
            "artifact_ref": ref_b,
            "artifact_sha256": sha_b,
            "status": "SUCCESS",
            "is_mock": True,
            "errors": [],
        }
    )
    # Projected/default — must NOT count as write proof
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_c",
            "artifact_sha256": sha_missing,
            "is_mock": True,
            "projected": True,
        }
    )
    # Orphan projected receipt
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_orphan",
            "artifact_sha256": "d" * 64,
            "is_mock": True,
        }
    )

    pred_snapshot = snapshot_predictions(rec)

    # Human reviews after snapshot (must not mutate system_prediction)
    human_review_decision(
        rec, "find_exec_a", decision="confirm", reviewer_id="op_alpha", note="lab confirm"
    )
    human_review_decision(
        rec, "find_exec_b", decision="reject", reviewer_id="op_alpha", note="lab reject"
    )
    human_review_decision(
        rec, "find_exec_c", decision="confirm", reviewer_id="op_beta", note="lab confirm"
    )

    return rec, pred_snapshot


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)

    OUT.mkdir(parents=True, exist_ok=True)
    case_dir = OUT / "cases" / "fixture_e2e"
    case_dir.mkdir(parents=True, exist_ok=True)

    from research.autonomous_assessment_v1.evidence_integrity_audit import (
        run_end_to_end_integrity_audit,
    )

    rec, pred_snapshot = _build_fixture(case_dir)
    integrity = run_end_to_end_integrity_audit(
        rec,
        out_dir=case_dir / "audit",
        prediction_snapshot=pred_snapshot,
        write_gt_pack=True,
    )

    # Regression micro-cases (withheld scoring, projected CAS)
    micro = _run_micro_cases(OUT / "cases")

    summary = {
        "schema_version": "websec_phase8_18_runner_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "gpu_inference": False,
        "live_scanners_executed": False,
        "sealed_datasets_modified": False,
        "phase_8_17_artifacts_overwritten": False,
        "overall_verdict": integrity.get("overall_verdict"),
        "package_verdicts": integrity.get("package_verdicts"),
        "fixture_assessment_id": rec.assessment_id,
        "fixture_audit_dir": str(case_dir / "audit"),
        "micro_cases": micro,
        "unresolved_gaps": _collect_gaps(integrity, micro),
        "honesty": {
            "independent_expert_validation_claimed": False,
            "vulnerability_detection_accuracy_claimed": False,
            "audit_marks_findings_confirmed": False,
        },
    }
    (OUT / "INTEGRITY_REPORT.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )

    # Top-level human report (aggregate)
    (OUT / "AUDIT_REPORT.md").write_text(
        _top_level_md(summary, integrity),
        encoding="utf-8",
    )
    # Point to fixture linkage / separation / scoring
    for name in (
        "FINDING_OBS_CAS_LINKAGE.json",
        "PRED_VS_HUMAN_SEPARATION.json",
        "SCORING_RECOMPUTE.json",
    ):
        src = case_dir / "audit" / name
        if src.is_file():
            (OUT / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.18 — Evidence Integrity Audit Status

| Metric | Value |
|--------|-------|
| Overall | `{summary['overall_verdict']}` |
| LIVE | false |
| GPU | false |
| Sealed modified | false |
| 8.17 overwritten | false |

See `AUDIT_REPORT.md` and `INTEGRITY_REPORT.json`.
""",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "overall_verdict": summary["overall_verdict"],
                "package_verdicts": summary["package_verdicts"],
                "micro_all_pass": all(c.get("pass") for c in micro),
                "out": str(OUT),
            },
            indent=2,
        )
    )
    # Exit 0 even on PARTIAL (expected with projected/missing artifacts in fixture);
    # exit 1 only on FAIL.
    return 1 if summary["overall_verdict"] == "FAIL" else 0


def _run_micro_cases(cases_root: Path) -> list[dict]:
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
    from research.autonomous_assessment_v1.evidence_integrity_audit import (
        audit_evaluation_correctness,
        audit_evidence_provenance,
        independent_recompute_scores,
    )
    from research.autonomous_assessment_v1.human_gt_metrics import _build_prediction_and_label_rows
    from research.autonomous_assessment_v1.states import VerificationState as VS
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE

    rows: list[dict] = []

    # Micro 1: insufficient labels → withheld, no fabricated P
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    d = cases_root / "micro_withhold"
    rec = ASSESSMENT_STORE.create(
        objective="micro withhold", operator_id="op", mode="DRY_RUN", obs_root=d / "obs"
    )
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_only",
            assessment_id=rec.assessment_id,
            title="only",
            tool_id="echo_probe",
            verification_state=VS.HUMAN_CONFIRMED.value,
            observation_ids=["obs1"],
            artifact_sha256s=["a" * 64],
            execution_ids=["e1"],
            is_simulation=True,
            independent_sources=1,
            confirmed=True,
            human_review_id="hr1",
            system_prediction="POSITIVE",
        )
    )
    preds, labels = _build_prediction_and_label_rows(rec)
    indep = independent_recompute_scores(preds, labels)
    wp5 = audit_evaluation_correctness(rec)
    rows.append(
        {
            "case_id": "micro_withhold",
            "pass": bool(
                indep.get("withheld")
                and indep.get("precision") is None
                and wp5.get("verdict") in {"PASS", "PARTIAL"}
            ),
            "independent": indep,
            "wp5_verdict": wp5.get("verdict"),
        }
    )

    # Micro 2: projected CAS is not write proof
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    d2 = cases_root / "micro_projected_cas"
    rec2 = ASSESSMENT_STORE.create(
        objective="micro projected", operator_id="op", mode="DRY_RUN", obs_root=d2 / "obs"
    )
    rec2.findings.append(
        AssessmentFinding(
            finding_id="find_p",
            assessment_id=rec2.assessment_id,
            title="p",
            tool_id="nmap_scan",
            verification_state=VS.CANDIDATE.value,
            observation_ids=["obs_p"],
            artifact_sha256s=["b" * 64],
            execution_ids=["e_p"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec2.cas_receipts.append(
        {"ok": True, "observation_id": "obs_p", "artifact_sha256": "b" * 64, "is_mock": True}
    )
    wp2 = audit_evidence_provenance(rec2)
    projected_flagged = wp2.get("n_projected_receipts", 0) >= 1
    rows.append(
        {
            "case_id": "micro_projected_cas",
            "pass": projected_flagged and wp2.get("projected_receipts_are_not_write_proof") is True,
            "n_projected": wp2.get("n_projected_receipts"),
            "verdict": wp2.get("verdict"),
        }
    )

    return rows


def _collect_gaps(integrity: dict, micro: list[dict]) -> list[str]:
    gaps = []
    for name, pkg in (integrity.get("packages") or {}).items():
        for item in pkg.get("hard_fails") or []:
            gaps.append(f"{name}:HARD:{item}")
        for item in (pkg.get("soft_issues") or [])[:20]:
            gaps.append(f"{name}:SOFT:{item}")
        for item in pkg.get("unverifiable") or []:
            gaps.append(f"{name}:UNVERIFIABLE:{item}")
    for c in micro:
        if not c.get("pass"):
            gaps.append(f"micro_fail:{c.get('case_id')}")
    return gaps


def _top_level_md(summary: dict, integrity: dict) -> str:
    lines = [
        "# Phase 8.18 — End-to-End Evidence Integrity Audit",
        "",
        f"**Overall verdict:** `{summary.get('overall_verdict')}`",
        "",
        "Offline research validation of prediction → evidence → CAS → finding →",
        "human review → evaluation integrity. This audit does **not** confirm",
        "vulnerabilities and does **not** claim independent expert validation.",
        "",
        "## Package verdicts",
        "",
        "| Work package | Verdict |",
        "|--------------|---------|",
    ]
    for k, v in (summary.get("package_verdicts") or {}).items():
        lines.append(f"| `{k}` | **{v}** |")
    lines.extend(
        [
            "",
            "## Micro cases",
            "",
        ]
    )
    for c in summary.get("micro_cases") or []:
        lines.append(f"- `{c.get('case_id')}`: `{'PASS' if c.get('pass') else 'FAIL'}`")
    lines.extend(
        [
            "",
            "## Unresolved gaps (reported, not invented)",
            "",
        ]
    )
    gaps = summary.get("unresolved_gaps") or []
    if not gaps:
        lines.append("- None recorded.")
    else:
        for g in gaps[:40]:
            lines.append(f"- `{g}`")
        if len(gaps) > 40:
            lines.append(f"- … +{len(gaps) - 40} more (see INTEGRITY_REPORT.json)")
    lines.extend(
        [
            "",
            "## Deliverables",
            "",
            "- `INTEGRITY_REPORT.json` — machine-readable summary",
            "- `AUDIT_REPORT.md` — this report",
            "- `FINDING_OBS_CAS_LINKAGE.json`",
            "- `PRED_VS_HUMAN_SEPARATION.json`",
            "- `SCORING_RECOMPUTE.json`",
            "- `cases/fixture_e2e/audit/` — full package detail",
            "",
            "## Honesty",
            "",
            "- Projected CAS receipts ≠ successful artifact writes",
            "- Human confirmation remains human-only",
            "- Phase 8.17 artifacts not overwritten",
            "",
        ]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
