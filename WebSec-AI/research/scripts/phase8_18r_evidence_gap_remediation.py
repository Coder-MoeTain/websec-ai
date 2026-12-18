"""Phase 8.18R — Minimal evidence-gap remediation audit (offline).

Probes missing-blob recovery, classifies write-proof vs projected CAS receipts,
retains orphan receipts, and improves replay linkage reporting.

Does not overwrite Phase 8.17 or Phase 8.18 artifacts.
No GPU / LIVE scanners / training.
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

OUT = ROOT / "datasets/reports/phase8/task_8_18r"


def _write_cas_blob(obs_root: Path, raw: bytes) -> tuple[str, str]:
    from research.observation_layer_v1.paths import ensure_layout

    root = ensure_layout(obs_root)
    sha = hashlib.sha256(raw).hexdigest()
    blob_dir = root / "cas" / sha[:2] / sha[2:4]
    blob_dir.mkdir(parents=True, exist_ok=True)
    blob = blob_dir / sha
    if not blob.is_file():
        blob.write_bytes(raw)
    return sha, f"sha256:{sha}"


def _build_remediation_fixture(case_dir: Path):
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
    from research.autonomous_assessment_v1.evidence_integrity_audit import snapshot_predictions
    from research.autonomous_assessment_v1.states import VerificationState as VS
    from research.autonomous_assessment_v1.verification import human_review_decision
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE
    from research.observation_layer_v1.paths import ensure_layout

    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    obs_root = ensure_layout(case_dir / "obs")
    rec = ASSESSMENT_STORE.create(
        objective="phase8.18R evidence gap remediation",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=obs_root,
    )

    sha_ok, ref_ok = _write_cas_blob(obs_root, b'{"phase":"8.18R","blob":"present"}')
    sha_missing = "c" * 64
    # Metadata-only: orphan journal for a different missing sha (no blob)
    sha_meta = "e" * 64
    (obs_root / "orphans").mkdir(parents=True, exist_ok=True)
    (obs_root / "orphans" / "idem_meta_only.json").write_text(
        json.dumps(
            {
                "phase": "observation_failed",
                "artifact_sha256": sha_meta,
                "orphan_artifact_ref": f"sha256:{sha_meta}",
                "idempotency_key": "idem_meta_only",
                "assessment_id": rec.assessment_id,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    f_ok = AssessmentFinding(
        finding_id="find_ok",
        assessment_id=rec.assessment_id,
        title="ok blob",
        tool_id="echo_probe",
        verification_state=VS.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=["obs_ok"],
        artifact_sha256s=[sha_ok],
        execution_ids=["aex_ok"],
        is_simulation=True,
        independent_sources=1,
        system_prediction="POSITIVE",
    )
    f_missing = AssessmentFinding(
        finding_id="find_missing",
        assessment_id=rec.assessment_id,
        title="missing blob",
        tool_id="nmap_scan",
        verification_state=VS.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=["obs_missing"],
        artifact_sha256s=[sha_missing],
        execution_ids=["aex_missing"],
        is_simulation=True,
        independent_sources=1,
        system_prediction="POSITIVE",
    )
    f_meta = AssessmentFinding(
        finding_id="find_meta",
        assessment_id=rec.assessment_id,
        title="metadata only",
        tool_id="nuclei_scan",
        verification_state=VS.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=["obs_meta"],
        artifact_sha256s=[sha_meta],
        execution_ids=["aex_meta"],
        is_simulation=True,
        independent_sources=1,
        system_prediction="NEGATIVE",
    )
    rec.findings.extend([f_ok, f_missing, f_meta])

    # Activity: one with finding_id, one resolvable via observation_id only
    rec.append_activity(
        "evidence_extracted",
        summary="ok",
        payload={"finding_id": "find_ok", "observation_id": "obs_ok"},
        tool_id="echo_probe",
    )
    rec.append_activity(
        "pipeline.observation_capture",
        summary="obs only link",
        payload={"observation_id": "obs_missing", "execution_id": "aex_missing"},
        tool_id="nmap_scan",
    )
    rec.append_activity(
        "evidence_extracted",
        summary="meta",
        payload={"finding_id": "find_meta"},
        tool_id="nuclei_scan",
    )

    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_ok",
            "artifact_ref": ref_ok,
            "artifact_sha256": sha_ok,
            "status": "SUCCESS",
            "is_mock": True,
        }
    )
    # Projected — not write proof
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_missing",
            "artifact_sha256": sha_missing,
            "is_mock": True,
            "projected": True,
        }
    )
    # Orphan projected receipt — retained
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_orphan_keep",
            "artifact_sha256": "d" * 64,
            "is_mock": True,
        }
    )

    snap = snapshot_predictions(rec)
    human_review_decision(rec, "find_ok", decision="confirm", reviewer_id="op")
    human_review_decision(rec, "find_missing", decision="reject", reviewer_id="op")
    human_review_decision(rec, "find_meta", decision="confirm", reviewer_id="op")
    return rec, snap, {"sha_ok": sha_ok, "sha_missing": sha_missing, "sha_meta": sha_meta}


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)

    OUT.mkdir(parents=True, exist_ok=True)
    case_dir = OUT / "cases" / "remediation_fixture"
    case_dir.mkdir(parents=True, exist_ok=True)

    from research.autonomous_assessment_v1.evidence_integrity_audit import (
        audit_evidence_provenance,
        audit_replay,
        probe_blob_recovery,
        run_end_to_end_integrity_audit,
    )

    rec, snap, shas = _build_remediation_fixture(case_dir)
    integrity = run_end_to_end_integrity_audit(
        rec,
        out_dir=case_dir / "audit",
        prediction_snapshot=snap,
        write_gt_pack=True,
    )
    wp2 = audit_evidence_provenance(rec)
    wp6 = audit_replay(rec)

    recovery_summary = {
        "sha_ok": probe_blob_recovery(Path(rec.obs_root), shas["sha_ok"]),
        "sha_missing": probe_blob_recovery(Path(rec.obs_root), shas["sha_missing"]),
        "sha_meta": probe_blob_recovery(Path(rec.obs_root), shas["sha_meta"]),
    }

    checks = [
        {
            "id": "present_blob_recoverable",
            "pass": recovery_summary["sha_ok"].get("status") == "PRESENT"
            and recovery_summary["sha_ok"].get("recoverable") is True,
        },
        {
            "id": "missing_blob_not_recoverable",
            "pass": recovery_summary["sha_missing"].get("status") == "NOT_RECOVERABLE"
            and recovery_summary["sha_missing"].get("recoverable") is False,
        },
        {
            "id": "metadata_only_not_recoverable",
            "pass": recovery_summary["sha_meta"].get("status")
            == "METADATA_ONLY_NOT_RECOVERABLE"
            and recovery_summary["sha_meta"].get("recoverable") is False,
        },
        {
            "id": "write_proof_separated",
            "pass": int(wp2.get("n_write_proof_receipts") or 0) >= 1
            and int(wp2.get("n_projected_receipts") or 0) >= 1,
        },
        {
            "id": "orphan_retained",
            "pass": bool(wp2.get("orphan_receipts_retained"))
            and int(wp2.get("n_orphan_receipts") or 0) >= 1
            and all(o.get("retained_in_audit") for o in (wp2.get("orphan_receipts") or [])),
        },
        {
            "id": "replay_obs_linkage",
            "pass": any(
                r.get("resolved_via") == "observation_id"
                for r in (wp6.get("resolved_links") or [])
            ),
        },
    ]
    n_pass = sum(1 for c in checks if c["pass"])

    summary = {
        "schema_version": "websec_phase8_18r_remediation_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "gpu_inference": False,
        "live_scanners_executed": False,
        "sealed_datasets_modified": False,
        "phase_8_17_overwritten": False,
        "phase_8_18_overwritten": False,
        "overall_verdict": integrity.get("overall_verdict"),
        "package_verdicts": integrity.get("package_verdicts"),
        "remediation_checks": checks,
        "n_checks": len(checks),
        "n_pass": n_pass,
        "all_checks_pass": n_pass == len(checks),
        "blob_recovery": recovery_summary,
        "orphan_receipts": wp2.get("orphan_receipts"),
        "receipt_classifications": wp2.get("receipt_classifications"),
        "replay_resolved_links": wp6.get("resolved_links"),
        "honesty": {
            "recovery_writes_performed": False,
            "projected_treated_as_write_proof": False,
            "orphans_dropped": False,
            "independent_expert_validation_claimed": False,
            "audit_marks_findings_confirmed": False,
        },
    }

    (OUT / "INTEGRITY_REPORT.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )
    for name in (
        "FINDING_OBS_CAS_LINKAGE.json",
        "PRED_VS_HUMAN_SEPARATION.json",
        "SCORING_RECOMPUTE.json",
        "AUDIT_REPORT.md",
    ):
        src = case_dir / "audit" / name
        if src.is_file():
            (OUT / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    (OUT / "BLOB_RECOVERY.json").write_text(
        json.dumps(recovery_summary, indent=2, default=str), encoding="utf-8"
    )
    (OUT / "AUDIT_REPORT.md").write_text(
        _md(summary),
        encoding="utf-8",
    )
    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.18R — Evidence Gap Remediation

| Metric | Value |
|--------|-------|
| Fixture overall | `{summary['overall_verdict']}` |
| Remediation checks | {n_pass}/{len(checks)} |
| LIVE | false |
| GPU | false |
| Recovery writes | false |
| 8.17/8.18 overwritten | false |
""",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "all_checks_pass": summary["all_checks_pass"],
                "n_pass": n_pass,
                "n_checks": len(checks),
                "overall_verdict": summary["overall_verdict"],
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


def _md(summary: dict) -> str:
    lines = [
        "# Phase 8.18R — Minimal Evidence Gap Remediation",
        "",
        f"**Remediation checks:** `{summary.get('n_pass')}/{summary.get('n_checks')}`",
        f"**Fixture overall verdict:** `{summary.get('overall_verdict')}`",
        "",
        "Offline-only. Does not perform recovery writes. Projected CAS ≠ write proof.",
        "Orphan receipts retained. No independent expert / accuracy claims.",
        "",
        "## Checks",
        "",
    ]
    for c in summary.get("remediation_checks") or []:
        lines.append(f"- `{c['id']}`: `{'PASS' if c['pass'] else 'FAIL'}`")
    lines.extend(
        [
            "",
            "## Blob recovery",
            "",
        ]
    )
    for k, v in (summary.get("blob_recovery") or {}).items():
        lines.append(
            f"- `{k}`: status=`{v.get('status')}` recoverable=`{v.get('recoverable')}`"
        )
    lines.extend(
        [
            "",
            "## Notes",
            "",
            "- Missing content-addressed blobs are not recoverable from metadata alone.",
            "- Orphan receipts remain in the audit pack (`retained_in_audit`).",
            "- Replay resolves finding links via `finding_id`, `observation_id`, or `execution_id`.",
            "",
        ]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
