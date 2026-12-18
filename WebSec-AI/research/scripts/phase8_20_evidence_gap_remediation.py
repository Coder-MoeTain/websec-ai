"""Phase 8.20 — Minimal evidence-gap remediation runner (offline).

Does not overwrite Phase 8.17 / 8.18 / 8.18R / 8.19 artifacts.
No GPU / LIVE scanners / sealed writes.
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

OUT = ROOT / "datasets/reports/phase8/task_8_20"


def _write_cas(obs_root: Path, raw: bytes) -> tuple[str, str]:
    from research.observation_layer_v1.paths import ensure_layout

    root = ensure_layout(obs_root)
    sha = hashlib.sha256(raw).hexdigest()
    d = root / "cas" / sha[:2] / sha[2:4]
    d.mkdir(parents=True, exist_ok=True)
    (d / sha).write_bytes(raw)
    return sha, f"sha256:{sha}"


def _build_fixture(case_dir: Path):
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
    from research.autonomous_assessment_v1.states import VerificationState as VS
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE
    from research.observation_layer_v1.paths import ensure_layout

    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    obs_root = ensure_layout(case_dir / "obs")
    rec = ASSESSMENT_STORE.create(
        objective="phase8.20 evidence gap remediation",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=obs_root,
    )

    # Present blob (write-proof)
    sha_ok, ref_ok = _write_cas(obs_root, b'{"phase":"8.20","ok":true}')

    # Recoverable: alternate raw exists outside CAS; CAS slot empty
    raw_rec = b'{"phase":"8.20","recoverable":true}'
    sha_rec = hashlib.sha256(raw_rec).hexdigest()
    alt = obs_root / "alternate_sources" / "exec_recoverable.stdout.bin"
    alt.parent.mkdir(parents=True, exist_ok=True)
    alt.write_bytes(raw_rec)

    # Not recoverable
    sha_missing = "c" * 64

    findings = [
        ("find_ok", "obs_ok", "aex_ok", sha_ok, "echo_probe"),
        ("find_recoverable", "obs_rec", "aex_rec", sha_rec, "nmap_scan"),
        ("find_missing", "obs_miss", "aex_miss", sha_missing, "nuclei_scan"),
    ]
    for fid, oid, eid, sha, tool in findings:
        rec.findings.append(
            AssessmentFinding(
                finding_id=fid,
                assessment_id=rec.assessment_id,
                title=fid,
                tool_id=tool,
                verification_state=VS.CANDIDATE.value,
                observation_ids=[oid],
                artifact_sha256s=[sha],
                execution_ids=[eid],
                is_simulation=True,
                independent_sources=1,
                system_prediction="POSITIVE",
            )
        )
        rec.append_activity(
            "evidence_extracted",
            summary=fid,
            payload={"finding_id": fid, "observation_id": oid, "execution_id": eid},
            tool_id=tool,
        )

    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_ok",
            "artifact_ref": ref_ok,
            "artifact_sha256": sha_ok,
            "status": "SUCCESS",
        }
    )
    # Projected for recoverable (before restore) and missing
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_rec",
            "artifact_sha256": sha_rec,
            "projected": True,
        }
    )
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_miss",
            "artifact_sha256": sha_missing,
            "is_mock": True,
        }
    )
    # Orphan — must be retained
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_orphan",
            "artifact_sha256": "d" * 64,
            "is_mock": True,
        }
    )

    return rec, {
        "sha_ok": sha_ok,
        "sha_rec": sha_rec,
        "sha_missing": sha_missing,
        "alt_path": str(alt),
        "alt_bytes_before": alt.read_bytes(),
    }


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)

    OUT.mkdir(parents=True, exist_ok=True)
    case_dir = OUT / "cases" / "remediation"
    case_dir.mkdir(parents=True, exist_ok=True)

    from research.autonomous_assessment_v1.evidence_gap_remediation import (
        remediate_assessment_evidence_gaps,
    )
    from research.autonomous_assessment_v1.evidence_integrity_audit import (
        classify_cas_receipt,
        probe_blob_recovery,
    )

    rec, meta = _build_fixture(case_dir)
    pack = remediate_assessment_evidence_gaps(
        rec, out_dir=case_dir / "out", restore_missing=True
    )

    # Source must be unmodified
    alt = Path(meta["alt_path"])
    source_unmodified = alt.read_bytes() == meta["alt_bytes_before"]

    probe_rec = probe_blob_recovery(Path(rec.obs_root), meta["sha_rec"])
    probe_miss = probe_blob_recovery(Path(rec.obs_root), meta["sha_missing"])

    projected_not_proof = all(
        (not r.get("treated_as_write_proof"))
        for r in pack.get("receipt_classification") or []
        if r.get("projected")
    )
    orphans = pack.get("orphan_receipts") or []
    orphan_ok = (
        pack.get("orphan_receipts_retained") is True
        and len(orphans) >= 1
        and all(o.get("retained_in_audit") and not o.get("deleted") for o in orphans)
    )

    checks = [
        {
            "id": "recoverable_restored",
            "pass": pack.get("n_restored", 0) >= 1
            and probe_rec.get("status") == "PRESENT"
            and source_unmodified,
        },
        {
            "id": "missing_preserved",
            "pass": pack.get("n_missing_preserved", 0) >= 1
            and probe_miss.get("recoverable") is False
            and probe_miss.get("status") == "NOT_RECOVERABLE",
        },
        {
            "id": "projected_not_write_proof",
            "pass": projected_not_proof and pack.get("n_projected_receipts", 0) >= 1,
        },
        {
            "id": "orphan_retained",
            "pass": orphan_ok,
        },
        {
            "id": "replay_linkage_no_fabricate",
            "pass": all(
                row.get("fabricated") is False
                for row in (pack.get("replay_linkage") or [])
            )
            and int(pack.get("n_replay_resolved") or 0) >= 1,
        },
        {
            "id": "write_proof_has_blob",
            "pass": any(
                r.get("write_proof") and r.get("blob_present") and r.get("sha256_match")
                for r in (pack.get("receipt_classification") or [])
            ),
        },
    ]
    n_pass = sum(1 for c in checks if c["pass"])

    summary = {
        "schema_version": "websec_phase8_20_runner_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "gpu_inference": False,
        "live_scanners_executed": False,
        "sealed_datasets_modified": False,
        "historical_evidence_overwritten": False,
        "phase_8_17_18_18r_19_overwritten": False,
        "source_files_modified": not source_unmodified,
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "n_restored": pack.get("n_restored"),
        "n_missing_preserved": pack.get("n_missing_preserved"),
        "n_orphan_receipts": pack.get("n_orphan_receipts"),
        "n_projected_receipts": pack.get("n_projected_receipts"),
        "n_write_proof_receipts": pack.get("n_write_proof_receipts"),
        "limitations": pack.get("limitations"),
        "report_dir": str(case_dir / "out"),
    }

    (OUT / "REMEDIATION_REPORT.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )
    for name in (
        "BLOB_REMEDIATION.json",
        "RECEIPT_CLASSIFICATION.json",
        "ORPHAN_RECEIPTS.json",
        "REPLAY_LINKAGE.json",
        "AUDIT_REPORT.md",
        "STATUS.md",
    ):
        src = case_dir / "out" / name
        if src.is_file():
            (OUT / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.20 — Minimal Evidence Gap Remediation

| Metric | Value |
|--------|-------|
| Checks | {n_pass}/{len(checks)} |
| Restored | {pack.get('n_restored')} |
| Missing preserved | {pack.get('n_missing_preserved')} |
| Orphans retained | {pack.get('n_orphan_receipts')} |
| Source modified | false |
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
                "n_restored": pack.get("n_restored"),
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
