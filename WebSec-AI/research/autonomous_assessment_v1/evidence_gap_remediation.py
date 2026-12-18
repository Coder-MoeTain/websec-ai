"""Phase 8.20 — Minimal evidence-gap remediation (offline).

Resolves concrete Phase 8.18 provenance/replay gaps:
- Inspect missing CAS blobs; restore from alternate raw copies without
  modifying the original source; otherwise preserve missing status.
- Classify write-proof vs projected CAS receipts (projected ≠ persistence).
- Retain orphan receipts in audit output.
- Improve finding→observation→CAS replay linkage from recorded refs only.

No GPU / LIVE scanners / sealed writes / historical evidence overwrites.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.eval_harness import stable_finding_key
from research.autonomous_assessment_v1.evidence_integrity_audit import (
    _cas_blob_path,
    _sha256_file,
    audit_evidence_provenance,
    audit_replay,
    classify_cas_receipt,
    find_alternate_raw_copies,
    probe_blob_recovery,
)
from research.autonomous_execution_v1.events import utc_now
from research.observation_layer_v1.paths import assert_not_sealed, ensure_layout

SCHEMA = "websec_phase8_20_evidence_gap_remediation_v1.0.0"


def restore_cas_blob_from_alternate(
    obs_root: Path,
    sha256: str,
    *,
    source: Path | None = None,
    extra_roots: list[Path] | None = None,
) -> dict[str, Any]:
    """Copy alternate raw bytes into CAS if hashes match. Never modify ``source``.

    - If CAS blob already present and matches → no-op PRESENT.
    - If CAS missing and an alternate hashes to sha → copy into CAS (source untouched).
    - If no alternate → MISSING preserved (not recoverable).
    - Never overwrites an existing mismatched CAS blob.
    """
    sha = str(sha256 or "").strip().lower()
    root = ensure_layout(Path(obs_root))
    assert_not_sealed(root)
    blob = _cas_blob_path(root, sha)

    if blob.is_file():
        actual = _sha256_file(blob)
        if actual == sha:
            return {
                "ok": True,
                "action": "none",
                "status": "ALREADY_PRESENT",
                "declared_sha256": sha,
                "cas_path": str(blob),
                "source_modified": False,
            }
        return {
            "ok": False,
            "action": "refused",
            "status": "CAS_INTEGRITY_MISMATCH",
            "declared_sha256": sha,
            "actual_sha256": actual,
            "cas_path": str(blob),
            "source_modified": False,
            "reason": "refuses_overwrite_mismatched_cas_blob",
        }

    sources = [source] if source is not None else find_alternate_raw_copies(
        root, sha, extra_roots=extra_roots
    )
    if not sources:
        return {
            "ok": True,
            "action": "none",
            "status": "MISSING_PRESERVED",
            "declared_sha256": sha,
            "recoverable": False,
            "source_modified": False,
            "reason": "no_alternate_raw_copy",
        }

    src = Path(sources[0])
    try:
        actual = _sha256_file(src)
    except OSError as exc:
        return {
            "ok": False,
            "action": "failed",
            "status": "SOURCE_UNREADABLE",
            "declared_sha256": sha,
            "source": str(src),
            "source_modified": False,
            "reason": str(exc),
        }
    if actual != sha:
        return {
            "ok": False,
            "action": "refused",
            "status": "SOURCE_HASH_MISMATCH",
            "declared_sha256": sha,
            "actual_sha256": actual,
            "source": str(src),
            "source_modified": False,
        }

    blob.parent.mkdir(parents=True, exist_ok=True)
    # Copy without touching source (shutil.copy2 preserves metadata on dest only)
    shutil.copyfile(src, blob)
    written = _sha256_file(blob)
    if written != sha:
        blob.unlink(missing_ok=True)
        return {
            "ok": False,
            "action": "failed",
            "status": "RESTORE_VERIFY_FAILED",
            "declared_sha256": sha,
            "actual_sha256": written,
            "source": str(src),
            "source_modified": False,
        }

    manifest = blob.parent / f"{sha}.manifest.json"
    if not manifest.is_file():
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": "websec_artifact_manifest_v1",
                    "artifact_ref": f"sha256:{sha}",
                    "sha256": sha,
                    "byte_size": blob.stat().st_size,
                    "media_type": "application/octet-stream",
                    "provenance": {
                        "restored_by": "phase8_20_evidence_gap_remediation",
                        "source_path": str(src),
                        "source_unmodified": True,
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    return {
        "ok": True,
        "action": "restored",
        "status": "RESTORED_FROM_ALTERNATE",
        "declared_sha256": sha,
        "cas_path": str(blob),
        "source": str(src),
        "source_modified": False,
        "artifact_ref": f"sha256:{sha}",
    }


def remediate_assessment_evidence_gaps(
    assessment: AssessmentRecord,
    *,
    out_dir: Path,
    restore_missing: bool = True,
    extra_source_roots: list[Path] | None = None,
) -> dict[str, Any]:
    """Apply minimal Phase 8.20 remediation and write a focused report pack."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts and "websec_independent_v1" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    obs_root = Path(assessment.obs_root) if assessment.obs_root else None
    restore_rows: list[dict[str, Any]] = []
    missing_preserved: list[dict[str, Any]] = []

    # 1) Inspect / restore missing CAS blobs
    seen_shas: set[str] = set()
    for f in assessment.findings:
        for sha in f.artifact_sha256s or []:
            sha = str(sha).strip().lower()
            if not sha or sha in seen_shas:
                continue
            seen_shas.add(sha)
            probe = probe_blob_recovery(obs_root, sha)
            if probe.get("blob_present"):
                restore_rows.append(
                    {
                        "finding_id": stable_finding_key(f),
                        "declared_sha256": sha,
                        **probe,
                        "remediation": {"action": "none", "status": "ALREADY_PRESENT"},
                    }
                )
                continue
            if restore_missing and obs_root is not None and probe.get("recoverable"):
                rem = restore_cas_blob_from_alternate(
                    obs_root, sha, extra_roots=extra_source_roots
                )
                restore_rows.append(
                    {
                        "finding_id": stable_finding_key(f),
                        "declared_sha256": sha,
                        "probe_before": probe,
                        "remediation": rem,
                        "probe_after": probe_blob_recovery(obs_root, sha),
                    }
                )
            else:
                row = {
                    "finding_id": stable_finding_key(f),
                    "declared_sha256": sha,
                    "probe": probe,
                    "remediation": {
                        "action": "none",
                        "status": "MISSING_PRESERVED",
                        "recoverable": bool(probe.get("recoverable")),
                        "source_modified": False,
                    },
                }
                restore_rows.append(row)
                missing_preserved.append(row)

    # 2) Receipt classification — projected never treated as write proof
    receipt_rows = []
    for r in assessment.cas_receipts or []:
        cls = classify_cas_receipt(r)
        sha = str(r.get("artifact_sha256") or "").strip().lower()
        blob_ok = None
        hash_ok = None
        if obs_root is not None and sha:
            blob = _cas_blob_path(obs_root, sha)
            blob_ok = blob.is_file()
            if blob_ok:
                hash_ok = _sha256_file(blob) == sha
        receipt_rows.append(
            {
                "observation_id": r.get("observation_id"),
                "artifact_sha256": sha or None,
                "artifact_ref": r.get("artifact_ref"),
                **cls,
                "blob_present": blob_ok,
                "sha256_match": hash_ok,
                "treated_as_write_proof": bool(cls.get("write_proof"))
                and blob_ok is True
                and hash_ok is True,
            }
        )

    # 3) Orphans retained (via provenance audit)
    provenance = audit_evidence_provenance(assessment)
    orphans = list(provenance.get("orphan_receipts") or [])
    for o in orphans:
        o["retained_in_audit"] = True
        o["deleted"] = False

    # 4) Replay linkage from recorded refs only
    replay = audit_replay(assessment)
    linkage_rows = []
    for f in assessment.findings:
        fid = stable_finding_key(f)
        obs_ids = [str(x).strip() for x in (f.observation_ids or []) if str(x).strip()]
        exec_ids = [str(x).strip() for x in (f.execution_ids or []) if str(x).strip()]
        shas = [str(x).strip().lower() for x in (f.artifact_sha256s or []) if str(x).strip()]
        cas_links = []
        for oid in obs_ids:
            matches = [
                r
                for r in (assessment.cas_receipts or [])
                if str(r.get("observation_id") or "").strip() == oid
            ]
            if not matches:
                cas_links.append(
                    {
                        "observation_id": oid,
                        "link_status": "MISSING_CAS_RECEIPT",
                        "fabricated": False,
                    }
                )
            for m in matches:
                cls = classify_cas_receipt(m)
                cas_links.append(
                    {
                        "observation_id": oid,
                        "receipt_class": cls["class"],
                        "write_proof": cls["write_proof"],
                        "link_status": "RECORDED" if cls["write_proof"] else "RECORDED_PROJECTED",
                        "fabricated": False,
                    }
                )
        for sha in shas:
            probe = probe_blob_recovery(obs_root, sha)
            linkage_rows.append(
                {
                    "finding_id": fid,
                    "execution_ids": exec_ids,
                    "observation_ids": obs_ids,
                    "artifact_sha256": sha,
                    "cas_links": cas_links,
                    "blob_status": probe.get("status"),
                    "blob_present": probe.get("blob_present"),
                    "fabricated": False,
                }
            )

    n_restored = sum(
        1
        for r in restore_rows
        if (r.get("remediation") or {}).get("status") == "RESTORED_FROM_ALTERNATE"
    )
    n_write_proof = sum(1 for r in receipt_rows if r.get("write_proof"))
    n_projected = sum(1 for r in receipt_rows if r.get("projected"))

    pack = {
        "schema_version": SCHEMA,
        "created_at": utc_now(),
        "assessment_id": assessment.assessment_id,
        "offline_only": True,
        "gpu_inference": False,
        "live_scanners": False,
        "sealed_modified": False,
        "historical_evidence_overwritten": False,
        "source_files_modified": False,
        "blob_remediation": restore_rows,
        "n_restored": n_restored,
        "n_missing_preserved": len(missing_preserved),
        "missing_preserved": missing_preserved,
        "receipt_classification": receipt_rows,
        "n_write_proof_receipts": n_write_proof,
        "n_projected_receipts": n_projected,
        "projected_never_write_proof": True,
        "orphan_receipts_retained": True,
        "orphan_receipts": orphans,
        "n_orphan_receipts": len(orphans),
        "replay_linkage": linkage_rows,
        "replay_resolved_links": replay.get("resolved_links"),
        "n_replay_resolved": replay.get("n_resolved_links"),
        "provenance_verdict": provenance.get("verdict"),
        "replay_verdict": replay.get("verdict"),
        "limitations": _limitations(restore_rows, receipt_rows, orphans),
    }

    (out_dir / "REMEDIATION_REPORT.json").write_text(
        json.dumps(pack, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "BLOB_REMEDIATION.json").write_text(
        json.dumps(restore_rows, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "RECEIPT_CLASSIFICATION.json").write_text(
        json.dumps(receipt_rows, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "ORPHAN_RECEIPTS.json").write_text(
        json.dumps(orphans, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "REPLAY_LINKAGE.json").write_text(
        json.dumps(
            {
                "linkage": linkage_rows,
                "resolved_links": replay.get("resolved_links"),
                "fabricated": False,
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )
    (out_dir / "STATUS.md").write_text(_status_md(pack), encoding="utf-8")
    (out_dir / "AUDIT_REPORT.md").write_text(_audit_md(pack), encoding="utf-8")

    assessment.append_activity(
        "evidence_gap_remediation_8_20",
        summary=(
            f"Phase 8.20 remediated restored={n_restored} "
            f"missing_preserved={len(missing_preserved)} orphans={len(orphans)}"
        ),
        payload={
            "n_restored": n_restored,
            "n_missing_preserved": len(missing_preserved),
            "n_orphans": len(orphans),
        },
    )
    return pack


def _limitations(
    restore_rows: list[dict[str, Any]],
    receipt_rows: list[dict[str, Any]],
    orphans: list[dict[str, Any]],
) -> list[str]:
    lim = [
        "Projected CAS receipts are never treated as successful persistence.",
        "Alternate-source restore only copies into CAS; original source files are not modified.",
        "Metadata-only journals/orphans cannot reconstruct missing CAS bytes.",
        "Provenance is never fabricated for missing links.",
    ]
    if any(
        (r.get("remediation") or {}).get("status") == "MISSING_PRESERVED"
        for r in restore_rows
    ):
        lim.append("One or more declared artifact digests remain missing and unrecoverable.")
    if any(r.get("projected") for r in receipt_rows):
        lim.append("Projected/default receipts remain present and are reported as non-proof.")
    if orphans:
        lim.append("Orphan receipts retained for audit; not deleted.")
    return lim


def _status_md(pack: dict[str, Any]) -> str:
    return f"""# Phase 8.20 — Minimal Evidence Gap Remediation

| Metric | Value |
|--------|-------|
| Restored blobs | {pack.get('n_restored')} |
| Missing preserved | {pack.get('n_missing_preserved')} |
| Write-proof receipts | {pack.get('n_write_proof_receipts')} |
| Projected receipts | {pack.get('n_projected_receipts')} |
| Orphans retained | {pack.get('n_orphan_receipts')} |
| Replay resolved links | {pack.get('n_replay_resolved')} |
| Source files modified | false |
| LIVE / GPU | false / false |
"""


def _audit_md(pack: dict[str, Any]) -> str:
    lines = [
        "# Phase 8.20 — Evidence Gap Remediation Report",
        "",
        "Focused remediation of Phase 8.18 provenance/replay gaps only.",
        "",
        "## Results",
        "",
        f"- Restored from alternate: `{pack.get('n_restored')}`",
        f"- Missing preserved: `{pack.get('n_missing_preserved')}`",
        f"- Write-proof receipts: `{pack.get('n_write_proof_receipts')}`",
        f"- Projected receipts (not write proof): `{pack.get('n_projected_receipts')}`",
        f"- Orphan receipts retained: `{pack.get('n_orphan_receipts')}`",
        "",
        "## Limitations",
        "",
    ]
    for lim in pack.get("limitations") or []:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)
