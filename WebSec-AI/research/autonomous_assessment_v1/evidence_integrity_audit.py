"""Phase 8.18 / 8.18R — End-to-end evidence integrity audit (offline).

Verifies prediction immutability, CAS/evidence provenance, finding identity,
human-review isolation, evaluation correctness, and activity replay.

Phase 8.18R adds: missing-blob recovery probes, explicit write-proof vs projected
receipt classification, retained orphan receipts, and improved replay linkage.

Never marks findings CONFIRMED. Never invents missing hashes/timestamps/reviewers.
Never writes sealed evaluation trees. Offline only — does not perform recovery writes.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Literal

from research.autonomous_assessment_v1.assessment import AssessmentFinding, AssessmentRecord
from research.autonomous_assessment_v1.eval_harness import (
    MIN_HUMAN_LABELS_FOR_METRICS,
    score_lab_ground_truth,
    stable_finding_key,
)
from research.autonomous_assessment_v1.human_gt_metrics import (
    _build_prediction_and_label_rows,
    _wilson_for_precision,
    build_human_gt_metrics_pack,
)
from research.autonomous_assessment_v1.states import VerificationState
from research.eval.ablation_stats_plan import wilson_interval

Verdict = Literal["PASS", "PARTIAL", "FAIL", "NOT_VERIFIABLE"]

SCHEMA = "websec_phase8_18_evidence_integrity_v1.1.0"
SCHEMA_RECOVERY = "websec_phase8_18r_blob_recovery_v1.0.0"


def _verdict_from_issues(
    *,
    hard_fails: list[str],
    soft_issues: list[str],
    unverifiable: list[str],
    checks_ran: bool,
) -> Verdict:
    if hard_fails:
        return "FAIL"
    if not checks_ran:
        return "NOT_VERIFIABLE"
    if soft_issues or unverifiable:
        return "PARTIAL"
    return "PASS"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _cas_blob_path(obs_root: Path, sha256: str) -> Path:
    digest = sha256.lower()
    return obs_root / "cas" / digest[:2] / digest[2:4] / digest


def _is_projected_cas_receipt(receipt: dict[str, Any]) -> bool:
    """Projected/default CAS receipts are not proof of a successful artifact write."""
    return classify_cas_receipt(receipt)["projected"]


def classify_cas_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    """Classify a CAS receipt as WRITE_PROOF, PROJECTED_RECEIPT, or INCOMPLETE_RECEIPT.

    WRITE_PROOF requires artifact_ref + dual-write SUCCESS/IDEMPOTENT_REPLAY.
    ok=True alone is never write proof.
    """
    if not isinstance(receipt, dict):
        return {
            "class": "PROJECTED_RECEIPT",
            "write_proof": False,
            "projected": True,
            "reason": "receipt_not_a_dict",
        }
    ref = receipt.get("artifact_ref")
    status = str(receipt.get("status") or "").upper()
    flagged = receipt.get("projected") is True or receipt.get("synthetic") is True
    if flagged or (receipt.get("ok") is True and not ref):
        return {
            "class": "PROJECTED_RECEIPT",
            "write_proof": False,
            "projected": True,
            "reason": "projected_or_ok_without_artifact_ref",
            "status": status or None,
            "artifact_ref": ref,
        }
    if status in {"SUCCESS", "IDEMPOTENT_REPLAY"} and not ref:
        return {
            "class": "INCOMPLETE_RECEIPT",
            "write_proof": False,
            "projected": True,
            "reason": "success_status_without_artifact_ref",
            "status": status,
            "artifact_ref": None,
        }
    if status == "DECLARED_SHA_MISMATCH":
        return {
            "class": "INCOMPLETE_RECEIPT",
            "write_proof": False,
            "projected": False,
            "reason": "declared_sha_mismatch",
            "status": status,
            "artifact_ref": ref,
        }
    if ref and status in {"SUCCESS", "IDEMPOTENT_REPLAY"}:
        return {
            "class": "WRITE_PROOF",
            "write_proof": True,
            "projected": False,
            "reason": "artifact_ref_with_dual_write_success",
            "status": status,
            "artifact_ref": ref,
        }
    if ref and not status:
        return {
            "class": "INCOMPLETE_RECEIPT",
            "write_proof": False,
            "projected": False,
            "reason": "artifact_ref_without_dual_write_status",
            "status": None,
            "artifact_ref": ref,
        }
    if not ref:
        return {
            "class": "PROJECTED_RECEIPT",
            "write_proof": False,
            "projected": True,
            "reason": "missing_artifact_ref",
            "status": status or None,
            "artifact_ref": None,
        }
    return {
        "class": "INCOMPLETE_RECEIPT",
        "write_proof": False,
        "projected": False,
        "reason": f"unrecognized_status:{status or 'empty'}",
        "status": status or None,
        "artifact_ref": ref,
    }


def probe_blob_recovery(obs_root: Path | None, sha256: str) -> dict[str, Any]:
    """Offline probe: can a missing CAS blob be recovered from local journals/orphans?

    Read-only. Never invents blobs. Never calls network or LIVE scanners.
    Content-addressed: if the blob file is absent and no alternate copy exists,
    recovery is not possible from metadata alone.
    """
    base: dict[str, Any] = {
        "schema_version": SCHEMA_RECOVERY,
        "declared_sha256": (sha256 or "").lower() or None,
        "blob_present": False,
        "recoverable": False,
        "observation_relink_possible": False,
        "status": "NOT_RECOVERABLE",
        "reason": None,
        "evidence": [],
    }
    sha = str(sha256 or "").strip().lower()
    if not sha or len(sha) != 64:
        return {**base, "status": "NOT_VERIFIABLE", "reason": "invalid_sha256", "recoverable": None}
    if obs_root is None:
        return {
            **base,
            "status": "NOT_VERIFIABLE",
            "reason": "obs_root_absent",
            "recoverable": None,
        }

    root = Path(obs_root)
    blob = _cas_blob_path(root, sha)
    if blob.is_file():
        actual = _sha256_file(blob)
        if actual != sha:
            return {
                **base,
                "blob_present": True,
                "recoverable": False,
                "status": "INTEGRITY_MISMATCH",
                "reason": "cas_blob_hash_mismatch",
                "path": str(blob),
                "actual_sha256": actual,
            }
        # Blob present — check journals for observation re-link readiness
        evidence = _scan_journals_orphans_for_sha(root, sha)
        return {
            **base,
            "blob_present": True,
            "recoverable": True,
            "observation_relink_possible": bool(evidence),
            "status": "PRESENT",
            "reason": "cas_blob_present",
            "path": str(blob),
            "evidence": evidence,
        }

    # Phase 8.20: alternate raw copies (outside CAS) that hash to declared sha
    alternates = find_alternate_raw_copies(root, sha)
    if alternates:
        return {
            **base,
            "blob_present": False,
            "recoverable": True,
            "observation_relink_possible": False,
            "status": "RECOVERABLE_FROM_ALTERNATE",
            "reason": "alternate_raw_copy_found_outside_cas",
            "evidence": [{"path": str(p), "kind": "alternate_raw"} for p in alternates],
            "alternate_sources": [str(p) for p in alternates],
        }

    evidence = _scan_journals_orphans_for_sha(root, sha)
    if evidence:
        # Metadata without bytes cannot reconstruct content-addressed blob
        return {
            **base,
            "blob_present": False,
            "recoverable": False,
            "observation_relink_possible": False,
            "status": "METADATA_ONLY_NOT_RECOVERABLE",
            "reason": "journal_or_orphan_present_but_cas_blob_absent",
            "evidence": evidence,
        }
    return {
        **base,
        "blob_present": False,
        "recoverable": False,
        "status": "NOT_RECOVERABLE",
        "reason": "no_cas_blob_journal_or_orphan_or_alternate",
        "evidence": [],
    }


def find_alternate_raw_copies(
    obs_root: Path,
    sha256: str,
    *,
    extra_roots: list[Path] | None = None,
) -> list[Path]:
    """Find non-CAS files under obs_root whose SHA-256 matches ``sha256``.

    Searches ``raw/``, ``alternate_sources/``, ``recovery_sources/`` only.
    Does not modify any file. Skips the CAS tree itself.
    """
    sha = str(sha256 or "").strip().lower()
    if not sha or len(sha) != 64:
        return []
    root = Path(obs_root)
    cas_root = (root / "cas").resolve()
    search_roots = [
        root / "raw",
        root / "alternate_sources",
        root / "recovery_sources",
    ]
    if extra_roots:
        search_roots.extend(Path(p) for p in extra_roots)

    hits: list[Path] = []
    for base in search_roots:
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.name.endswith(".manifest.json"):
                continue
            try:
                path.resolve().relative_to(cas_root)
                continue  # inside CAS — not an alternate
            except ValueError:
                pass
            try:
                if _sha256_file(path) == sha:
                    hits.append(path)
            except OSError:
                continue
    return hits


def _scan_journals_orphans_for_sha(obs_root: Path, sha: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for sub in ("journals", "orphans"):
        directory = obs_root / sub
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            ref = str(data.get("artifact_ref") or data.get("orphan_artifact_ref") or "")
            jsha = str(data.get("artifact_sha256") or "").lower()
            ref_sha = ref.split(":")[-1].lower() if ref else ""
            if jsha == sha or ref_sha == sha:
                hits.append(
                    {
                        "path": str(path),
                        "kind": sub.rstrip("s") if sub != "orphans" else "orphan",
                        "phase": data.get("phase"),
                        "artifact_ref": ref or None,
                        "idempotency_key": data.get("idempotency_key"),
                    }
                )
    return hits


def independent_recompute_scores(
    predictions: list[dict[str, Any]],
    human_labels: list[dict[str, Any]],
) -> dict[str, Any]:
    """Pure independent TP/FP/FN/P/R/F1 recompute (no assessment mutation)."""
    gt_pos: set[str] = set()
    gt_neg: set[str] = set()
    for r in human_labels:
        key = str(r.get("finding_id") or r.get("finding_key") or "").strip()
        if not key:
            continue
        label = r.get("label") or r.get("human_label")
        if label == VerificationState.HUMAN_CONFIRMED.value:
            gt_pos.add(key)
        elif label == VerificationState.HUMAN_REJECTED.value:
            gt_neg.add(key)

    n_human = len(gt_pos | gt_neg)
    base: dict[str, Any] = {
        "schema_version": "websec_phase8_18_independent_score_v1.0.0",
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "tn": 0,
        "precision": None,
        "recall": None,
        "f1": None,
        "precision_denominator": 0,
        "recall_denominator": 0,
        "precision_meaningful": False,
        "recall_meaningful": False,
        "f1_meaningful": False,
        "withheld": True,
        "n_human_labeled": n_human,
        "min_human_labels_required": MIN_HUMAN_LABELS_FOR_METRICS,
        "wilson_precision_95": None,
    }

    if n_human == 0:
        base["withhold_reason"] = "no_lab_ground_truth"
        return base
    if n_human < MIN_HUMAN_LABELS_FOR_METRICS:
        base["withhold_reason"] = "insufficient_human_labels"
        return base

    pred_pos: set[str] = set()
    for r in predictions:
        key = str(r.get("finding_id") or r.get("finding_key") or "").strip()
        if not key:
            continue
        pred = str(r.get("prediction") or r.get("system_prediction") or "").upper()
        if pred == "POSITIVE":
            pred_pos.add(key)

    labeled = gt_pos | gt_neg
    pred_pos &= labeled
    tp = len(pred_pos & gt_pos)
    fp = len(pred_pos & gt_neg)
    fn = len(gt_pos - pred_pos)
    tn = len(gt_neg - pred_pos)
    precision_den = tp + fp
    recall_den = tp + fn
    precision = (tp / precision_den) if precision_den > 0 else None
    recall = (tp / recall_den) if recall_den > 0 else None
    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)

    precision_meaningful = precision_den > 0 and precision is not None
    recall_meaningful = recall_den > 0 and recall is not None
    f1_meaningful = bool(precision_meaningful and recall_meaningful and f1 is not None)
    withhold = not (precision_meaningful or recall_meaningful)

    wilson = None
    if precision_meaningful and precision_den > 0:
        wilson = wilson_interval(tp, precision_den)

    return {
        **base,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision if precision_meaningful else None,
        "recall": recall if recall_meaningful else None,
        "f1": f1 if f1_meaningful else None,
        "precision_denominator": precision_den,
        "recall_denominator": recall_den,
        "precision_meaningful": precision_meaningful,
        "recall_meaningful": recall_meaningful,
        "f1_meaningful": f1_meaningful,
        "withheld": withhold,
        "withhold_reason": ("no_scorable_prediction_label_pairs" if withhold else None),
        "wilson_precision_95": wilson,
        "n_gt_positive": len(gt_pos),
        "n_gt_negative": len(gt_neg),
    }


# ---------------------------------------------------------------------------
# Work package auditors
# ---------------------------------------------------------------------------


def audit_prediction_immutability(
    assessment: AssessmentRecord,
    *,
    prediction_snapshot: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """WP1: predictions captured before review; immutable; stable IDs; no dup/missing."""
    hard: list[str] = []
    soft: list[str] = []
    unverifiable: list[str] = []
    details: list[dict[str, Any]] = []

    preds, _ = _build_prediction_and_label_rows(assessment)
    keys = [p["finding_id"] for p in preds]
    seen: dict[str, int] = {}
    for k in keys:
        seen[k] = seen.get(k, 0) + 1
    dups = [k for k, n in seen.items() if n > 1]
    if dups:
        hard.append(f"duplicate_prediction_ids:{dups}")

    for f in assessment.findings:
        if f.duplicate_of:
            continue
        key = stable_finding_key(f)
        if not key:
            hard.append(f"missing_finding_id:{f.title}")
            continue
        pred = str(getattr(f, "system_prediction", None) or "").strip()
        if not pred:
            soft.append(f"missing_system_prediction:{key}")
        row = {
            "finding_id": key,
            "system_prediction": pred or None,
            "verification_state": f.verification_state,
            "confirmed": f.confirmed,
            "human_review_id": f.human_review_id,
            "prediction_equals_confirmed_flag": (
                f.confirmed and pred.upper() == "POSITIVE" and f.verification_state
                == VerificationState.HUMAN_CONFIRMED.value
            ),
        }
        # Provenance: activity evidence_extracted / pipeline.candidate_finding for this id
        provenance_events = [
            e
            for e in assessment.activity
            if (e.get("payload") or {}).get("finding_id") == key
            and e.get("event_type")
            in {
                "evidence_extracted",
                "pipeline.candidate_finding",
                "finding_deduplicated",
            }
        ]
        row["provenance_event_count"] = len(provenance_events)
        if not provenance_events:
            soft.append(f"no_prediction_provenance_activity:{key}")
        details.append(row)

        # Human review must not be the source of system_prediction
        if f.human_review_id and pred.upper() not in {"POSITIVE", "NEGATIVE"}:
            hard.append(f"invalid_prediction_after_review:{key}")

    # Snapshot compare (pre-review capture)
    snapshot_ok = None
    if prediction_snapshot is not None:
        snap_map = {
            str(r.get("finding_id") or r.get("finding_key")): str(
                r.get("prediction") or r.get("system_prediction") or ""
            ).upper()
            for r in prediction_snapshot
            if r.get("finding_id") or r.get("finding_key")
        }
        cur_map = {p["finding_id"]: str(p["prediction"]).upper() for p in preds}
        snapshot_ok = snap_map == cur_map
        if not snapshot_ok:
            hard.append("prediction_snapshot_diverged_after_review")
    else:
        unverifiable.append("no_pre_review_prediction_snapshot_supplied")

    # Detect using confirmed as prediction source in stored rows
    for p in preds:
        if p.get("source") != "system_prediction_pre_review":
            hard.append(f"prediction_source_not_pre_review:{p.get('finding_id')}")

    verdict = _verdict_from_issues(
        hard_fails=hard,
        soft_issues=soft,
        unverifiable=unverifiable,
        checks_ran=True,
    )
    return {
        "work_package": "prediction_immutability",
        "verdict": verdict,
        "n_prediction_rows": len(preds),
        "duplicate_prediction_ids": dups,
        "snapshot_match": snapshot_ok,
        "hard_fails": hard,
        "soft_issues": soft,
        "unverifiable": unverifiable,
        "findings": details,
        "note": "Audit never sets CONFIRMED; human confirmation remains human-only.",
    }


def audit_evidence_provenance(assessment: AssessmentRecord) -> dict[str, Any]:
    """WP2: finding → observation → CAS; recompute hashes; reject projected receipts."""
    hard: list[str] = []
    soft: list[str] = []
    unverifiable: list[str] = []
    linkages: list[dict[str, Any]] = []
    recovery_rows: list[dict[str, Any]] = []
    receipt_classifications: list[dict[str, Any]] = []

    obs_root = Path(assessment.obs_root) if assessment.obs_root else None
    if obs_root is None:
        unverifiable.append("obs_root_absent")

    # Index receipts — classify write-proof vs projected (8.18R)
    receipts = list(assessment.cas_receipts or [])
    receipt_by_obs: dict[str, list[dict[str, Any]]] = {}
    receipt_by_sha: dict[str, list[dict[str, Any]]] = {}
    projected_receipts: list[dict[str, Any]] = []
    write_proof_receipts: list[dict[str, Any]] = []
    for r in receipts:
        cls = classify_cas_receipt(r)
        receipt_classifications.append(
            {
                "observation_id": r.get("observation_id"),
                "artifact_sha256": r.get("artifact_sha256"),
                **cls,
            }
        )
        if cls["projected"] or not cls["write_proof"]:
            if cls["class"] == "PROJECTED_RECEIPT":
                projected_receipts.append(r)
                soft.append(
                    f"projected_cas_receipt_not_write_proof:"
                    f"{r.get('observation_id') or r.get('artifact_sha256') or 'unknown'}"
                )
            elif not cls["write_proof"]:
                soft.append(
                    f"incomplete_cas_receipt_not_write_proof:"
                    f"{r.get('observation_id') or r.get('artifact_sha256') or 'unknown'}:"
                    f"{cls.get('reason')}"
                )
        if cls["write_proof"]:
            write_proof_receipts.append(r)
        oid = str(r.get("observation_id") or "").strip()
        sha = str(r.get("artifact_sha256") or "").strip().lower()
        if oid:
            receipt_by_obs.setdefault(oid, []).append(r)
        if sha:
            receipt_by_sha.setdefault(sha, []).append(r)

    linked_shas: set[str] = set()
    linked_obs: set[str] = set()

    for f in assessment.findings:
        key = stable_finding_key(f)
        row: dict[str, Any] = {
            "finding_id": key,
            "tool_id": f.tool_id,
            "execution_ids": list(f.execution_ids or []),
            "observation_ids": list(f.observation_ids or []),
            "artifact_sha256s": list(f.artifact_sha256s or []),
            "duplicate_of": f.duplicate_of,
            "cas": [],
            "hash_checks": [],
        }
        if not f.execution_ids:
            soft.append(f"missing_execution_ids:{key}")
        if not f.observation_ids or not any(str(x).strip() for x in f.observation_ids):
            hard.append(f"missing_observation_ids:{key}")
        if not f.artifact_sha256s or not any(str(x).strip() for x in f.artifact_sha256s):
            soft.append(f"missing_artifact_sha256s:{key}")

        for oid in f.observation_ids or []:
            oid = str(oid).strip()
            if not oid:
                continue
            linked_obs.add(oid)
            matches = receipt_by_obs.get(oid, [])
            if not matches:
                soft.append(f"observation_without_cas_receipt:{key}:{oid}")
            for m in matches:
                cls = classify_cas_receipt(m)
                row["cas"].append(
                    {
                        "observation_id": oid,
                        "artifact_ref": m.get("artifact_ref"),
                        "artifact_sha256": m.get("artifact_sha256"),
                        "status": m.get("status"),
                        "ok": m.get("ok"),
                        "receipt_class": cls["class"],
                        "projected": cls["projected"],
                        "write_proof": cls["write_proof"],
                        "treated_as_write_proof": cls["write_proof"],
                    }
                )

        for sha in f.artifact_sha256s or []:
            sha = str(sha).strip().lower()
            if not sha:
                continue
            linked_shas.add(sha)
            recovery = probe_blob_recovery(obs_root, sha)
            recovery_rows.append({"finding_id": key, **recovery})
            check: dict[str, Any] = {
                "declared_sha256": sha,
                "blob_present": recovery.get("blob_present"),
                "actual_sha256": recovery.get("actual_sha256"),
                "match": None,
                "verdict": "NOT_VERIFIABLE",
                "recovery": recovery,
            }
            if obs_root is None:
                check["detail"] = "obs_root_absent"
                unverifiable.append(f"hash_recompute_unavailable:{sha[:16]}")
            elif recovery.get("status") == "PRESENT":
                check["match"] = True
                check["verdict"] = "PASS"
                check["detail"] = "ok"
                check["actual_sha256"] = sha
            elif recovery.get("status") == "INTEGRITY_MISMATCH":
                hard.append(f"cas_hash_mismatch:{sha[:16]}")
                check["match"] = False
                check["verdict"] = "FAIL"
                check["detail"] = "cas_blob_hash_mismatch"
            else:
                check["blob_present"] = False
                check["detail"] = recovery.get("reason") or "cas_blob_missing"
                claimed_write_proof = any(
                    classify_cas_receipt(r)["write_proof"] for r in receipt_by_sha.get(sha, [])
                )
                if claimed_write_proof:
                    hard.append(f"cas_blob_missing_despite_write_receipt:{sha[:16]}")
                    check["verdict"] = "FAIL"
                else:
                    soft.append(
                        f"cas_blob_absent:{sha[:16]}:recovery={recovery.get('status')}"
                    )
                    check["verdict"] = "PARTIAL"
            row["hash_checks"].append(check)

        linkages.append(row)

    # Orphan receipts retained in audit (8.18R) — never silently dropped
    orphan_receipts = []
    for r in receipts:
        oid = str(r.get("observation_id") or "").strip()
        sha = str(r.get("artifact_sha256") or "").strip().lower()
        if (oid and oid not in linked_obs) and (not sha or sha not in linked_shas):
            cls = classify_cas_receipt(r)
            orphan_receipts.append(
                {
                    "observation_id": oid or None,
                    "artifact_sha256": sha or None,
                    "projected": cls["projected"],
                    "write_proof": cls["write_proof"],
                    "receipt_class": cls["class"],
                    "retained_in_audit": True,
                }
            )
            soft.append(f"orphan_cas_receipt_retained:{oid or (sha[:16] if sha else 'unknown')}")

    # Duplicate receipt shas
    for sha, rows in receipt_by_sha.items():
        if len(rows) > 1:
            soft.append(f"duplicate_cas_receipts_for_sha:{sha[:16]}:n={len(rows)}")

    n_not_recoverable = sum(
        1
        for r in recovery_rows
        if r.get("recoverable") is False and not r.get("blob_present")
    )

    verdict = _verdict_from_issues(
        hard_fails=hard,
        soft_issues=soft,
        unverifiable=list(dict.fromkeys(unverifiable)),
        checks_ran=True,
    )
    return {
        "work_package": "evidence_provenance",
        "verdict": verdict,
        "n_findings": len(assessment.findings),
        "n_cas_receipts": len(receipts),
        "n_projected_receipts": len(projected_receipts),
        "n_write_proof_receipts": len(write_proof_receipts),
        "n_orphan_receipts": len(orphan_receipts),
        "n_blobs_not_recoverable": n_not_recoverable,
        "projected_receipts_are_not_write_proof": True,
        "write_proof_requires_artifact_ref_and_success_status": True,
        "orphan_receipts_retained": True,
        "orphan_receipts": orphan_receipts,
        "receipt_classifications": receipt_classifications,
        "blob_recovery": recovery_rows,
        "linkages": linkages,
        "hard_fails": hard,
        "soft_issues": soft,
        "unverifiable": list(dict.fromkeys(unverifiable)),
    }


def audit_finding_identity(assessment: AssessmentRecord) -> dict[str, Any]:
    """WP3: stable finding IDs; no silent collapse of distinct evidence."""
    hard: list[str] = []
    soft: list[str] = []
    unverifiable: list[str] = []

    ids = [stable_finding_key(f) for f in assessment.findings]
    if any(not i for i in ids):
        hard.append("empty_finding_id_present")
    id_counts: dict[str, int] = {}
    for i in ids:
        if not i:
            continue
        id_counts[i] = id_counts.get(i, 0) + 1
    collisions = {k: n for k, n in id_counts.items() if n > 1}
    if collisions:
        hard.append(f"finding_id_collisions:{collisions}")

    # Same tool_id must not imply same finding_id
    by_tool: dict[str, list[str]] = {}
    for f in assessment.findings:
        by_tool.setdefault(f.tool_id, []).append(stable_finding_key(f))
    multi_tool_ok = True
    for tool, fids in by_tool.items():
        uniq = [x for x in fids if x]
        if len(uniq) > 1 and len(set(uniq)) < len(uniq):
            hard.append(f"same_tool_collapsed_ids:{tool}")
            multi_tool_ok = False

    # Ambiguous evidence links: two non-dup findings sharing identical obs+sha
    evidence_index: dict[tuple[str, str], list[str]] = {}
    for f in assessment.findings:
        if f.duplicate_of:
            continue
        for oid in f.observation_ids or []:
            for sha in f.artifact_sha256s or []:
                oid_s, sha_s = str(oid).strip(), str(sha).strip().lower()
                if not oid_s or not sha_s:
                    continue
                evidence_index.setdefault((oid_s, sha_s), []).append(stable_finding_key(f))
    ambiguous = {f"{o}|{s[:12]}": ids_ for (o, s), ids_ in evidence_index.items() if len(set(ids_)) > 1}
    if ambiguous:
        soft.append(f"ambiguous_finding_evidence_links:{list(ambiguous.keys())}")

    # Duplicates must retain distinct finding_id and point to canonical
    for f in assessment.findings:
        if not f.duplicate_of:
            continue
        if not f.finding_id or f.finding_id == f.duplicate_of:
            hard.append(f"duplicate_identity_broken:{f.finding_id}")
        canon = next((x for x in assessment.findings if x.finding_id == f.duplicate_of), None)
        if canon is None:
            hard.append(f"duplicate_points_to_missing_canonical:{f.finding_id}->{f.duplicate_of}")

    verdict = _verdict_from_issues(
        hard_fails=hard,
        soft_issues=soft,
        unverifiable=unverifiable,
        checks_ran=True,
    )
    return {
        "work_package": "finding_identity",
        "verdict": verdict,
        "n_findings": len(assessment.findings),
        "unique_finding_ids": len(id_counts),
        "collisions": collisions,
        "same_tool_multi_finding_ids_distinct": multi_tool_ok,
        "ambiguous_evidence_links": ambiguous,
        "hard_fails": hard,
        "soft_issues": soft,
        "unverifiable": unverifiable,
    }


def audit_human_review_isolation(
    assessment: AssessmentRecord,
    *,
    mutate_and_restore: bool = True,
) -> dict[str, Any]:
    """WP4: human labels separate from predictions; review does not mutate predictions."""
    hard: list[str] = []
    soft: list[str] = []
    unverifiable: list[str] = []

    preds_before, labels_before = _build_prediction_and_label_rows(assessment)
    pred_map = {p["finding_id"]: p["prediction"] for p in preds_before}

    # Separation invariants
    label_ids = {r["finding_id"] for r in labels_before}
    for r in labels_before:
        if r.get("source") != "human_review_only":
            hard.append(f"label_source_not_human_only:{r.get('finding_id')}")
        if not r.get("human_review_id"):
            soft.append(f"label_missing_review_id:{r.get('finding_id')}")
    for p in preds_before:
        if p.get("source") != "system_prediction_pre_review":
            hard.append(f"pred_mixed_with_human_source:{p.get('finding_id')}")

    # Reviewer provenance where available (activity)
    reviewer_rows = []
    for e in assessment.activity:
        if e.get("event_type") != "human_review_decision":
            continue
        payload = e.get("payload") or {}
        rid = payload.get("reviewer_id")
        reviewer_rows.append(
            {
                "finding_id": payload.get("finding_id"),
                "reviewer_id": rid,
                "decision": payload.get("decision"),
                "review_id": payload.get("review_id"),
                "timestamp": e.get("timestamp"),
                "record_kind": e.get("record_kind"),
            }
        )
        if not rid:
            soft.append(f"review_missing_reviewer_id:{payload.get('finding_id')}")
        if not e.get("timestamp"):
            soft.append(f"review_missing_timestamp:{payload.get('finding_id')}")

    independent_reviewers = sorted(
        {str(r["reviewer_id"]) for r in reviewer_rows if r.get("reviewer_id")}
    )
    claims_independent_expert = len(independent_reviewers) >= 2
    # Honest: lab operators ≠ independent expert campaign unless explicitly marked
    independent_expert_gt = False

    mutation_test: dict[str, Any] | None = None
    if mutate_and_restore:
        # Flip human fields only; system_prediction must stay
        originals: list[tuple[AssessmentFinding, str, bool, str | None]] = []
        for f in assessment.findings:
            if f.duplicate_of:
                continue
            if f.verification_state not in {
                VerificationState.HUMAN_CONFIRMED.value,
                VerificationState.HUMAN_REJECTED.value,
                VerificationState.HUMAN_REVIEW_REQUIRED.value,
            }:
                continue
            originals.append(
                (f, f.verification_state, f.confirmed, f.human_review_id)
            )
            # Toggle label fields without touching system_prediction
            if f.verification_state == VerificationState.HUMAN_CONFIRMED.value:
                f.verification_state = VerificationState.HUMAN_REJECTED.value
                f.confirmed = False
            elif f.verification_state == VerificationState.HUMAN_REJECTED.value:
                f.verification_state = VerificationState.HUMAN_CONFIRMED.value
                f.confirmed = True
            else:
                f.verification_state = VerificationState.HUMAN_REJECTED.value
                f.confirmed = False
                f.human_review_id = f.human_review_id or "audit_tmp_review"

        preds_after, _ = _build_prediction_and_label_rows(assessment)
        pred_map_after = {p["finding_id"]: p["prediction"] for p in preds_after}
        mutated_predictions = pred_map != pred_map_after

        # Restore
        for f, state, confirmed, hrid in originals:
            f.verification_state = state
            f.confirmed = confirmed
            f.human_review_id = hrid

        if mutated_predictions:
            hard.append("human_label_change_mutated_system_predictions")
        mutation_test = {
            "ran": True,
            "predictions_unchanged": not mutated_predictions,
            "n_findings_toggled": len(originals),
        }
    else:
        unverifiable.append("mutation_isolation_test_skipped")

    # Predictions file must not embed human labels as prediction source
    for fid in label_ids:
        if fid in pred_map and assessment.findings:
            f = next((x for x in assessment.findings if x.finding_id == fid), None)
            if f and f.confirmed and pred_map[fid] != str(f.system_prediction).upper():
                # If someone derived prediction from confirmed wrongly
                hard.append(f"prediction_diverges_from_stored_system_prediction:{fid}")

    verdict = _verdict_from_issues(
        hard_fails=hard,
        soft_issues=soft,
        unverifiable=unverifiable,
        checks_ran=True,
    )
    return {
        "work_package": "human_review_isolation",
        "verdict": verdict,
        "n_prediction_rows": len(preds_before),
        "n_human_label_rows": len(labels_before),
        "files_conceptually_separate": True,
        "mutation_test": mutation_test,
        "reviewer_provenance": reviewer_rows,
        "distinct_reviewer_ids_observed": independent_reviewers,
        "independent_expert_gt": independent_expert_gt,
        "claims_independent_expert_validation": False,
        "note": (
            "Multiple lab operator IDs do not constitute independent expert validation "
            "unless an independent review campaign is documented."
        ),
        "hard_fails": hard,
        "soft_issues": soft,
        "unverifiable": unverifiable,
    }


def audit_evaluation_correctness(
    assessment: AssessmentRecord,
    *,
    pack: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """WP5: independently recompute metrics; compare to eval pack; check denominators."""
    hard: list[str] = []
    soft: list[str] = []
    unverifiable: list[str] = []

    preds, labels = _build_prediction_and_label_rows(assessment)
    independent = independent_recompute_scores(preds, labels)

    pack_metrics: dict[str, Any] | None = None
    pack_wilson = None
    if pack is not None:
        pack_metrics = pack.get("metrics") or {}
        pack_wilson = pack.get("wilson_precision_95")
    elif assessment.eval_results:
        pack_metrics = dict(assessment.eval_results)
        pack_wilson = _wilson_for_precision(pack_metrics) if pack_metrics else None
    else:
        # Build pack in temp-less compare via score_lab_ground_truth (mutates eval_results)
        pack_metrics = score_lab_ground_truth(assessment, labels, predictions=preds)
        pack_wilson = _wilson_for_precision(pack_metrics)

    compare_fields = [
        "tp",
        "fp",
        "fn",
        "tn",
        "precision",
        "recall",
        "f1",
        "withheld",
        "precision_denominator",
        "recall_denominator",
        "precision_meaningful",
        "recall_meaningful",
    ]
    mismatches = []
    if pack_metrics is not None:
        for field in compare_fields:
            # Early withhold packs omit some denominator fields — compare only
            # fields the pack actually published (do not invent pack values).
            if field not in pack_metrics:
                continue
            a = independent.get(field)
            b = pack_metrics.get(field)
            if a != b:
                mismatches.append({"field": field, "independent": a, "pack": b})
        if mismatches:
            hard.append(f"score_mismatch:{[m['field'] for m in mismatches]}")

    # Denominator rules
    if independent.get("withheld") and independent.get("withhold_reason") == "insufficient_human_labels":
        if independent.get("precision") is not None or independent.get("recall") is not None:
            hard.append("fabricated_metrics_while_withheld")
        if independent.get("precision") == 0.0 or independent.get("precision") == 1.0:
            hard.append("fabricated_zero_or_one_precision_while_withheld")

    if independent.get("precision_denominator", 0) == 0:
        if independent.get("precision") is not None:
            hard.append("precision_defined_with_zero_denominator")
        if independent.get("wilson_precision_95") is not None:
            hard.append("wilson_present_with_zero_denominator")

    if independent.get("wilson_precision_95"):
        w = independent["wilson_precision_95"]
        if w.get("n") != independent.get("precision_denominator"):
            hard.append("wilson_n_ne_precision_denominator")
        if pack_wilson and pack_wilson.get("n") != independent.get("precision_denominator"):
            hard.append("pack_wilson_n_ne_precision_denominator")

    # Reject max(1,...) inflation signature: n==1 while den==0
    if pack_wilson and independent.get("precision_denominator", 0) == 0 and pack_wilson.get("n") == 1:
        hard.append("wilson_inflated_with_max1")

    verdict = _verdict_from_issues(
        hard_fails=hard,
        soft_issues=soft,
        unverifiable=unverifiable,
        checks_ran=True,
    )
    return {
        "work_package": "evaluation_correctness",
        "verdict": verdict,
        "independent": independent,
        "pack_metrics": pack_metrics,
        "pack_wilson_precision_95": pack_wilson,
        "mismatches": mismatches,
        "hard_fails": hard,
        "soft_issues": soft,
        "unverifiable": unverifiable,
    }


def audit_replay(assessment: AssessmentRecord) -> dict[str, Any]:
    """WP6: reconstruct event chain; distinguish RECORDED vs DERIVED_SUMMARY; no fabrication.

    Phase 8.18R: resolve event→finding via finding_id, observation_id, or execution_id;
    attach blob recovery status to raw artifact gaps.
    """
    hard: list[str] = []
    soft: list[str] = []
    unverifiable: list[str] = []

    events = list(assessment.activity or [])
    recorded = []
    derived = []
    unknown_kind = []
    missing_ts = []
    missing_links = []
    resolved_links = []

    # Linkage indexes (8.18R)
    by_fid = {f.finding_id: f for f in assessment.findings if f.finding_id}
    by_obs: dict[str, str] = {}
    by_exec: dict[str, str] = {}
    for f in assessment.findings:
        for oid in f.observation_ids or []:
            oid_s = str(oid).strip()
            if oid_s and oid_s not in by_obs:
                by_obs[oid_s] = f.finding_id
        for eid in f.execution_ids or []:
            eid_s = str(eid).strip()
            if eid_s and eid_s not in by_exec:
                by_exec[eid_s] = f.finding_id

    for e in events:
        kind = e.get("record_kind")
        payload = e.get("payload") or {}
        fid_payload = payload.get("finding_id")
        oid_payload = payload.get("observation_id")
        eid_payload = payload.get("execution_id")

        resolved_fid = None
        resolved_via = None
        if fid_payload and fid_payload in by_fid:
            resolved_fid, resolved_via = fid_payload, "finding_id"
        elif oid_payload and str(oid_payload).strip() in by_obs:
            resolved_fid = by_obs[str(oid_payload).strip()]
            resolved_via = "observation_id"
        elif eid_payload and str(eid_payload).strip() in by_exec:
            resolved_fid = by_exec[str(eid_payload).strip()]
            resolved_via = "execution_id"
        elif fid_payload:
            missing_links.append(
                {
                    "event_id": e.get("event_id"),
                    "finding_id": fid_payload,
                    "observation_id": oid_payload,
                    "execution_id": eid_payload,
                }
            )
            soft.append(f"event_links_unknown_finding:{fid_payload}")
        elif oid_payload or eid_payload:
            missing_links.append(
                {
                    "event_id": e.get("event_id"),
                    "finding_id": None,
                    "observation_id": oid_payload,
                    "execution_id": eid_payload,
                }
            )
            soft.append(
                f"event_unresolved_obs_or_exec:"
                f"{oid_payload or ''}:{eid_payload or ''}"
            )

        row = {
            "event_id": e.get("event_id"),
            "seq": e.get("seq"),
            "event_type": e.get("event_type"),
            "record_kind": kind,
            "timestamp": e.get("timestamp"),
            "summary": e.get("summary"),
            "finding_id": fid_payload,
            "resolved_finding_id": resolved_fid,
            "resolved_via": resolved_via,
        }
        if resolved_fid:
            resolved_links.append(
                {
                    "event_id": row["event_id"],
                    "resolved_finding_id": resolved_fid,
                    "resolved_via": resolved_via,
                }
            )
        if not e.get("timestamp"):
            missing_ts.append(row["event_id"] or row["event_type"])
            soft.append(f"missing_timestamp:{row['event_id'] or row['event_type']}")
        if kind == "RECORDED":
            recorded.append(row)
        elif kind == "DERIVED_SUMMARY":
            derived.append(row)
        else:
            unknown_kind.append(row)
            soft.append(f"missing_or_unknown_record_kind:{row['event_id']}")

    # Sequence integrity
    seqs = [e.get("seq") for e in events if e.get("seq") is not None]
    if seqs and seqs != list(range(1, len(seqs) + 1)) and seqs != sorted(seqs):
        soft.append("activity_seq_not_strictly_increasing_from_1")

    # Raw artifacts + recovery probe (report only; never invent)
    raw_artifact_status = []
    obs_root = Path(assessment.obs_root) if assessment.obs_root else None
    for f in assessment.findings:
        for sha in f.artifact_sha256s or []:
            sha = str(sha).strip().lower()
            if not sha:
                continue
            recovery = probe_blob_recovery(obs_root, sha)
            status = {
                "finding_id": f.finding_id,
                "artifact_sha256": sha,
                "observation_ids": list(f.observation_ids or []),
                "execution_ids": list(f.execution_ids or []),
                "present": recovery.get("blob_present"),
                "path": recovery.get("path"),
                "recovery": recovery,
                "linkage": {
                    "finding_id": f.finding_id,
                    "observation_ids": list(f.observation_ids or []),
                    "execution_ids": list(f.execution_ids or []),
                },
            }
            if obs_root is None:
                unverifiable.append(f"raw_artifact_path_unknown:{sha[:16]}")
            elif not recovery.get("blob_present"):
                soft.append(
                    f"missing_raw_cas_blob:{f.finding_id}:{sha[:16]}:"
                    f"recovery={recovery.get('status')}"
                )
            raw_artifact_status.append(status)

    verdict = _verdict_from_issues(
        hard_fails=hard,
        soft_issues=soft,
        unverifiable=list(dict.fromkeys(unverifiable)),
        checks_ran=True,
    )
    return {
        "work_package": "audit_replay",
        "verdict": verdict,
        "n_events": len(events),
        "n_recorded": len(recorded),
        "n_derived_summary": len(derived),
        "n_unknown_record_kind": len(unknown_kind),
        "n_resolved_links": len(resolved_links),
        "recorded_events": recorded,
        "derived_summary_events": derived,
        "unknown_record_kind_events": unknown_kind,
        "resolved_links": resolved_links,
        "missing_timestamps": missing_ts,
        "missing_links": missing_links,
        "raw_artifact_status": raw_artifact_status,
        "fabricated_events": False,
        "hard_fails": hard,
        "soft_issues": soft,
        "unverifiable": list(dict.fromkeys(unverifiable)),
        "note": "Missing events/metadata are reported, never invented. Recovery not performed.",
    }


def run_end_to_end_integrity_audit(
    assessment: AssessmentRecord,
    *,
    out_dir: Path,
    prediction_snapshot: list[dict[str, Any]] | None = None,
    write_gt_pack: bool = True,
) -> dict[str, Any]:
    """Run all Phase 8.18 work packages and write report pack."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts and "websec_independent_v1" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    pack = None
    if write_gt_pack:
        pack = build_human_gt_metrics_pack(assessment, out_dir=out_dir / "gt_export")

    # Capture snapshot if not provided: current predictions before mutation tests
    if prediction_snapshot is None:
        prediction_snapshot, _ = _build_prediction_and_label_rows(assessment)

    wp1 = audit_prediction_immutability(
        assessment, prediction_snapshot=prediction_snapshot
    )
    wp2 = audit_evidence_provenance(assessment)
    wp3 = audit_finding_identity(assessment)
    wp4 = audit_human_review_isolation(assessment, mutate_and_restore=True)
    wp5 = audit_evaluation_correctness(assessment, pack=pack)
    wp6 = audit_replay(assessment)

    packages = {
        "prediction_immutability": wp1,
        "evidence_provenance": wp2,
        "finding_identity": wp3,
        "human_review_isolation": wp4,
        "evaluation_correctness": wp5,
        "audit_replay": wp6,
    }
    verdicts = {k: v["verdict"] for k, v in packages.items()}

    if any(v == "FAIL" for v in verdicts.values()):
        overall: Verdict = "FAIL"
    elif any(v == "NOT_VERIFIABLE" for v in verdicts.values()) and all(
        v in {"PASS", "NOT_VERIFIABLE"} for v in verdicts.values()
    ):
        overall = "PARTIAL"
    elif any(v == "PARTIAL" for v in verdicts.values()):
        overall = "PARTIAL"
    elif any(v == "NOT_VERIFIABLE" for v in verdicts.values()):
        overall = "PARTIAL"
    else:
        overall = "PASS"

    # Separation report
    preds, labels = _build_prediction_and_label_rows(assessment)
    separation = {
        "schema_version": "websec_phase8_18_pred_label_separation_v1.0.0",
        "n_predictions": len(preds),
        "n_human_labels": len(labels),
        "prediction_ids": [p["finding_id"] for p in preds],
        "human_label_ids": [r["finding_id"] for r in labels],
        "predictions": preds,
        "human_labels": labels,
        "independent_expert_gt": False,
        "human_confirmation_remains_human_only": True,
    }

    linkage = {
        "schema_version": "websec_phase8_18_finding_obs_cas_linkage_v1.1.0",
        "linkages": wp2.get("linkages"),
        "projected_receipts_are_not_write_proof": True,
        "write_proof_requires_artifact_ref_and_success_status": True,
        "n_projected_receipts": wp2.get("n_projected_receipts"),
        "n_write_proof_receipts": wp2.get("n_write_proof_receipts"),
        "receipt_classifications": wp2.get("receipt_classifications"),
        "blob_recovery": wp2.get("blob_recovery"),
        "orphan_receipts_retained": True,
        "orphan_receipts": wp2.get("orphan_receipts"),
        "replay_resolved_links": wp6.get("resolved_links"),
    }

    scoring = {
        "schema_version": "websec_phase8_18_scoring_recompute_v1.0.0",
        "independent": wp5.get("independent"),
        "pack_metrics": wp5.get("pack_metrics"),
        "mismatches": wp5.get("mismatches"),
        "verdict": wp5.get("verdict"),
    }

    integrity = {
        "schema_version": SCHEMA,
        "assessment_id": assessment.assessment_id,
        "overall_verdict": overall,
        "package_verdicts": verdicts,
        "packages": packages,
        "constraints": {
            "offline_only": True,
            "gpu_inference": False,
            "live_scanners": False,
            "sealed_modified": False,
            "audit_marks_confirmed": False,
            "independent_expert_validation_claimed": False,
            "vulnerability_detection_accuracy_claimed": False,
        },
        "gt_pack_path": str(out_dir / "gt_export") if pack else None,
    }

    # Write machine + human reports
    (out_dir / "INTEGRITY_REPORT.json").write_text(
        json.dumps(integrity, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "FINDING_OBS_CAS_LINKAGE.json").write_text(
        json.dumps(linkage, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "PRED_VS_HUMAN_SEPARATION.json").write_text(
        json.dumps(separation, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "SCORING_RECOMPUTE.json").write_text(
        json.dumps(scoring, indent=2, default=str), encoding="utf-8"
    )

    md = _render_human_report(integrity)
    (out_dir / "AUDIT_REPORT.md").write_text(md, encoding="utf-8")

    return integrity


def _render_human_report(integrity: dict[str, Any]) -> str:
    lines = [
        "# Phase 8.18 — End-to-End Evidence Integrity Audit",
        "",
        f"**Overall verdict:** `{integrity.get('overall_verdict')}`",
        f"**Assessment:** `{integrity.get('assessment_id')}`",
        "",
        "## Constraints",
        "",
        "- Offline only; no GPU, live scanners, or sealed writes",
        "- Audit does **not** mark findings CONFIRMED",
        "- Does **not** claim vulnerability detection accuracy",
        "- Does **not** claim independent expert validation",
        "",
        "## Package verdicts",
        "",
        "| Work package | Verdict |",
        "|--------------|---------|",
    ]
    for name, verdict in (integrity.get("package_verdicts") or {}).items():
        lines.append(f"| `{name}` | **{verdict}** |")
    lines.extend(["", "## Package details", ""])
    for name, pkg in (integrity.get("packages") or {}).items():
        lines.append(f"### {name}")
        lines.append("")
        lines.append(f"- Verdict: `{pkg.get('verdict')}`")
        if pkg.get("hard_fails"):
            lines.append(f"- Hard fails: `{pkg.get('hard_fails')}`")
        if pkg.get("soft_issues"):
            # Truncate long soft lists for readability
            soft = pkg.get("soft_issues") or []
            shown = soft[:12]
            more = len(soft) - len(shown)
            suffix = f" (+{more} more)" if more > 0 else ""
            lines.append(f"- Soft issues: `{shown}`{suffix}")
        if pkg.get("unverifiable"):
            uv = pkg.get("unverifiable") or []
            shown = uv[:8]
            more = len(uv) - len(shown)
            suffix = f" (+{more} more)" if more > 0 else ""
            lines.append(f"- Unverifiable: `{shown}`{suffix}")
        lines.append("")
    lines.extend(
        [
            "## Honesty notes",
            "",
            "- Projected/default CAS receipts are never treated as write proof.",
            "- Missing timestamps, links, or raw artifacts are reported, not invented.",
            "- Human confirmation remains human-only.",
            "",
        ]
    )
    return "\n".join(lines)


def snapshot_predictions(assessment: AssessmentRecord) -> list[dict[str, Any]]:
    preds, _ = _build_prediction_and_label_rows(assessment)
    return deepcopy(preds)
