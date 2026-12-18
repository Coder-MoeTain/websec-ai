"""Phase 8.19 — Independent Human Review Workflow (offline-capable).

1. Blinded review dataset (hide AI prediction + confirmed)
2. ≥2 independent reviewer slots per finding
3. Evidence-based labeling (sufficiency / correctness / undetermined)
4. Agreement analysis
5. Adjudicated ground-truth export (disagreements stored separately)

Honesty:
- Does not mark findings CONFIRMED by itself without human/adjudicator paths.
- Does not claim external independent expert validation unless
  ``claim_independent_experts=True`` is explicitly set by operators.
- Never writes sealed evaluation trees.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.blinded_gt import (
    FORBIDDEN_BLIND_FIELDS,
    _cohen_kappa,
    build_blinded_review_package,
)
from research.autonomous_assessment_v1.review_workflow import adjudicate
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_execution_v1.events import utc_now
from research.eval.ablation_stats_plan import wilson_interval

SCHEMA = "websec_phase8_19_independent_human_review_v1.0.0"
MIN_INDEPENDENT_REVIEWERS = 2

# Evidence-based primary labels
LABEL_SUPPORTED = "SUPPORTED"
LABEL_NOT_SUPPORTED = "NOT_SUPPORTED"
LABEL_UNDETERMINED = "UNDETERMINED"

EVIDENCE_SUFFICIENCY = frozenset({"SUFFICIENT", "INSUFFICIENT", "UNCLEAR"})
FINDING_CORRECTNESS = frozenset({"CORRECT", "INCORRECT", "UNDETERMINED"})
PRIMARY_LABELS = frozenset({LABEL_SUPPORTED, LABEL_NOT_SUPPORTED, LABEL_UNDETERMINED})

# Map evidence-based primary → verification-facing labels for GT export
_PRIMARY_TO_GT = {
    LABEL_SUPPORTED: VerificationState.HUMAN_CONFIRMED.value,
    LABEL_NOT_SUPPORTED: VerificationState.HUMAN_REJECTED.value,
    LABEL_UNDETERMINED: VerificationState.UNVERIFIABLE.value,
}


def _strip_forbidden(obj: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in obj.items() if k not in FORBIDDEN_BLIND_FIELDS}


def _derive_primary_label(
    *,
    evidence_sufficiency: str,
    finding_correctness: str,
) -> str:
    """Deterministic evidence-based primary label."""
    if evidence_sufficiency == "INSUFFICIENT":
        return LABEL_UNDETERMINED
    if evidence_sufficiency == "UNCLEAR":
        return LABEL_UNDETERMINED
    # SUFFICIENT
    if finding_correctness == "CORRECT":
        return LABEL_SUPPORTED
    if finding_correctness == "INCORRECT":
        return LABEL_NOT_SUPPORTED
    return LABEL_UNDETERMINED


def build_blinded_independent_package(
    assessment: AssessmentRecord,
    *,
    reviewer_ids: list[str] | None = None,
) -> dict[str, Any]:
    """WP1: Blinded review dataset — AI prediction and confirmed status hidden."""
    base = build_blinded_review_package(assessment)
    reviewers = list(reviewer_ids or [])
    cases: list[dict[str, Any]] = []
    for raw in base.get("cases") or []:
        case = _strip_forbidden(dict(raw))
        # Explicit redaction markers (do not invent values)
        case["system_prediction"] = None
        case["confirmed"] = None
        case["prediction_hidden"] = True
        case["confirmed_hidden"] = True
        case["schema_version"] = "websec_phase8_19_blinded_case_v1.0.0"
        case["reviewer_prompt"] = (
            "Independent evidence-based review. "
            "Assess (1) evidence sufficiency, (2) finding correctness. "
            "Do not use AI predictions or prior confirmation status — they are hidden. "
            "Model text is not independent evidence."
        )
        # Ensure forbidden fields absent
        for field in FORBIDDEN_BLIND_FIELDS:
            case.pop(field, None)
        cases.append(case)

    leak_scan = _scan_blind_leaks(cases)
    package = {
        "schema_version": "websec_phase8_19_blinded_package_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "created_at": utc_now(),
        "n_cases": len(cases),
        "cases": cases,
        "forbidden_fields": sorted(FORBIDDEN_BLIND_FIELDS),
        "prediction_and_confirmed_hidden": True,
        "min_independent_reviewers": MIN_INDEPENDENT_REVIEWERS,
        "assigned_reviewer_ids": reviewers,
        "leak_scan": leak_scan,
        "blinded": True,
        "note": (
            "Blinded independent review package. "
            "system_prediction and confirmed are hidden. Not sealed gold."
        ),
    }
    assessment.append_activity(
        "independent_blinded_package_built",
        summary=f"Phase 8.19 blinded package with {len(cases)} cases",
        payload={
            "n_cases": len(cases),
            "leak_free": leak_scan.get("ok"),
            "n_reviewers_assigned": len(reviewers),
        },
    )
    return package


def _scan_blind_leaks(cases: list[dict[str, Any]]) -> dict[str, Any]:
    leaks: list[dict[str, Any]] = []
    for case in cases:
        for field in FORBIDDEN_BLIND_FIELDS:
            if field in case and case[field] is not None:
                leaks.append({"case_id": case.get("case_id"), "field": field})
        # Also reject non-null prediction/confirmed if reintroduced under aliases
        if case.get("system_prediction") not in (None,):
            leaks.append({"case_id": case.get("case_id"), "field": "system_prediction"})
        if case.get("confirmed") not in (None,):
            leaks.append({"case_id": case.get("case_id"), "field": "confirmed"})
    return {
        "ok": len(leaks) == 0,
        "n_leaks": len(leaks),
        "leaks": leaks,
    }


def assign_independent_reviewers(
    assessment: AssessmentRecord,
    *,
    reviewer_ids: list[str],
    package: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """WP2: Require ≥2 distinct reviewer IDs; assign slots per finding/case."""
    ids = [str(r).strip() for r in reviewer_ids if str(r).strip()]
    unique = list(dict.fromkeys(ids))
    if len(unique) < MIN_INDEPENDENT_REVIEWERS:
        return {
            "ok": False,
            "error": "insufficient_independent_reviewers",
            "min_required": MIN_INDEPENDENT_REVIEWERS,
            "n_provided": len(unique),
        }

    pkg = package or build_blinded_independent_package(assessment, reviewer_ids=unique)
    assignments: list[dict[str, Any]] = []
    for case in pkg.get("cases") or []:
        for slot_i, rid in enumerate(unique, start=1):
            assignments.append(
                {
                    "assignment_id": f"asgn_{uuid4().hex[:10]}",
                    "case_id": case["case_id"],
                    "finding_id": case["finding_id"],
                    "reviewer_id": rid,
                    "reviewer_slot": f"R{slot_i}",
                    "status": "PENDING",
                    "assigned_at": utc_now(),
                }
            )

    record = {
        "kind": "independent_reviewer_assignments",
        "schema_version": "websec_phase8_19_assignments_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "reviewer_ids": unique,
        "n_reviewers": len(unique),
        "n_assignments": len(assignments),
        "min_independent_reviewers": MIN_INDEPENDENT_REVIEWERS,
        "assignments": assignments,
        # Lab dual-review ≠ external expert panel unless explicitly claimed
        "independent_expert_gt": False,
        "claim_independent_experts": False,
    }
    assessment.dual_reviews.append(record)
    assessment.append_activity(
        "independent_reviewers_assigned",
        summary=f"Assigned {len(unique)} independent reviewers to {pkg.get('n_cases')} cases",
        payload={
            "n_reviewers": len(unique),
            "n_assignments": len(assignments),
        },
    )
    return {"ok": True, **record, "package": pkg}


def record_evidence_based_label(
    assessment: AssessmentRecord,
    *,
    case_id: str,
    finding_id: str,
    reviewer_id: str,
    evidence_sufficiency: str,
    finding_correctness: str,
    rationale: str = "",
    confidence: str = "medium",
    primary_label: str | None = None,
) -> dict[str, Any]:
    """WP3: Evidence-based labeling by one independent reviewer."""
    es = str(evidence_sufficiency or "").upper()
    fc = str(finding_correctness or "").upper()
    if es not in EVIDENCE_SUFFICIENCY:
        return {"ok": False, "error": "invalid_evidence_sufficiency", "allowed": sorted(EVIDENCE_SUFFICIENCY)}
    if fc not in FINDING_CORRECTNESS:
        return {"ok": False, "error": "invalid_finding_correctness", "allowed": sorted(FINDING_CORRECTNESS)}

    derived = _derive_primary_label(evidence_sufficiency=es, finding_correctness=fc)
    if primary_label is not None:
        pl = str(primary_label).upper()
        if pl not in PRIMARY_LABELS:
            return {"ok": False, "error": "invalid_primary_label", "allowed": sorted(PRIMARY_LABELS)}
        # Explicit primary must not contradict derived unless undetermined path
        if pl != derived:
            return {
                "ok": False,
                "error": "primary_label_inconsistent_with_evidence_fields",
                "derived": derived,
                "provided": pl,
            }
    else:
        pl = derived

    # Ensure finding exists
    finding = next((f for f in assessment.findings if f.finding_id == finding_id), None)
    if finding is None:
        return {"ok": False, "error": "finding_not_found"}

    # Prevent same reviewer double-submit for same finding
    prior = [
        r
        for r in assessment.dual_reviews
        if r.get("kind") == "evidence_based_label"
        and r.get("finding_id") == finding_id
        and r.get("reviewer_id") == reviewer_id
    ]
    if prior:
        return {"ok": False, "error": "duplicate_reviewer_label", "existing": prior[0]}

    row = {
        "kind": "evidence_based_label",
        "schema_version": "websec_phase8_19_evidence_label_v1.0.0",
        "label_id": f"elabel_{uuid4().hex[:12]}",
        "case_id": case_id,
        "finding_id": finding_id,
        "reviewer_id": reviewer_id,
        "evidence_sufficiency": es,
        "finding_correctness": fc,
        "primary_label": pl,
        "gt_facing_label": _PRIMARY_TO_GT[pl],
        "rationale": rationale,
        "confidence": confidence,
        "completed_at": utc_now(),
        "completed": True,
        # Blind integrity: reviewer must not see prediction/confirmed
        "saw_system_prediction": False,
        "saw_confirmed": False,
    }
    assessment.dual_reviews.append(row)
    assessment.append_activity(
        "evidence_based_label_recorded",
        summary=f"{reviewer_id} labeled {finding_id} as {pl}",
        payload={
            "finding_id": finding_id,
            "reviewer_id": reviewer_id,
            "primary_label": pl,
            "evidence_sufficiency": es,
            "finding_correctness": fc,
        },
    )
    return {"ok": True, "label": row}


def analyze_reviewer_agreement(assessment: AssessmentRecord) -> dict[str, Any]:
    """WP4: Agreement / disagreement across ≥2 evidence-based labels per finding."""
    by_finding: dict[str, list[dict[str, Any]]] = {}
    for row in assessment.dual_reviews:
        if row.get("kind") != "evidence_based_label":
            continue
        by_finding.setdefault(str(row["finding_id"]), []).append(row)

    paired_a: list[str] = []
    paired_b: list[str] = []
    per_finding: list[dict[str, Any]] = []
    n_agree = 0
    n_disagree = 0
    n_insufficient_reviewers = 0

    for fid, rows in sorted(by_finding.items()):
        if len(rows) < MIN_INDEPENDENT_REVIEWERS:
            n_insufficient_reviewers += 1
            per_finding.append(
                {
                    "finding_id": fid,
                    "n_labels": len(rows),
                    "status": "INSUFFICIENT_REVIEWERS",
                    "labels": [r.get("primary_label") for r in rows],
                    "reviewer_ids": [r.get("reviewer_id") for r in rows],
                }
            )
            continue

        # Use first two distinct reviewers chronologically
        ordered = sorted(rows, key=lambda r: str(r.get("completed_at") or ""))
        a, b = ordered[0], ordered[1]
        la, lb = a["primary_label"], b["primary_label"]
        paired_a.append(la)
        paired_b.append(lb)
        agree = la == lb
        if agree:
            n_agree += 1
            status = "AGREE"
        else:
            n_disagree += 1
            status = "DISAGREE"
        per_finding.append(
            {
                "finding_id": fid,
                "n_labels": len(rows),
                "status": status,
                "label_a": la,
                "label_b": lb,
                "reviewer_a": a.get("reviewer_id"),
                "reviewer_b": b.get("reviewer_id"),
                "needs_adjudication": not agree,
            }
        )

    n_paired = n_agree + n_disagree
    kappa = _cohen_kappa(paired_a, paired_b) if n_paired else None
    agree_rate = (n_agree / n_paired) if n_paired else None

    # Also label distribution
    all_labels = [r["primary_label"] for rows in by_finding.values() for r in rows]
    dist = dict(Counter(all_labels))

    result = {
        "schema_version": "websec_phase8_19_agreement_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "min_independent_reviewers": MIN_INDEPENDENT_REVIEWERS,
        "n_findings_labeled": len(by_finding),
        "n_paired": n_paired,
        "n_agree": n_agree,
        "n_disagree": n_disagree,
        "n_insufficient_reviewers": n_insufficient_reviewers,
        "agreement_rate": agree_rate,
        "cohen_kappa": kappa,
        "agreement_rate_wilson_95": (
            wilson_interval(n_agree, n_paired) if n_paired else None
        ),
        "label_distribution": dist,
        "per_finding": per_finding,
        "independent_expert_gt": False,
        "note": (
            "Agreement over evidence-based primary labels from ≥2 reviewers. "
            "Lab dual-review does not by itself equal external expert validation."
        ),
    }
    assessment.append_activity(
        "independent_agreement_analyzed",
        summary=f"Agreement n_paired={n_paired} agree={n_agree} disagree={n_disagree}",
        payload={
            "n_paired": n_paired,
            "n_agree": n_agree,
            "n_disagree": n_disagree,
            "cohen_kappa": kappa,
        },
        record_kind="DERIVED_SUMMARY",
    )
    return result


def adjudicate_disagreement(
    assessment: AssessmentRecord,
    *,
    finding_id: str,
    adjudicator_id: str,
    primary_label: str,
    rationale: str = "",
    apply_verification_state: bool = True,
) -> dict[str, Any]:
    """WP5 helper: adjudicate a disagreed finding; store adjudication record."""
    pl = str(primary_label).upper()
    if pl not in PRIMARY_LABELS:
        return {"ok": False, "error": "invalid_primary_label", "allowed": sorted(PRIMARY_LABELS)}

    finding = next((f for f in assessment.findings if f.finding_id == finding_id), None)
    if finding is None:
        return {"ok": False, "error": "finding_not_found"}

    row = {
        "kind": "independent_adjudication",
        "schema_version": "websec_phase8_19_adjudication_v1.0.0",
        "adjudication_id": f"adj_{uuid4().hex[:12]}",
        "finding_id": finding_id,
        "adjudicator_id": adjudicator_id,
        "primary_label": pl,
        "gt_facing_label": _PRIMARY_TO_GT[pl],
        "rationale": rationale,
        "completed_at": utc_now(),
    }
    assessment.dual_reviews.append(row)

    applied = None
    if apply_verification_state and pl in {LABEL_SUPPORTED, LABEL_NOT_SUPPORTED}:
        decision = "confirm" if pl == LABEL_SUPPORTED else "reject"
        # Move to reviewable state if needed then adjudicate via existing human-only path
        if finding.verification_state not in {
            VerificationState.HUMAN_REVIEW_REQUIRED.value,
            VerificationState.CORROBORATED.value,
            VerificationState.EVIDENCE_SUPPORTED.value,
            VerificationState.CANDIDATE.value,
            VerificationState.SCANNER_REPORTED.value,
        }:
            # Already terminal — record adjudication only, do not force rewrite
            applied = {"ok": True, "skipped_state_apply": True, "reason": "terminal_state"}
        else:
            if finding.verification_state == VerificationState.SCANNER_REPORTED.value:
                finding.verification_state = VerificationState.CANDIDATE.value
            applied = adjudicate(
                assessment,
                finding_id,
                adjudicator_id=adjudicator_id,
                decision=decision,
                note=rationale or f"phase8_19:{pl}",
            )
    elif apply_verification_state and pl == LABEL_UNDETERMINED:
        finding.verification_state = VerificationState.UNVERIFIABLE.value
        finding.confirmed = False
        finding.evidence_notes.append(f"adjudication_undetermined:{adjudicator_id}")
        applied = {"ok": True, "state": finding.verification_state}

    assessment.append_activity(
        "independent_adjudication_recorded",
        summary=f"Adjudicator {adjudicator_id} → {pl} on {finding_id}",
        payload=row,
    )
    return {"ok": True, "adjudication": row, "applied": applied}


def build_independent_ground_truth(
    assessment: AssessmentRecord,
    *,
    out_dir: Path,
    agreement: dict[str, Any] | None = None,
    package: dict[str, Any] | None = None,
    claim_independent_experts: bool = False,
) -> dict[str, Any]:
    """WP5: Export GT — agreed labels + separately stored adjudicated disagreements."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts and "websec_independent_v1" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    agreement = agreement or analyze_reviewer_agreement(assessment)
    package = package or build_blinded_independent_package(assessment)

    # Index labels and adjudications
    labels_by_fid: dict[str, list[dict[str, Any]]] = {}
    adjudications: dict[str, dict[str, Any]] = {}
    for row in assessment.dual_reviews:
        if row.get("kind") == "evidence_based_label":
            labels_by_fid.setdefault(str(row["finding_id"]), []).append(row)
        elif row.get("kind") == "independent_adjudication":
            adjudications[str(row["finding_id"])] = row

    agreed_rows: list[dict[str, Any]] = []
    adjudicated_rows: list[dict[str, Any]] = []
    pending_disagreement: list[dict[str, Any]] = []

    for item in agreement.get("per_finding") or []:
        fid = item["finding_id"]
        if item.get("status") == "AGREE":
            pl = item.get("label_a")
            agreed_rows.append(
                {
                    "finding_id": fid,
                    "finding_key": fid,
                    "primary_label": pl,
                    "gt_facing_label": _PRIMARY_TO_GT.get(pl),
                    "source": "independent_reviewer_agreement",
                    "reviewer_a": item.get("reviewer_a"),
                    "reviewer_b": item.get("reviewer_b"),
                    "assessment_id": assessment.assessment_id,
                }
            )
        elif item.get("status") == "DISAGREE":
            adj = adjudications.get(fid)
            if adj:
                adjudicated_rows.append(
                    {
                        "finding_id": fid,
                        "finding_key": fid,
                        "primary_label": adj.get("primary_label"),
                        "gt_facing_label": adj.get("gt_facing_label"),
                        "source": "adjudication_after_disagreement",
                        "adjudicator_id": adj.get("adjudicator_id"),
                        "label_a": item.get("label_a"),
                        "label_b": item.get("label_b"),
                        "reviewer_a": item.get("reviewer_a"),
                        "reviewer_b": item.get("reviewer_b"),
                        "rationale": adj.get("rationale"),
                        "assessment_id": assessment.assessment_id,
                    }
                )
            else:
                pending_disagreement.append(
                    {
                        "finding_id": fid,
                        "label_a": item.get("label_a"),
                        "label_b": item.get("label_b"),
                        "status": "AWAITING_ADJUDICATION",
                    }
                )

    # Persist separately
    agreed_path = out_dir / "GT_AGREED.jsonl"
    adj_path = out_dir / "GT_ADJUDICATED.jsonl"
    pending_path = out_dir / "GT_PENDING_DISAGREEMENT.jsonl"
    with agreed_path.open("w", encoding="utf-8") as fh:
        for r in agreed_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    with adj_path.open("w", encoding="utf-8") as fh:
        for r in adjudicated_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    with pending_path.open("w", encoding="utf-8") as fh:
        for r in pending_disagreement:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    (out_dir / "BLINDED_PACKAGE.json").write_text(
        json.dumps(package, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "AGREEMENT.json").write_text(
        json.dumps(agreement, indent=2, default=str), encoding="utf-8"
    )

    # Combined GT (agreed + adjudicated only — pending excluded)
    combined = agreed_rows + adjudicated_rows
    combined_path = out_dir / "GROUND_TRUTH.jsonl"
    with combined_path.open("w", encoding="utf-8") as fh:
        for r in combined:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    meta = {
        "schema_version": "websec_phase8_19_ground_truth_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "n_agreed": len(agreed_rows),
        "n_adjudicated": len(adjudicated_rows),
        "n_pending_disagreement": len(pending_disagreement),
        "n_gt_rows": len(combined),
        "paths": {
            "agreed": str(agreed_path).replace("\\", "/"),
            "adjudicated": str(adj_path).replace("\\", "/"),
            "pending_disagreement": str(pending_path).replace("\\", "/"),
            "combined": str(combined_path).replace("\\", "/"),
            "blinded_package": str(out_dir / "BLINDED_PACKAGE.json").replace("\\", "/"),
            "agreement": str(out_dir / "AGREEMENT.json").replace("\\", "/"),
        },
        "independent_expert_gt": bool(claim_independent_experts),
        "claim_independent_experts": bool(claim_independent_experts),
        "not_gold_standard": not claim_independent_experts,
        "sealed_datasets_modified": False,
        "created_at": utc_now(),
        "note": (
            "Disagreements stored separately in GT_ADJUDICATED.jsonl after adjudication; "
            "pending disagreements are not promoted to GT. "
            "Lab dual-review is not external expert gold unless claim_independent_experts."
        ),
    }
    (out_dir / "MANIFEST.json").write_text(
        json.dumps(meta, indent=2, default=str), encoding="utf-8"
    )
    assessment.append_activity(
        "independent_ground_truth_exported",
        summary=(
            f"GT export agreed={len(agreed_rows)} "
            f"adjudicated={len(adjudicated_rows)} pending={len(pending_disagreement)}"
        ),
        payload=meta,
    )
    return meta


def run_independent_human_review_workflow(
    assessment: AssessmentRecord,
    *,
    out_dir: Path,
    reviewer_ids: list[str],
    labels: list[dict[str, Any]],
    adjudications: list[dict[str, Any]] | None = None,
    claim_independent_experts: bool = False,
) -> dict[str, Any]:
    """Run full Phase 8.19 workflow offline and write report pack.

    ``labels`` items:
      {case_id?, finding_id, reviewer_id, evidence_sufficiency, finding_correctness, rationale?}
    ``adjudications`` items:
      {finding_id, adjudicator_id, primary_label, rationale?}
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts and "websec_independent_v1" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    # Never claim experts unless explicitly requested AND ≥2 reviewers present
    if claim_independent_experts and len({str(r).strip() for r in reviewer_ids if str(r).strip()}) < 2:
        claim_independent_experts = False

    package = build_blinded_independent_package(assessment, reviewer_ids=reviewer_ids)
    assign = assign_independent_reviewers(
        assessment, reviewer_ids=reviewer_ids, package=package
    )
    if not assign.get("ok"):
        return {"ok": False, "error": assign.get("error"), "assign": assign}

    # Map finding_id → case_id from package
    case_by_fid = {
        c["finding_id"]: c["case_id"] for c in (package.get("cases") or [])
    }

    label_results = []
    for lab in labels:
        fid = lab["finding_id"]
        result = record_evidence_based_label(
            assessment,
            case_id=lab.get("case_id") or case_by_fid.get(fid, f"case_{fid}"),
            finding_id=fid,
            reviewer_id=lab["reviewer_id"],
            evidence_sufficiency=lab["evidence_sufficiency"],
            finding_correctness=lab["finding_correctness"],
            rationale=lab.get("rationale", ""),
            confidence=lab.get("confidence", "medium"),
            primary_label=lab.get("primary_label"),
        )
        label_results.append(result)

    agreement = analyze_reviewer_agreement(assessment)

    adj_results = []
    for adj in adjudications or []:
        adj_results.append(
            adjudicate_disagreement(
                assessment,
                finding_id=adj["finding_id"],
                adjudicator_id=adj["adjudicator_id"],
                primary_label=adj["primary_label"],
                rationale=adj.get("rationale", ""),
            )
        )

    # Recompute agreement snapshot after adjudication for reporting
    agreement_after = analyze_reviewer_agreement(assessment)
    gt = build_independent_ground_truth(
        assessment,
        out_dir=out_dir / "gt",
        agreement=agreement_after,
        package=package,
        claim_independent_experts=claim_independent_experts,
    )

    pack = {
        "schema_version": SCHEMA,
        "ok": True,
        "assessment_id": assessment.assessment_id,
        "blinded_package": {
            "n_cases": package.get("n_cases"),
            "prediction_and_confirmed_hidden": True,
            "leak_scan": package.get("leak_scan"),
        },
        "assignments": {
            "n_reviewers": assign.get("n_reviewers"),
            "n_assignments": assign.get("n_assignments"),
            "min_independent_reviewers": MIN_INDEPENDENT_REVIEWERS,
        },
        "labels": {
            "n_submitted": len(labels),
            "n_ok": sum(1 for r in label_results if r.get("ok")),
            "results": label_results,
        },
        "agreement": agreement_after,
        "adjudications": {
            "n_submitted": len(adjudications or []),
            "n_ok": sum(1 for r in adj_results if r.get("ok")),
            "results": adj_results,
        },
        "ground_truth": gt,
        "independent_expert_gt": bool(claim_independent_experts),
        "claim_independent_experts": bool(claim_independent_experts),
        "constraints": {
            "offline_capable": True,
            "sealed_modified": False,
            "audit_marks_confirmed_without_human": False,
        },
        "created_at": utc_now(),
    }

    (out_dir / "INDEPENDENT_REVIEW_WORKFLOW.json").write_text(
        json.dumps(pack, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "STATUS.md").write_text(
        _status_md(pack),
        encoding="utf-8",
    )
    (out_dir / "WORKFLOW_REPORT.md").write_text(
        _workflow_md(pack),
        encoding="utf-8",
    )
    return pack


def _status_md(pack: dict[str, Any]) -> str:
    agr = pack.get("agreement") or {}
    gt = pack.get("ground_truth") or {}
    return f"""# Phase 8.19 — Independent Human Review Workflow

| Metric | Value |
|--------|-------|
| Cases | {pack.get('blinded_package', {}).get('n_cases')} |
| Reviewers | {pack.get('assignments', {}).get('n_reviewers')} |
| Paired | {agr.get('n_paired')} |
| Agree | {agr.get('n_agree')} |
| Disagree | {agr.get('n_disagree')} |
| Kappa | {agr.get('cohen_kappa')} |
| GT agreed | {gt.get('n_agreed')} |
| GT adjudicated | {gt.get('n_adjudicated')} |
| Pending disagreement | {gt.get('n_pending_disagreement')} |
| Independent expert GT claimed | `{pack.get('claim_independent_experts')}` |
| Leak-free blind pack | `{pack.get('blinded_package', {}).get('leak_scan', {}).get('ok')}` |
"""


def _workflow_md(pack: dict[str, Any]) -> str:
    agr = pack.get("agreement") or {}
    lines = [
        "# Phase 8.19 — Independent Human Review Workflow Report",
        "",
        "## Work packages",
        "",
        "1. **Blinded review dataset** — AI `system_prediction` and `confirmed` hidden",
        "2. **Independent reviewers** — ≥2 distinct reviewer IDs per finding",
        "3. **Evidence-based labeling** — sufficiency + correctness → primary label",
        "4. **Agreement analysis** — agree/disagree + Cohen κ",
        "5. **Ground truth** — agreed rows + separately stored adjudications",
        "",
        "## Agreement",
        "",
        f"- Paired: `{agr.get('n_paired')}`",
        f"- Agree: `{agr.get('n_agree')}`",
        f"- Disagree: `{agr.get('n_disagree')}`",
        f"- Cohen κ: `{agr.get('cohen_kappa')}`",
        "",
        "## Honesty",
        "",
        f"- `claim_independent_experts`: `{pack.get('claim_independent_experts')}`",
        "- Lab dual-review ≠ external expert gold unless explicitly claimed",
        "- Disagreements are not silently collapsed into GT without adjudication",
        "",
    ]
    return "\n".join(lines)
