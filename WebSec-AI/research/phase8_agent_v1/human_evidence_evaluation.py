"""Phase 9.6 — Blinded human evaluation of FROZEN GPU evidence reasoning.

Offline workflow only. Does not rerun inference, invent labels, or mark CONFIRMED.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.autonomous_assessment_v1.blinded_gt import FORBIDDEN_BLIND_FIELDS, _cohen_kappa
from research.autonomous_execution_v1.events import utc_now
from research.eval.ablation_stats_plan import wilson_interval
from research.phase8_agent_v1.command_center_bridge import build_event_stream
from research.phase8_agent_v1.live_evidence_pipeline import verify_cas_artifact
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256

SCHEMA = "websec_phase9_6_human_evidence_evaluation_v1.0.0"
MIN_REVIEWERS = 2
NOT_RECORDED = "NOT RECORDED"

DEFAULT_GPU_DIR = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_5_gpu_evidence_reasoning"
)
DEFAULT_PACKS_DIR = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_5_evidence_reasoning"
)
DEFAULT_OUT = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_6_human_evaluation"
)
PILOT_OBS = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_3_live_pilot"
    / "obs"
)

PRIMARY_LABELS = frozenset(
    {"SUPPORTED", "PARTIALLY_SUPPORTED", "NOT_SUPPORTED", "UNDETERMINED"}
)
JUDGMENT_FIELDS = (
    "evidence_grounding",
    "reasoning_correctness",
    "cwe_attribution_support",
    "unsupported_claims",
    "appropriate_abstention",
)

# Fields / tokens that must not appear in reviewer-facing case bodies
PHASE96_LEAK_TOKENS = (
    "FROZEN",
    "Qwen",
    "adapter_sha256",
    "EXPECTED_ADAPTER",
    "51aec887",
    "schema_valid",
    "schema_reasons",
    "MODEL_ANALYSIS",
    "MODEL_SCHEMA_REJECTED",
    "gpu_inference",
    "Milestone B",
    "WEBSEC_MILESTONE",
    "system_prediction",
    "human_confirmed",
    "CONFIRMED",
)

PHASE96_FORBIDDEN_CASE_KEYS = FORBIDDEN_BLIND_FIELDS | frozenset(
    {
        "model_identity",
        "adapter_sha256",
        "expected_adapter_sha256",
        "schema_valid",
        "schema_reasons",
        "attribution",
        "gpu_inference",
        "raw_source",
        "inference_configuration",
        "token_usage",
        "latency_ms",
        "provenance",
        "validation_reasons",
        "error",
        "ok",
    }
)


def stable_case_id(*, finding_id: str, artifact_sha256: str, observation_id: str) -> str:
    """Deterministic case ID from immutable evidence identities."""
    material = f"{finding_id}|{artifact_sha256}|{observation_id}".encode("utf-8")
    return f"hev_{hashlib.sha256(material).hexdigest()[:20]}"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _find_raw_file(gpu_dir: Path, raw_ref: str) -> Path | None:
    """Locate raw model output; tolerate nested model_raw/model_raw layout."""
    candidates = [
        gpu_dir / "model_raw" / f"{raw_ref}.txt",
        gpu_dir / "model_raw" / "model_raw" / f"{raw_ref}.txt",
    ]
    for p in candidates:
        if p.is_file():
            return p
    # Fallback scan
    for p in (gpu_dir / "model_raw").rglob(f"{raw_ref}.txt"):
        if p.is_file():
            return p
    return None


def verify_input_integrity(
    *,
    gpu_dir: Path | None = None,
    packs_dir: Path | None = None,
    obs_root: Path | None = None,
) -> dict[str, Any]:
    """Verify 25 packs, CAS, raw hashes, and FROZEN identity. No fabrication."""
    gpu_dir = Path(gpu_dir or DEFAULT_GPU_DIR)
    packs_dir = Path(packs_dir or DEFAULT_PACKS_DIR)
    obs_root = Path(obs_root or PILOT_OBS)

    issues: list[dict[str, Any]] = []
    pack_rows: list[dict[str, Any]] = []
    raw_rows: list[dict[str, Any]] = []

    packs_path = packs_dir / "EVIDENCE_CONTEXT_PACKS.json"
    if not packs_path.is_file():
        return {
            "ok": False,
            "error": "packs_missing",
            "path": str(packs_path),
            "issues": [{"error": "packs_missing"}],
        }
    packs_blob = json.loads(packs_path.read_text(encoding="utf-8"))
    packs = list(packs_blob.get("packs") or [])

    analyses = json.loads((gpu_dir / "MODEL_ANALYSES.json").read_text(encoding="utf-8"))
    raw_index = json.loads((gpu_dir / "RAW_OUTPUT_INDEX.json").read_text(encoding="utf-8"))
    schema_val = json.loads((gpu_dir / "SCHEMA_VALIDATION.json").read_text(encoding="utf-8"))
    identity = json.loads((gpu_dir / "FROZEN_IDENTITY.json").read_text(encoding="utf-8"))

    by_fid_analysis = {a.get("finding_id"): a for a in analyses}
    by_fid_raw = {r.get("finding_id"): r for r in raw_index}
    by_fid_schema = {s.get("finding_id"): s for s in schema_val}

    if len(packs) != 25:
        issues.append({"error": "unexpected_pack_count", "n": len(packs), "expected": 25})
    if len(analyses) != 25:
        issues.append({"error": "unexpected_analysis_count", "n": len(analyses), "expected": 25})
    if len(raw_index) != 25:
        issues.append({"error": "unexpected_raw_index_count", "n": len(raw_index), "expected": 25})

    identity_ok = (
        bool(identity.get("ok"))
        and identity.get("adapter_sha256") == EXPECTED_ADAPTER_SHA256
        and not bool(identity.get("skipped_hash"))
    )
    if not identity_ok:
        issues.append(
            {
                "error": "adapter_identity_mismatch",
                "adapter_sha256": identity.get("adapter_sha256"),
                "expected": EXPECTED_ADAPTER_SHA256,
                "skipped_hash": identity.get("skipped_hash"),
            }
        )

    for pack in packs:
        fid = pack.get("finding_id")
        evid = pack.get("evidence_ids") or {}
        sha = str(evid.get("artifact_sha256") or "")
        cas = verify_cas_artifact(obs_root, sha) if sha else {"ok": False, "error": "missing_sha"}
        row = {
            "finding_id": fid,
            "cas_ok": bool(cas.get("ok")),
            "artifact_sha256": sha,
            "observation_id": evid.get("observation_id"),
            "execution_id": evid.get("execution_id"),
            "cas": {
                "ok": cas.get("ok"),
                "computed_sha256": cas.get("computed_sha256"),
                "byte_size": cas.get("byte_size"),
                "error": cas.get("error"),
            },
        }
        if not cas.get("ok"):
            issues.append({"error": "cas_failure", "finding_id": fid, "detail": cas})
        pack_rows.append(row)

        raw_meta = by_fid_raw.get(fid) or {}
        raw_ref = raw_meta.get("raw_output_ref")
        expected_hash = raw_meta.get("raw_output_sha256")
        path = _find_raw_file(gpu_dir, str(raw_ref)) if raw_ref else None
        if path is None:
            issues.append(
                {
                    "error": "raw_output_missing",
                    "finding_id": fid,
                    "raw_output_ref": raw_ref,
                }
            )
            raw_rows.append(
                {
                    "finding_id": fid,
                    "ok": False,
                    "error": "raw_output_missing",
                    "raw_output_ref": raw_ref,
                }
            )
            continue
        text = path.read_text(encoding="utf-8")
        computed = _sha256_text(text)
        hash_ok = (expected_hash is None) or (computed == expected_hash)
        if not hash_ok:
            issues.append(
                {
                    "error": "raw_hash_mismatch",
                    "finding_id": fid,
                    "expected": expected_hash,
                    "computed": computed,
                }
            )
        raw_rows.append(
            {
                "finding_id": fid,
                "ok": hash_ok,
                "raw_output_ref": raw_ref,
                "raw_output_path": str(path),
                "expected_sha256": expected_hash,
                "computed_sha256": computed,
                "byte_size": path.stat().st_size,
            }
        )

        if fid not in by_fid_analysis:
            issues.append({"error": "analysis_missing", "finding_id": fid})
        if fid not in by_fid_schema:
            issues.append({"error": "schema_row_missing", "finding_id": fid})

    n_schema_valid = sum(1 for s in schema_val if s.get("schema_valid"))
    n_schema_rejected = sum(1 for s in schema_val if not s.get("schema_valid"))

    return {
        "schema_version": "websec_phase9_6_input_integrity_v1.0.0",
        "created_at": utc_now(),
        "ok": len(issues) == 0 and len(packs) == 25 and len(raw_rows) == 25,
        "n_packs": len(packs),
        "n_analyses": len(analyses),
        "n_raw_verified": sum(1 for r in raw_rows if r.get("ok")),
        "n_cas_verified": sum(1 for r in pack_rows if r.get("cas_ok")),
        "n_schema_valid": n_schema_valid,
        "n_schema_rejected": n_schema_rejected,
        "frozen_identity": {
            "ok": identity_ok,
            "model_identity": identity.get("model_identity"),
            "adapter_sha256": identity.get("adapter_sha256"),
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "skipped_hash": bool(identity.get("skipped_hash")),
        },
        "pack_rows": pack_rows,
        "raw_rows": raw_rows,
        "issues": issues,
        "source": {
            "gpu_dir": str(gpu_dir),
            "packs_dir": str(packs_dir),
            "obs_root": str(obs_root),
        },
        "honesty": {
            "phase95_artifacts_modified": False,
            "fabricated_outputs": False,
            "gpu_inference_rerun": False,
        },
    }


def _structured_fields_for_review(analysis_row: dict[str, Any], schema_valid: bool) -> dict[str, Any]:
    """Expose structured analysis for reviewers; NOT RECORDED when unavailable."""
    required = (
        "finding_id",
        "evidence_summary",
        "technical_interpretation",
        "evidence_sufficiency",
        "severity_rationale",
        "potential_impact",
        "remediation_recommendation",
        "confidence",
        "limitations",
        "evidence_refs",
    )
    if not schema_valid:
        return {k: NOT_RECORDED for k in required}
    analysis = analysis_row.get("analysis")
    if not isinstance(analysis, dict):
        return {k: NOT_RECORDED for k in required}
    out: dict[str, Any] = {}
    for k in required:
        val = analysis.get(k)
        out[k] = NOT_RECORDED if val is None or val == "" else val
    # Never carry confirmation / model status into blinded view
    out.pop("human_confirmed", None)
    out.pop("model_assessed_status", None)
    out.pop("scanner_reported_status", None)
    return out


def _extract_cwe_mentions(raw_text: str) -> list[str]:
    return sorted(set(re.findall(r"\bCWE-\d+\b", raw_text or "", flags=re.I)))


def build_blinded_case(
    *,
    pack: dict[str, Any],
    analysis_row: dict[str, Any],
    schema_row: dict[str, Any],
    raw_text: str | None,
    raw_meta: dict[str, Any],
) -> dict[str, Any]:
    """Reviewer-facing case: evidence + raw analysis; no model identity / schema status."""
    evid = pack.get("evidence_ids") or {}
    snap = pack.get("finding_snapshot") or {}
    schema_valid = bool(schema_row.get("schema_valid"))
    case_id = stable_case_id(
        finding_id=str(pack.get("finding_id")),
        artifact_sha256=str(evid.get("artifact_sha256") or ""),
        observation_id=str(evid.get("observation_id") or ""),
    )
    structured = _structured_fields_for_review(analysis_row, schema_valid)
    cwe_mentions = _extract_cwe_mentions(raw_text or "")

    case = {
        "schema_version": "websec_phase9_6_blinded_case_v1.0.0",
        "case_id": case_id,
        "blinded": True,
        "evidence_context": {
            "finding_id": pack.get("finding_id"),
            "title": snap.get("title"),
            "tool_id": snap.get("tool_id"),
            "target": snap.get("target"),
            "endpoint": snap.get("endpoint"),
            "detection_type": snap.get("detection_type"),
            "severity_reported_by_scanner": snap.get("severity"),
            "scanner_alert_id": evid.get("scanner_alert_id"),
            "details_compact": snap.get("details_compact"),
            "provenance_refs": {
                "finding_id": evid.get("finding_id"),
                "observation_id": evid.get("observation_id"),
                "artifact_sha256": evid.get("artifact_sha256"),
                "execution_id": evid.get("execution_id"),
                "scanner_alert_id": evid.get("scanner_alert_id"),
            },
            "cas_verified_at_source": bool(pack.get("cas_verified")),
        },
        "model_output": {
            "raw_analysis": raw_text if raw_text is not None else NOT_RECORDED,
            "raw_available": raw_text is not None,
            "raw_output_sha256": raw_meta.get("raw_output_sha256") or NOT_RECORDED,
            "structured_analysis": structured,
            "cwe_mentions_in_raw": cwe_mentions,
            "note": (
                "Structured fields are NOT RECORDED when the original structured "
                "analysis was unavailable or rejected. Raw text is preserved unmodified."
            ),
        },
        "review_instructions": {
            "primary_labels": sorted(PRIMARY_LABELS),
            "judgment_dimensions": list(JUDGMENT_FIELDS),
            "prompt": (
                "Independently judge whether the model analysis is evidence-grounded "
                "and correctly reasoned given ONLY the supplied evidence context and "
                "model output. Label CWE attributions as supported only if the evidence "
                "pack substantiates them. Do not treat model text as ground truth. "
                "Do not mark findings CONFIRMED."
            ),
            "require_rationale_on_disagreement": True,
            "cannot_mark_confirmed": True,
        },
        "prediction_hidden": True,
        "schema_status_hidden": True,
        "model_identity_hidden": True,
        "prior_human_decision_hidden": True,
    }
    for bad in PHASE96_FORBIDDEN_CASE_KEYS:
        case.pop(bad, None)
    return case


def scan_blind_leaks(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Automated leakage scan over reviewer-facing case structure.

    Raw model text is excluded from token scan so unsupported claims remain
    reviewable without being treated as packaging leaks.
    """
    leaks: list[dict[str, Any]] = []
    for case in cases:
        scrubbed = json.loads(json.dumps(case, ensure_ascii=False))
        mo = scrubbed.get("model_output")
        if isinstance(mo, dict):
            # Preserve flags; blank raw body for packaging-leak scan only
            mo["raw_analysis"] = "<raw_omitted_from_leak_scan>"
            # CWE mentions are intentional for reviewers
            mo.pop("cwe_mentions_in_raw", None)
        blob = json.dumps(scrubbed, ensure_ascii=False)
        for token in PHASE96_LEAK_TOKENS:
            if token not in blob:
                continue
            # Instructional "CONFIRMED" / cannot_mark_confirmed is allowed
            if token in {"CONFIRMED", "human_confirmed"}:
                if "cannot_mark_confirmed" in blob or "Do not mark findings CONFIRMED" in blob:
                    if case.get("confirmed") is True or case.get("human_confirmed") is True:
                        leaks.append({"case_id": case.get("case_id"), "token": token})
                    continue
            leaks.append({"case_id": case.get("case_id"), "token": token})
        for key in PHASE96_FORBIDDEN_CASE_KEYS:
            if key in case:
                leaks.append({"case_id": case.get("case_id"), "forbidden_key": key})
        # Top-level confirmation leakage
        if case.get("confirmed") is True or case.get("human_confirmed") is True:
            leaks.append({"case_id": case.get("case_id"), "token": "confirmation_true"})
    return {
        "ok": len(leaks) == 0,
        "n_leaks": len(leaks),
        "leaks": leaks,
    }


def build_review_assignments(
    cases: list[dict[str, Any]],
    *,
    reviewer_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Assign ≥2 distinct reviewer slots per case. No labels fabricated."""
    reviewers = list(reviewer_ids or ["reviewer_A", "reviewer_B"])
    if len(set(reviewers)) < MIN_REVIEWERS:
        raise ValueError("requires_at_least_two_distinct_reviewer_ids")
    assignments = []
    for case in cases:
        slots = []
        for rid in reviewers[:MIN_REVIEWERS]:
            slots.append(
                {
                    "reviewer_id": rid,
                    "case_id": case["case_id"],
                    "status": "PENDING",
                    "label_ref": None,
                    "cannot_see_other_reviewers": True,
                }
            )
        assignments.append(
            {
                "case_id": case["case_id"],
                "finding_id": (case.get("evidence_context") or {}).get("finding_id"),
                "reviewer_slots": slots,
                "n_required": MIN_REVIEWERS,
                "n_submitted": 0,
            }
        )
    return {
        "schema_version": "websec_phase9_6_review_assignments_v1.0.0",
        "created_at": utc_now(),
        "min_reviewers_per_case": MIN_REVIEWERS,
        "reviewer_ids": reviewers[:MIN_REVIEWERS],
        "n_cases": len(assignments),
        "assignments": assignments,
        "note": "Slots only — no reviews submitted until humans record labels.",
    }


def load_review_labels(path: Path) -> list[dict[str, Any]]:
    if not path.is_file() or path.stat().st_size == 0:
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def load_adjudications(path: Path) -> list[dict[str, Any]]:
    return load_review_labels(path)


def compute_reviewer_agreement(labels: list[dict[str, Any]]) -> dict[str, Any]:
    """Agreement over primary_label when ≥2 reviewers submitted per case."""
    by_case: dict[str, list[dict[str, Any]]] = {}
    for lab in labels:
        by_case.setdefault(str(lab.get("case_id")), []).append(lab)

    paired_a: list[str] = []
    paired_b: list[str] = []
    per_case = []
    for case_id, rows in sorted(by_case.items()):
        # Keep first two distinct reviewers
        seen: set[str] = set()
        ordered: list[dict[str, Any]] = []
        for r in rows:
            rid = str(r.get("reviewer_id"))
            if rid in seen:
                continue
            seen.add(rid)
            ordered.append(r)
            if len(ordered) >= 2:
                break
        if len(ordered) < 2:
            per_case.append(
                {
                    "case_id": case_id,
                    "n_reviewers": len(ordered),
                    "agree": None,
                    "status": "awaiting_second_reviewer",
                }
            )
            continue
        la = str(ordered[0].get("primary_label") or "")
        lb = str(ordered[1].get("primary_label") or "")
        agree = la == lb and la in PRIMARY_LABELS
        paired_a.append(la)
        paired_b.append(lb)
        per_case.append(
            {
                "case_id": case_id,
                "n_reviewers": 2,
                "reviewer_ids": [ordered[0].get("reviewer_id"), ordered[1].get("reviewer_id")],
                "labels": [la, lb],
                "agree": agree,
                "status": "paired",
            }
        )

    n_paired = len(paired_a)
    n_agree = sum(1 for a, b in zip(paired_a, paired_b) if a == b)
    kappa = _cohen_kappa(paired_a, paired_b) if n_paired else None
    return {
        "schema_version": "websec_phase9_6_reviewer_agreement_v1.0.0",
        "created_at": utc_now(),
        "n_label_rows": len(labels),
        "n_cases_with_labels": len(by_case),
        "n_paired_cases": n_paired,
        "n_agree": n_agree if n_paired else None,
        "raw_agreement": (n_agree / n_paired) if n_paired else None,
        "cohen_kappa": kappa,
        "agreement_rate_wilson_95": (
            wilson_interval(n_agree, n_paired) if n_paired else None
        ),
        "per_case": per_case,
        "awaiting_human_labels": n_paired == 0,
        "independent_expert_validation_claimed": False,
        "note": (
            "Cohen's kappa and agreement withheld until paired human labels exist. "
            "Do not claim independent expert validation without documented qualifications."
        ),
    }


def _rate_with_wilson(successes: int, n: int) -> dict[str, Any]:
    if n <= 0:
        return {
            "rate": None,
            "successes": 0,
            "n": 0,
            "wilson_95": None,
            "withheld": True,
            "reason": "denominator_unavailable",
        }
    return {
        "rate": successes / n,
        "successes": successes,
        "n": n,
        "wilson_95": wilson_interval(successes, n),
        "withheld": False,
    }


def compute_evaluation_metrics(
    *,
    cases: list[dict[str, Any]],
    schema_by_finding: dict[str, bool],
    labels: list[dict[str, Any]],
    agreement: dict[str, Any],
) -> dict[str, Any]:
    """Metrics split by all / schema-valid / schema-rejected. Honest empty state."""

    def subset_metrics(subset: list[dict[str, Any]], name: str) -> dict[str, Any]:
        case_ids = {c["case_id"] for c in subset}
        subset_labels = [l for l in labels if l.get("case_id") in case_ids]
        # Use adjudicated/primary labels when present — per first submitted label only for rates
        # Prefer majority of primary_label among submitted; if none, withhold
        by_case: dict[str, list[str]] = {}
        for lab in subset_labels:
            pl = str(lab.get("primary_label") or "")
            if pl in PRIMARY_LABELS:
                by_case.setdefault(str(lab["case_id"]), []).append(pl)

        # Dimension judgments (optional fields)
        dim_counts = {d: {"SUPPORTED": 0, "PARTIALLY_SUPPORTED": 0, "NOT_SUPPORTED": 0, "UNDETERMINED": 0, "n": 0} for d in JUDGMENT_FIELDS}
        for lab in subset_labels:
            judgments = lab.get("judgments") or {}
            for d in JUDGMENT_FIELDS:
                val = judgments.get(d)
                if val in PRIMARY_LABELS:
                    dim_counts[d][val] += 1
                    dim_counts[d]["n"] += 1

        n_cases = len(subset)
        n_with_any_label = len(by_case)
        grounding_pos = sum(
            1
            for labs in by_case.values()
            if Counter(labs).most_common(1)[0][0] in {"SUPPORTED", "PARTIALLY_SUPPORTED"}
        )
        reasoning_pos = sum(
            1
            for lab in subset_labels
            if (lab.get("judgments") or {}).get("reasoning_correctness")
            in {"SUPPORTED", "PARTIALLY_SUPPORTED"}
        )
        reasoning_n = sum(
            1
            for lab in subset_labels
            if (lab.get("judgments") or {}).get("reasoning_correctness") in PRIMARY_LABELS
        )
        cwe_unsup = sum(
            1
            for lab in subset_labels
            if (lab.get("judgments") or {}).get("cwe_attribution_support") == "NOT_SUPPORTED"
        )
        cwe_n = sum(
            1
            for lab in subset_labels
            if (lab.get("judgments") or {}).get("cwe_attribution_support") in PRIMARY_LABELS
        )
        abstain_ok = sum(
            1
            for lab in subset_labels
            if (lab.get("judgments") or {}).get("appropriate_abstention") == "SUPPORTED"
        )
        abstain_n = sum(
            1
            for lab in subset_labels
            if (lab.get("judgments") or {}).get("appropriate_abstention") in PRIMARY_LABELS
        )

        return {
            "cohort": name,
            "n_cases": n_cases,
            "n_cases_with_any_label": n_with_any_label,
            "n_label_rows": len(subset_labels),
            "awaiting_human_labels": n_with_any_label == 0,
            "evidence_grounding_support": _rate_with_wilson(grounding_pos, n_with_any_label),
            "reasoning_correctness": _rate_with_wilson(reasoning_pos, reasoning_n),
            "unsupported_cwe_attribution": _rate_with_wilson(cwe_unsup, cwe_n),
            "appropriate_abstention": _rate_with_wilson(abstain_ok, abstain_n),
            "dimension_counts": dim_counts,
            "precision": None,
            "recall": None,
            "f1": None,
            "classification_metrics_withheld": True,
            "classification_metrics_reason": (
                "Independent ground-truth labels / denominators unavailable; "
                "precision/recall/F1 withheld."
            ),
            "note": (
                "Schema validity is not treated as reasoning correctness. "
                "Model CWE attribution is not ground truth."
            ),
        }

    all_cases = list(cases)
    valid = [
        c
        for c in cases
        if schema_by_finding.get((c.get("evidence_context") or {}).get("finding_id")) is True
    ]
    rejected = [
        c
        for c in cases
        if schema_by_finding.get((c.get("evidence_context") or {}).get("finding_id")) is False
    ]

    return {
        "schema_version": "websec_phase9_6_evaluation_metrics_v1.0.0",
        "created_at": utc_now(),
        "all_25": subset_metrics(all_cases, "all_25"),
        "schema_valid_19": subset_metrics(valid, "schema_valid_19"),
        "schema_rejected_6": subset_metrics(rejected, "schema_rejected_6"),
        "reviewer_agreement": {
            "raw_agreement": agreement.get("raw_agreement"),
            "cohen_kappa": agreement.get("cohen_kappa"),
            "n_paired_cases": agreement.get("n_paired_cases"),
            "awaiting_human_labels": agreement.get("awaiting_human_labels"),
        },
        "human_evaluation_complete": False,
        "implementation_ready": True,
        "independent_expert_validation_claimed": False,
        "any_finding_confirmed": False,
    }


def build_cc_progress(
    *,
    n_cases: int,
    n_labels: int,
    n_adjudications: int,
    integrity_ok: bool,
    leak_ok: bool,
) -> dict[str, Any]:
    """Read-only CC events — no fake reviewer activity."""
    auth_events = [
        {
            "event_id": f"ev_{uuid4().hex[:10]}",
            "event_type": "human.evidence_review_progress",
            "timestamp": utc_now(),
            "payload": {
                "n_cases": n_cases,
                "n_labels_submitted": n_labels,
                "n_adjudications": n_adjudications,
                "reviews_complete": False,
                "integrity_ok": integrity_ok,
                "blinding_leak_scan_ok": leak_ok,
                "source": "phase9_6_human_evaluation",
                "note": "No human labels submitted yet." if n_labels == 0 else "Partial labels.",
            },
        }
    ]
    return build_event_stream(
        auth_events=auth_events,
        ooda={"dry_run": True, "multi_step": False, "executions": []},
        verification={
            "findings": [],
            "human_review_queue": [
                {
                    "reason": "phase9_6_awaiting_human_labels",
                    "n_cases": n_cases,
                    "n_labels_submitted": n_labels,
                }
            ],
        },
        report={"schema_version": SCHEMA, "7_evidence": []},
    )


def run_human_evaluation_pipeline(
    *,
    gpu_dir: Path | None = None,
    packs_dir: Path | None = None,
    out_dir: Path | None = None,
    reviewer_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Build Phase 9.6 artifacts from existing Phase 9.5 GPU outputs. No inference."""
    gpu_dir = Path(gpu_dir or DEFAULT_GPU_DIR)
    packs_dir = Path(packs_dir or DEFAULT_PACKS_DIR)
    out_dir = Path(out_dir or DEFAULT_OUT)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    integrity = verify_input_integrity(gpu_dir=gpu_dir, packs_dir=packs_dir)
    (out_dir / "INPUT_INTEGRITY.json").write_text(
        json.dumps(integrity, indent=2, default=str), encoding="utf-8"
    )

    packs = json.loads(
        (packs_dir / "EVIDENCE_CONTEXT_PACKS.json").read_text(encoding="utf-8")
    )["packs"]
    analyses = {
        a["finding_id"]: a
        for a in json.loads((gpu_dir / "MODEL_ANALYSES.json").read_text(encoding="utf-8"))
    }
    schema_rows = {
        s["finding_id"]: s
        for s in json.loads((gpu_dir / "SCHEMA_VALIDATION.json").read_text(encoding="utf-8"))
    }
    raw_index = {
        r["finding_id"]: r
        for r in json.loads((gpu_dir / "RAW_OUTPUT_INDEX.json").read_text(encoding="utf-8"))
    }

    cases_dir = out_dir / "blinded_cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    cases: list[dict[str, Any]] = []
    operator_map = []

    for pack in packs:
        fid = pack["finding_id"]
        raw_meta = raw_index.get(fid) or {}
        path = _find_raw_file(gpu_dir, str(raw_meta.get("raw_output_ref") or ""))
        raw_text = path.read_text(encoding="utf-8") if path else None
        case = build_blinded_case(
            pack=pack,
            analysis_row=analyses.get(fid) or {},
            schema_row=schema_rows.get(fid) or {},
            raw_text=raw_text,
            raw_meta=raw_meta,
        )
        cases.append(case)
        (cases_dir / f"{case['case_id']}.json").write_text(
            json.dumps(case, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        operator_map.append(
            {
                "case_id": case["case_id"],
                "finding_id": fid,
                "schema_valid": bool((schema_rows.get(fid) or {}).get("schema_valid")),
                "raw_output_ref": raw_meta.get("raw_output_ref"),
                "artifact_sha256": (pack.get("evidence_ids") or {}).get("artifact_sha256"),
            }
        )

    leak_scan = scan_blind_leaks(cases)
    assignments = build_review_assignments(cases, reviewer_ids=reviewer_ids)

    labels_path = out_dir / "REVIEW_LABELS.jsonl"
    adj_path = out_dir / "ADJUDICATION.jsonl"
    if not labels_path.exists():
        labels_path.write_text("", encoding="utf-8")
    if not adj_path.exists():
        adj_path.write_text("", encoding="utf-8")

    labels = load_review_labels(labels_path)
    adjudications = load_adjudications(adj_path)
    agreement = compute_reviewer_agreement(labels)
    schema_by_finding = {
        fid: bool(row.get("schema_valid")) for fid, row in schema_rows.items()
    }
    metrics = compute_evaluation_metrics(
        cases=cases,
        schema_by_finding=schema_by_finding,
        labels=labels,
        agreement=agreement,
    )

    manifest = {
        "schema_version": "websec_phase9_6_blinded_review_manifest_v1.0.0",
        "created_at": utc_now(),
        "n_cases": len(cases),
        "n_schema_valid": sum(1 for m in operator_map if m["schema_valid"]),
        "n_schema_rejected": sum(1 for m in operator_map if not m["schema_valid"]),
        "cases": [
            {
                "case_id": c["case_id"],
                "finding_id": (c.get("evidence_context") or {}).get("finding_id"),
                "blinded_case_path": f"blinded_cases/{c['case_id']}.json",
                "raw_available": (c.get("model_output") or {}).get("raw_available"),
                "cwe_mentions_in_raw": (c.get("model_output") or {}).get("cwe_mentions_in_raw"),
            }
            for c in cases
        ],
        "leak_scan": leak_scan,
        "blinding": {
            "model_identity_hidden": True,
            "adapter_hidden": True,
            "schema_status_hidden": True,
            "system_prediction_hidden": True,
            "prior_human_decision_hidden": True,
        },
        "note": (
            "Operator map with schema_valid is stored separately; "
            "reviewer case files omit schema status and model identity."
        ),
    }

    cc = build_cc_progress(
        n_cases=len(cases),
        n_labels=len(labels),
        n_adjudications=len(adjudications),
        integrity_ok=bool(integrity.get("ok")),
        leak_ok=bool(leak_scan.get("ok")),
    )

    limitations = """# Phase 9.6 — Limitations

- Human evaluation is **not complete** until reviewers submit labels.
- Empty `REVIEW_LABELS.jsonl` / `ADJUDICATION.jsonl` is intentional and honest.
- No synthetic reviewer labels were generated to demonstrate completion.
- Agreement (raw / Cohen's kappa) and support rates remain withheld or null until paired human labels exist.
- Precision / recall / F1 are withheld without independent ground-truth denominators.
- Schema validity ≠ reasoning correctness.
- Model-generated CWE attribution is not ground truth.
- This workflow does **not** claim independent expert validation unless reviewer qualifications and independence are separately documented.
- Findings are never automatically promoted to CONFIRMED.
- Phase 9.5 GPU artifacts were not modified; no GPU inference, scanners, or HTTP were run.
- Model Chat and Strategy B were not changed.
"""

    status = {
        "schema_version": "websec_phase9_6_status_v1.0.0",
        "created_at": utc_now(),
        "implementation_ready": bool(integrity.get("ok")) and bool(leak_scan.get("ok")),
        "human_evaluation_complete": False,
        "n_cases": len(cases),
        "n_labels_submitted": len(labels),
        "n_adjudications": len(adjudications),
        "integrity_ok": bool(integrity.get("ok")),
        "blinding_ok": bool(leak_scan.get("ok")),
        "stable_case_ids": True,
        "any_finding_confirmed": False,
        "gpu_inference_rerun": False,
        "fabricated_labels": False,
    }

    artifacts = {
        "BLINDED_REVIEW_MANIFEST.json": manifest,
        "OPERATOR_CASE_MAP.json": {
            "schema_version": "websec_phase9_6_operator_case_map_v1.0.0",
            "note": "Operator-only. Contains schema_valid; not for reviewers.",
            "cases": operator_map,
        },
        "REVIEW_ASSIGNMENTS.json": assignments,
        "REVIEWER_AGREEMENT.json": agreement,
        "EVALUATION_METRICS.json": metrics,
        "CC_EVENT_STREAM.json": cc,
        "PIPELINE_RESULT.json": status,
    }
    for name, obj in artifacts.items():
        (out_dir / name).write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")

    (out_dir / "LIMITATIONS.md").write_text(limitations, encoding="utf-8")
    (out_dir / "STATUS.md").write_text(
        f"# Phase 9.6 — Blinded Human Evaluation\n\n"
        f"**Implementation ready:** {status['implementation_ready']}\n"
        f"**Human evaluation complete:** {status['human_evaluation_complete']}\n\n"
        f"- cases: {status['n_cases']}\n"
        f"- labels submitted: {status['n_labels_submitted']}\n"
        f"- adjudications: {status['n_adjudications']}\n"
        f"- integrity_ok: {status['integrity_ok']}\n"
        f"- blinding_ok: {status['blinding_ok']}\n"
        f"- any_confirmed: false\n"
        f"- fabricated_labels: false\n",
        encoding="utf-8",
    )

    return {
        "ok": bool(status["implementation_ready"]),
        "implementation_ready": status["implementation_ready"],
        "human_evaluation_complete": False,
        "n_cases": len(cases),
        "n_labels_submitted": len(labels),
        "integrity_ok": status["integrity_ok"],
        "blinding_ok": status["blinding_ok"],
        "case_ids": [c["case_id"] for c in cases],
        "out_dir": str(out_dir),
    }


def rebuild_case_ids_stable(
    *,
    packs_dir: Path | None = None,
) -> list[str]:
    """Helper for tests: recompute case IDs without writing."""
    packs_dir = Path(packs_dir or DEFAULT_PACKS_DIR)
    packs = json.loads(
        (packs_dir / "EVIDENCE_CONTEXT_PACKS.json").read_text(encoding="utf-8")
    )["packs"]
    ids = []
    for pack in packs:
        evid = pack.get("evidence_ids") or {}
        ids.append(
            stable_case_id(
                finding_id=str(pack.get("finding_id")),
                artifact_sha256=str(evid.get("artifact_sha256") or ""),
                observation_id=str(evid.get("observation_id") or ""),
            )
        )
    return ids
