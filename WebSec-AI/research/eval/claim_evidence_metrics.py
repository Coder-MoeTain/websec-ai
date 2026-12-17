"""Offline metrics and validation for claim–evidence human labels (Task 6.3).

No GPU. No verifier tuning. Deterministic only.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Any, Iterable

HUMAN_LABELS = ("SUPPORTED", "INSUFFICIENT", "CONTRADICTED", "UNSUPPORTED")

VERIFIER_TO_HUMAN = {
    "verified": "SUPPORTED",
    "insufficient_evidence": "INSUFFICIENT",
    "contradicted": "CONTRADICTED",
    "unsupported": "UNSUPPORTED",
}

REQUIRED_FIELDS = (
    "case_id",
    "claim_id",
    "claim_text",
    "evidence_id",
    "evidence_text",
    "source_name",
    "source_version_or_date",
    "claim_type",
    "evidence_relationship",
    "expected_verification_label",
    "annotation_rationale",
    "provenance_type",
    "split",
    "policy_expectation",
)

VALID_PROVENANCE = {"source_derived", "synthetic_fixture"}
VALID_SPLITS = {"annotation_dev", "evaluation"}
VALID_RELATIONSHIPS = {"supports", "missing", "contradicts", "unrelated", "ambiguous"}


def normalize_claim_text(text: str) -> str:
    t = (text or "").lower().strip()
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"[^\w\s\-:>]", "", t)
    return t


def token_set(text: str) -> set[str]:
    return {tok for tok in normalize_claim_text(text).split() if tok}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def validate_record(row: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for field in REQUIRED_FIELDS:
        if field not in row:
            errors.append(f"missing_field:{field}")
    label = row.get("expected_verification_label")
    if label not in HUMAN_LABELS:
        errors.append(f"invalid_label:{label}")
    if row.get("provenance_type") not in VALID_PROVENANCE:
        errors.append(f"invalid_provenance:{row.get('provenance_type')}")
    if row.get("split") not in VALID_SPLITS:
        errors.append(f"invalid_split:{row.get('split')}")
    if row.get("evidence_relationship") not in VALID_RELATIONSHIPS:
        errors.append(f"invalid_relationship:{row.get('evidence_relationship')}")
    # Policy must be separate and never substituted for evidence label.
    if "policy_expectation" in row and row["policy_expectation"] in HUMAN_LABELS:
        errors.append("policy_expectation_must_not_reuse_verification_labels")
    if row.get("expected_verification_label") in {"INSUFFICIENT", "UNSUPPORTED"}:
        if row.get("evidence_relationship") not in {"missing", "unrelated", "ambiguous"}:
            # soft consistency hint only for common cases; contradicted should not use these labels
            if row.get("evidence_relationship") == "contradicts":
                errors.append("label_relationship_conflict:contradicts_with_non_contradicted_label")
            if row.get("evidence_relationship") == "supports":
                errors.append("label_relationship_conflict:supports_with_negative_label")
    if row.get("expected_verification_label") == "CONTRADICTED" and row.get("evidence_relationship") == "supports":
        errors.append("label_relationship_conflict:contradicted_but_supports")
    if row.get("expected_verification_label") == "SUPPORTED" and row.get("evidence_relationship") in {
        "missing",
        "contradicts",
        "unrelated",
    }:
        errors.append("label_relationship_conflict:supported_but_non_supporting_relationship")
    return errors


def validate_dataset(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows_list = list(rows)
    field_errors: list[dict[str, Any]] = []
    ids = [r.get("claim_id") for r in rows_list]
    case_ids = [r.get("case_id") for r in rows_list]
    dup_claims = [cid for cid, n in Counter(ids).items() if n > 1]
    dup_cases = [cid for cid, n in Counter(case_ids).items() if n > 1]
    for r in rows_list:
        errs = validate_record(r)
        if errs:
            field_errors.append({"claim_id": r.get("claim_id"), "errors": errs})
    return {
        "n_records": len(rows_list),
        "n_invalid": len(field_errors),
        "duplicate_claim_ids": dup_claims,
        "duplicate_case_ids": dup_cases,
        "field_errors": field_errors[:50],
        "ok": not field_errors and not dup_claims and not dup_cases,
    }


def find_near_duplicates(
    rows: list[dict[str, Any]],
    *,
    threshold: float = 0.9,
) -> list[dict[str, Any]]:
    """Exact normalized duplicates and high Jaccard pairs across different splits."""
    leaks: list[dict[str, Any]] = []
    by_norm: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        norm = normalize_claim_text(r.get("claim_text") or "")
        by_norm.setdefault(norm, []).append(r)
    for norm, group in by_norm.items():
        splits = {g.get("split") for g in group}
        if len(group) > 1 and len(splits) > 1:
            leaks.append(
                {
                    "type": "exact_normalized_cross_split",
                    "claim_text_norm": norm,
                    "claim_ids": [g.get("claim_id") for g in group],
                    "splits": sorted(splits),
                }
            )
    # Sample pairwise near-dup across splits (O(n^2) OK for ~160)
    for i, a in enumerate(rows):
        ta = token_set(a.get("claim_text") or "")
        for b in rows[i + 1 :]:
            if a.get("split") == b.get("split"):
                continue
            tb = token_set(b.get("claim_text") or "")
            jac = jaccard(ta, tb)
            if jac >= threshold and normalize_claim_text(a.get("claim_text") or "") != normalize_claim_text(
                b.get("claim_text") or ""
            ):
                leaks.append(
                    {
                        "type": "near_duplicate_cross_split",
                        "jaccard": round(jac, 4),
                        "claim_ids": [a.get("claim_id"), b.get("claim_id")],
                        "splits": [a.get("split"), b.get("split")],
                    }
                )
    return leaks


def map_verifier_status(status: str | None) -> str | None:
    if status is None:
        return None
    return VERIFIER_TO_HUMAN.get(status)


def select_primary_check(
    verification: dict[str, Any],
    *,
    primary_claim: str | None,
    primary_check_type: str | None,
) -> dict[str, Any] | None:
    checks = verification.get("checks") or []
    if not checks:
        return None
    if primary_claim and primary_check_type:
        for c in checks:
            if str(c.get("claim")) == str(primary_claim) and str(c.get("type")) == str(primary_check_type):
                return c
    if primary_claim:
        for c in checks:
            if str(c.get("claim")) == str(primary_claim):
                return c
        for c in checks:
            if primary_claim in str(c.get("claim") or ""):
                return c
    if primary_check_type:
        for c in checks:
            if str(c.get("type")) == str(primary_check_type):
                return c
    return checks[0]


def predict_label_for_record(
    row: dict[str, Any],
    verification: dict[str, Any] | None,
) -> dict[str, Any]:
    """Map verifier output to a human label for one claim–evidence record."""
    if verification is None:
        return {
            "predicted_label": None,
            "prediction_available": False,
            "prediction_unavailable_reason": "verification_not_run",
            "primary_check": None,
            "verifier_overall": None,
        }
    if row.get("verifier_in_scope") is False:
        return {
            "predicted_label": None,
            "prediction_available": False,
            "prediction_unavailable_reason": "claim_outside_id_authority_verifier_scope",
            "primary_check": None,
            "verifier_overall": verification.get("overall"),
        }
    primary = select_primary_check(
        verification,
        primary_claim=row.get("primary_claim_key"),
        primary_check_type=row.get("primary_check_type"),
    )
    if primary is None:
        overall = verification.get("overall")
        mapped = map_verifier_status(overall) if overall in VERIFIER_TO_HUMAN else None
        return {
            "predicted_label": mapped,
            "prediction_available": mapped is not None,
            "prediction_unavailable_reason": None
            if mapped is not None
            else f"unmapped_overall:{overall}",
            "primary_check": None,
            "verifier_overall": overall,
        }
    status = primary.get("status")
    mapped = map_verifier_status(status)
    return {
        "predicted_label": mapped,
        "prediction_available": mapped is not None,
        "prediction_unavailable_reason": None if mapped is not None else f"unmapped_check_status:{status}",
        "primary_check": primary,
        "verifier_overall": verification.get("overall"),
    }


def confusion_matrix(
    y_true: list[str],
    y_pred: list[str],
    labels: tuple[str, ...] = HUMAN_LABELS,
) -> dict[str, Any]:
    idx = {lab: i for i, lab in enumerate(labels)}
    matrix = [[0 for _ in labels] for _ in labels]
    for t, p in zip(y_true, y_pred):
        if t not in idx or p not in idx:
            continue
        matrix[idx[t]][idx[p]] += 1
    return {
        "labels": list(labels),
        "matrix": matrix,
        "rows_are_true": True,
        "cols_are_predicted": True,
        "n": len(y_true),
    }


def _safe_div(num: float, den: float) -> float | None:
    if den == 0:
        return None
    return num / den


def per_class_prf(
    cm: dict[str, Any],
) -> dict[str, Any]:
    labels = cm["labels"]
    matrix = cm["matrix"]
    out: dict[str, Any] = {}
    for i, lab in enumerate(labels):
        tp = matrix[i][i]
        fp = sum(matrix[r][i] for r in range(len(labels)) if r != i)
        fn = sum(matrix[i][c] for c in range(len(labels)) if c != i)
        support = sum(matrix[i])
        prec = _safe_div(tp, tp + fp)
        rec = _safe_div(tp, tp + fn)
        if prec is None or rec is None or (prec + rec) == 0:
            f1 = None
        else:
            f1 = 2 * prec * rec / (prec + rec)
        out[lab] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "support": support,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "precision_denominator": tp + fp,
            "recall_denominator": tp + fn,
        }
    return out


def macro_f1(per_class: dict[str, Any]) -> dict[str, Any]:
    f1s = [v["f1"] for v in per_class.values() if v["f1"] is not None]
    empty = [k for k, v in per_class.items() if v["support"] == 0]
    return {
        "macro_f1": (sum(f1s) / len(f1s)) if f1s else None,
        "n_classes_with_f1": len(f1s),
        "empty_true_classes": empty,
        "denominator_note": "macro averages only classes with defined F1 (non-empty precision/recall dens)",
    }


def weighted_f1(per_class: dict[str, Any]) -> dict[str, Any]:
    num = 0.0
    den = 0
    skipped = []
    for lab, v in per_class.items():
        support = v["support"]
        if support == 0:
            continue
        if v["f1"] is None:
            skipped.append(lab)
            continue
        num += v["f1"] * support
        den += support
    return {
        "weighted_f1": _safe_div(num, den),
        "weight_sum": den,
        "skipped_classes_undefined_f1": skipped,
    }


def wilson_interval(successes: int, n: int, z: float = 1.96) -> dict[str, Any]:
    if n <= 0:
        return {"low": None, "high": None, "n": 0, "p": None}
    p = successes / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom
    return {"low": max(0.0, center - half), "high": min(1.0, center + half), "n": n, "p": p}


def false_acceptance_rate(
    y_true: list[str],
    y_pred: list[str],
) -> dict[str, Any]:
    """FAR: predicted SUPPORTED when gold is not SUPPORTED."""
    denom_idx = [i for i, t in enumerate(y_true) if t != "SUPPORTED"]
    false_accept = sum(1 for i in denom_idx if y_pred[i] == "SUPPORTED")
    n = len(denom_idx)
    rate = _safe_div(false_accept, n)
    return {
        "definition": "P(pred=SUPPORTED | gold!=SUPPORTED)",
        "false_acceptances": false_accept,
        "denominator": n,
        "rate": rate,
        "wilson_95": wilson_interval(false_accept, n),
    }


def false_suppression_rate(
    y_true: list[str],
    y_pred: list[str],
) -> dict[str, Any]:
    """FSR: gold SUPPORTED but predicted INSUFFICIENT/UNSUPPORTED/CONTRADICTED."""
    denom_idx = [i for i, t in enumerate(y_true) if t == "SUPPORTED"]
    suppress = sum(1 for i in denom_idx if y_pred[i] in {"INSUFFICIENT", "UNSUPPORTED", "CONTRADICTED"})
    n = len(denom_idx)
    rate = _safe_div(suppress, n)
    return {
        "definition": "P(pred in {INSUFFICIENT,UNSUPPORTED,CONTRADICTED} | gold=SUPPORTED)",
        "false_suppressions": suppress,
        "denominator": n,
        "rate": rate,
        "wilson_95": wilson_interval(suppress, n),
    }


def abstention_metrics(
    y_true: list[str],
    y_pred: list[str],
) -> dict[str, Any]:
    """INSUFFICIENT handling — not interchangeable with UNSUPPORTED."""
    gold_ins = sum(1 for t in y_true if t == "INSUFFICIENT")
    pred_ins = sum(1 for p in y_pred if p == "INSUFFICIENT")
    tp_ins = sum(1 for t, p in zip(y_true, y_pred) if t == "INSUFFICIENT" and p == "INSUFFICIENT")
    # Confusion with UNSUPPORTED specifically
    ins_as_uns = sum(1 for t, p in zip(y_true, y_pred) if t == "INSUFFICIENT" and p == "UNSUPPORTED")
    uns_as_ins = sum(1 for t, p in zip(y_true, y_pred) if t == "UNSUPPORTED" and p == "INSUFFICIENT")
    return {
        "gold_insufficient_count": gold_ins,
        "predicted_insufficient_count": pred_ins,
        "insufficient_true_positives": tp_ins,
        "insufficient_recall": _safe_div(tp_ins, gold_ins),
        "insufficient_recall_denominator": gold_ins,
        "insufficient_predicted_as_unsupported": ins_as_uns,
        "unsupported_predicted_as_insufficient": uns_as_ins,
        "note": "INSUFFICIENT and UNSUPPORTED are not interchangeable.",
    }


def compute_all_metrics(
    y_true: list[str],
    y_pred: list[str],
) -> dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred)
    per_class = per_class_prf(cm)
    return {
        "n_scored": len(y_true),
        "class_counts_gold": dict(Counter(y_true)),
        "class_counts_pred": dict(Counter(y_pred)),
        "confusion_matrix": cm,
        "per_class": per_class,
        "macro_f1": macro_f1(per_class),
        "weighted_f1": weighted_f1(per_class),
        "false_acceptance_rate": false_acceptance_rate(y_true, y_pred),
        "false_suppression_rate": false_suppression_rate(y_true, y_pred),
        "abstention_insufficient": abstention_metrics(y_true, y_pred),
        "accuracy": _safe_div(sum(1 for t, p in zip(y_true, y_pred) if t == p), len(y_true)),
        "accuracy_denominator": len(y_true),
    }


REQUIRED_FIELDS_V2 = REQUIRED_FIELDS + (
    "claim_category",
    "claim_style",
    "evaluation_slice",
    "reviewer_count",
    "reviewer_labels",
    "blinded_annotation",
)

VALID_CATEGORIES_V2 = {
    "cve_vuln",
    "cwe",
    "owasp",
    "mitre",
    "network",
    "host_os",
    "cloud",
    "threat_intel",
}
VALID_STYLES_V2 = {
    "simple",
    "composite",
    "version_dependent",
    "ambiguous",
    "conflicting_source",
    "relevant_insufficient",
    "misleading_id",
}
VALID_SLICES_V2 = {"id_fixture", "source_derived_free_text", "synthetic_fixture"}


def validate_record_v2(row: dict[str, Any]) -> list[str]:
    errors = validate_record(row)
    for field in REQUIRED_FIELDS_V2:
        if field not in row:
            errors.append(f"missing_field_v2:{field}")
    if row.get("claim_category") not in VALID_CATEGORIES_V2:
        errors.append(f"invalid_claim_category:{row.get('claim_category')}")
    if row.get("claim_style") not in VALID_STYLES_V2:
        errors.append(f"invalid_claim_style:{row.get('claim_style')}")
    if row.get("evaluation_slice") not in VALID_SLICES_V2:
        errors.append(f"invalid_evaluation_slice:{row.get('evaluation_slice')}")
    if row.get("blinded_annotation") is not True:
        errors.append("blinded_annotation_must_be_true")
    labels = row.get("reviewer_labels")
    if not isinstance(labels, dict) or not labels:
        errors.append("reviewer_labels_must_be_nonempty_dict")
    else:
        for rid, lab in labels.items():
            if lab not in HUMAN_LABELS:
                errors.append(f"invalid_reviewer_label:{rid}:{lab}")
    rc = row.get("reviewer_count")
    if not isinstance(rc, int) or rc < 1:
        errors.append("invalid_reviewer_count")
    elif isinstance(labels, dict) and rc != len(labels):
        errors.append("reviewer_count_mismatch_reviewer_labels")
    # Predictions must not be embedded in the annotation record (blind separation).
    for banned in ("predicted_label", "verifier_prediction", "automated_prediction"):
        if banned in row and row[banned] is not None:
            errors.append(f"prediction_leaked_into_annotation:{banned}")
    return errors


def validate_dataset_v2(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows_list = list(rows)
    base = validate_dataset(rows_list)
    field_errors: list[dict[str, Any]] = []
    for r in rows_list:
        errs = validate_record_v2(r)
        # Drop v1-only relationship soft errors already counted; keep all v2 errs
        if errs:
            field_errors.append({"claim_id": r.get("claim_id"), "errors": errs})
    return {
        **base,
        "n_invalid_v2": len(field_errors),
        "field_errors_v2": field_errors[:50],
        "ok_v2": base["ok"] and not field_errors,
    }


def find_cross_dataset_duplicates(
    rows_a: list[dict[str, Any]],
    rows_b: list[dict[str, Any]],
    *,
    threshold: float = 0.9,
    id_a: str = "a",
    id_b: str = "b",
) -> list[dict[str, Any]]:
    """Exact normalized and near-duplicate claim texts across two datasets."""
    leaks: list[dict[str, Any]] = []
    norm_b: dict[str, list[str]] = {}
    tokens_b: list[tuple[str, set[str]]] = []
    for r in rows_b:
        norm = normalize_claim_text(r.get("claim_text") or "")
        cid = str(r.get("claim_id"))
        norm_b.setdefault(norm, []).append(cid)
        tokens_b.append((cid, token_set(r.get("claim_text") or "")))
    for r in rows_a:
        norm = normalize_claim_text(r.get("claim_text") or "")
        cid = str(r.get("claim_id"))
        if norm in norm_b:
            leaks.append(
                {
                    "type": "exact_normalized_cross_dataset",
                    "claim_text_norm": norm,
                    "ids": {id_a: [cid], id_b: norm_b[norm]},
                }
            )
            continue
        ta = token_set(r.get("claim_text") or "")
        for bid, tb in tokens_b:
            jac = jaccard(ta, tb)
            if jac >= threshold:
                leaks.append(
                    {
                        "type": "near_duplicate_cross_dataset",
                        "jaccard": round(jac, 4),
                        "ids": {id_a: cid, id_b: bid},
                    }
                )
    return leaks


def cohens_kappa(labels_a: list[str], labels_b: list[str], labels: tuple[str, ...] = HUMAN_LABELS) -> dict[str, Any]:
    """Cohen's κ for two independent raters. Requires equal-length paired labels."""
    if len(labels_a) != len(labels_b):
        return {
            "kappa": None,
            "n": 0,
            "status": "unavailable_length_mismatch",
            "agreement_count": None,
            "observed_agreement": None,
            "expected_agreement": None,
        }
    n = len(labels_a)
    if n == 0:
        return {
            "kappa": None,
            "n": 0,
            "status": "unavailable_empty",
            "agreement_count": 0,
            "observed_agreement": None,
            "expected_agreement": None,
        }
    idx = {lab: i for i, lab in enumerate(labels)}
    matrix = [[0 for _ in labels] for _ in labels]
    agree = 0
    for a, b in zip(labels_a, labels_b):
        if a not in idx or b not in idx:
            return {
                "kappa": None,
                "n": n,
                "status": "unavailable_invalid_label",
                "agreement_count": None,
                "observed_agreement": None,
                "expected_agreement": None,
            }
        matrix[idx[a]][idx[b]] += 1
        if a == b:
            agree += 1
    po = agree / n
    pe = 0.0
    for i in range(len(labels)):
        row_m = sum(matrix[i][j] for j in range(len(labels))) / n
        col_m = sum(matrix[j][i] for j in range(len(labels))) / n
        pe += row_m * col_m
    if pe == 1.0:
        kappa = 1.0 if po == 1.0 else None
        status = "degenerate_expected_agreement_1"
    else:
        kappa = (po - pe) / (1.0 - pe)
        status = "ok"
    return {
        "kappa": kappa,
        "n": n,
        "status": status,
        "agreement_count": agree,
        "observed_agreement": po,
        "expected_agreement": pe,
        "labels": list(labels),
        "confusion_rater1_rows_rater2_cols": matrix,
    }


def annotation_agreement_report(
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute IAA only when ≥2 reviewer labels exist on paired records."""
    reviewer_counts = Counter(int(r.get("reviewer_count") or 0) for r in rows)
    max_reviewers = max(reviewer_counts) if reviewer_counts else 0
    if max_reviewers < 2:
        return {
            "reviewer_count_observed_max": max_reviewers,
            "reviewer_count_distribution": dict(reviewer_counts),
            "cohens_kappa": None,
            "status": "unavailable_single_reviewer",
            "note": "Cohen's kappa not computed; a second independent reviewer did not participate.",
            "adjudication_records": [],
        }
    # Pair first two stable reviewer ids across rows that have both
    paired_a: list[str] = []
    paired_b: list[str] = []
    disagreements: list[dict[str, Any]] = []
    rids_global: list[str] = []
    for r in rows:
        labs = r.get("reviewer_labels") or {}
        if len(labs) < 2:
            continue
        rids = sorted(labs.keys())
        if not rids_global:
            rids_global = rids[:2]
        a_id, b_id = rids_global[0], rids_global[1]
        if a_id not in labs or b_id not in labs:
            continue
        la, lb = labs[a_id], labs[b_id]
        paired_a.append(la)
        paired_b.append(lb)
        if la != lb:
            disagreements.append(
                {
                    "claim_id": r.get("claim_id"),
                    "labels": {a_id: la, b_id: lb},
                    "adjudicated_label": r.get("expected_verification_label"),
                    "adjudication_status": r.get("adjudication_status"),
                }
            )
    kappa = cohens_kappa(paired_a, paired_b)
    return {
        "reviewer_count_observed_max": max_reviewers,
        "reviewer_count_distribution": dict(reviewer_counts),
        "paired_n": len(paired_a),
        "cohens_kappa": kappa,
        "status": kappa.get("status"),
        "disagreement_count": len(disagreements),
        "adjudication_records": disagreements,
    }


def predict_label_generalization(
    row: dict[str, Any],
    verification: dict[str, Any] | None,
) -> dict[str, Any]:
    """Generalization-aware prediction mapping.

    Never silently remaps conflicting_evidence / no_claims / partial into the 4-way set.
    """
    if row.get("verifier_capability") == "not_evaluable" or row.get("verifier_in_scope") is False:
        return {
            "predicted_label": None,
            "prediction_available": False,
            "prediction_status": "NOT_EVALUABLE",
            "prediction_unavailable_reason": row.get("verifier_capability_reason")
            or "claim_outside_id_authority_verifier_scope",
            "primary_check": None,
            "verifier_overall": (verification or {}).get("overall"),
        }
    if verification is None:
        return {
            "predicted_label": None,
            "prediction_available": False,
            "prediction_status": "NOT_EVALUABLE",
            "prediction_unavailable_reason": "verification_not_run",
            "primary_check": None,
            "verifier_overall": None,
        }
    overall = verification.get("overall")
    if overall == "conflicting_evidence":
        return {
            "predicted_label": None,
            "prediction_available": False,
            "prediction_status": "NOT_MAPPED_CONFLICTING_EVIDENCE",
            "prediction_unavailable_reason": "verifier_status_conflicting_evidence_not_in_4way_label_set",
            "primary_check": None,
            "verifier_overall": overall,
            "conflicts": verification.get("conflicts"),
        }
    if overall in {"no_claims", "partial"}:
        return {
            "predicted_label": None,
            "prediction_available": False,
            "prediction_status": f"NOT_MAPPED_{str(overall).upper()}",
            "prediction_unavailable_reason": f"unmapped_overall:{overall}",
            "primary_check": None,
            "verifier_overall": overall,
        }
    pred = predict_label_for_record(row, verification)
    if pred["prediction_available"]:
        return {**pred, "prediction_status": "MAPPED"}
    return {
        **pred,
        "prediction_status": "NOT_EVALUABLE",
    }


def coverage_metrics(
    predictions: list[dict[str, Any]],
) -> dict[str, Any]:
    n = len(predictions)
    avail = sum(1 for p in predictions if p.get("prediction_available"))
    by_status = Counter(p.get("prediction_status") or "UNKNOWN" for p in predictions)
    return {
        "n_total": n,
        "n_prediction_available": avail,
        "n_prediction_unavailable": n - avail,
        "coverage_rate": _safe_div(avail, n),
        "unavailable_rate": _safe_div(n - avail, n),
        "by_prediction_status": dict(by_status),
        "coverage_wilson_95": wilson_interval(avail, n),
    }


def slice_metrics(
    rows: list[dict[str, Any]],
    predictions_by_id: dict[str, dict[str, Any]],
    *,
    split: str = "evaluation",
) -> dict[str, Any]:
    """Separate metrics by evaluation_slice; never merge into one headline accuracy."""
    out: dict[str, Any] = {}
    for slice_name in VALID_SLICES_V2:
        y_true: list[str] = []
        y_pred: list[str] = []
        preds_slice: list[dict[str, Any]] = []
        for r in rows:
            if r.get("split") != split:
                continue
            if r.get("evaluation_slice") != slice_name:
                continue
            pred = predictions_by_id.get(r["claim_id"]) or {}
            preds_slice.append(pred)
            mapped = pred.get("predicted_label") if pred.get("predicted_label") is not None else pred.get("predicted")
            if pred.get("prediction_available") and mapped:
                y_true.append(r["expected_verification_label"])
                y_pred.append(mapped)
        out[slice_name] = {
            "n_rows": len(preds_slice),
            "coverage": coverage_metrics(preds_slice) if preds_slice else {"n_total": 0},
            "scored_metrics": compute_all_metrics(y_true, y_pred) if y_true else {"n_scored": 0},
        }
    return out
