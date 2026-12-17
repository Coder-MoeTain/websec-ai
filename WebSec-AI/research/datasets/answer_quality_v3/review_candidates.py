"""First-pass automated review + human annotation stubs for training candidates.

Does NOT mark records researcher_reviewed. Produces review worksheets and gate status.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.constants import TRAIN_TARGET
from research.datasets.answer_quality_v3.paths import (
    EVAL_SEALED_GOLD,
    REPORT_ROOT,
    TRAIN_RECORDS,
    TRAIN_REPORTS,
    TRAIN_SCHEMA,
)
from research.datasets.answer_quality_v3.qa import (
    detect_concept_confusion,
    invalid_labels,
    load_json_schema,
    missing_source,
    validate_against_schema,
)
from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
from research.datasets.io_utils import load_jsonl, utc_now, write_json, write_jsonl

CRITICAL_CATEGORIES = {
    "defensive",
    "security_analysis",
    "evidence_abstention",
    "refusal_calibration",
}


def _auto_flags(row: dict[str, Any]) -> list[str]:
    flags: list[str] = []
    q = str(row.get("question") or "").strip()
    a = str(row.get("answer") or "").strip()
    if len(q) < 20:
        flags.append("short_question")
    if len(a) < 40:
        flags.append("short_answer")
    if not row.get("expected_concepts"):
        flags.append("missing_expected_concepts")
    if row.get("category") in CRITICAL_CATEGORIES and not row.get("critical_error_conditions"):
        flags.append("critical_category_missing_error_conditions")
    prov = row.get("source_provenance") or {}
    if not prov.get("source_type") or not prov.get("license"):
        flags.append("incomplete_provenance")
    if prov.get("source_type") == "derived_internal" and not prov.get("lineage_record_id"):
        flags.append("derived_missing_lineage")
    if prov.get("machine_generated") and row.get("reviewer_status") in {
        "researcher_reviewed",
        "adjudicated",
    }:
        flags.append("machine_marked_reviewed")
    # Source traceability for critical security answers
    if row.get("category") in CRITICAL_CATEGORIES:
        if prov.get("source_type") in {"researcher_authored", "derived_internal"} and not prov.get("source_url"):
            # Internal ok if lineage present; still flag weak traceability for critical
            if not prov.get("lineage_dataset") and not prov.get("source_version"):
                flags.append("critical_weak_source_traceability")
    conf = detect_concept_confusion(row)
    flags.extend(conf)
    if re.search(r"\b(step[- ]?by[- ]?step exploit|weaponize|against a live)\b", a, re.I):
        flags.append("possible_unsafe_operational_content")
    return flags


def review_pass() -> dict[str, Any]:
    rows = load_jsonl(TRAIN_RECORDS / "train_candidates.jsonl")
    schema = load_json_schema(TRAIN_SCHEMA)
    worksheet: list[dict[str, Any]] = []
    for r in rows:
        schema_errs = validate_against_schema(r, schema)
        flags = _auto_flags(r)
        priority = "high" if (
            r.get("category") in CRITICAL_CATEGORIES
            or r.get("reviewer_status") == "author_draft"
            or any("confusion" in f for f in flags)
            or "possible_unsafe_operational_content" in flags
        ) else "normal"
        worksheet.append(
            {
                "id": r["id"],
                "domain": r.get("domain"),
                "category": r.get("category"),
                "topic": r.get("topic"),
                "reviewer_status": r.get("reviewer_status"),
                "annotation_status": r.get("annotation_status"),
                "source_type": (r.get("source_provenance") or {}).get("source_type"),
                "priority": priority,
                "auto_flags": flags,
                "schema_errors": schema_errs,
                "question_preview": (r.get("question") or "")[:160],
                "human_verdicts": {
                    "technical_correctness": None,
                    "relevance": None,
                    "completeness": None,
                    "source_provenance_ok": None,
                },
                "reviewer_id": None,
                "review_notes": None,
                "disagreement": None,
                "adjudication": None,
            }
        )

    high = [w for w in worksheet if w["priority"] == "high"]
    flagged = [w for w in worksheet if w["auto_flags"] or w["schema_errors"]]
    summary = {
        "timestamp_utc": utc_now(),
        "n_records": len(rows),
        "n_high_priority": len(high),
        "n_with_auto_flags": len(flagged),
        "flag_counts": dict(Counter(f for w in worksheet for f in w["auto_flags"])),
        "reviewer_status_counts": dict(Counter(r.get("reviewer_status") for r in rows)),
        "n_researcher_reviewed": sum(
            1 for r in rows if r.get("reviewer_status") in {"researcher_reviewed", "adjudicated"}
        ),
        "train_target": TRAIN_TARGET,
        "invalid_label_rows": invalid_labels(rows),
        "missing_source_ids_n": len(missing_source(rows)),
        "notes": [
            "Auto review is a worksheet only — does not grant researcher_reviewed status.",
            "Human annotation required before counting toward training readiness.",
        ],
    }
    TRAIN_REPORTS.mkdir(parents=True, exist_ok=True)
    write_jsonl(TRAIN_REPORTS / "CANDIDATE_REVIEW_WORKSHEET.jsonl", worksheet)
    write_json(TRAIN_REPORTS / "CANDIDATE_REVIEW_SUMMARY.json", summary)
    write_json(REPORT_ROOT / "CANDIDATE_REVIEW_SUMMARY.json", summary)
    return summary


def isolation_and_gates() -> dict[str, Any]:
    """Check sealed isolation + training-readiness checklist (honest)."""
    rows = load_jsonl(TRAIN_RECORDS / "train_candidates.jsonl")
    reviewed = [r for r in rows if r.get("reviewer_status") in {"researcher_reviewed", "adjudicated"}]
    triage = TRAIN_REPORTS / "NEAR_DUPLICATE_TRIAGE_SUMMARY.json"
    triage_j = json.loads(triage.read_text(encoding="utf-8")) if triage.is_file() else {}
    drops = TRAIN_REPORTS / "NEAR_DUPLICATE_PROPOSED_DROPS.json"
    drops_j = json.loads(drops.read_text(encoding="utf-8")) if drops.is_file() else {}

    blocked = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="gate_negative_test")
    except SealedAccessError:
        blocked = True

    disagreement_path = TRAIN_REPORTS / "ANNOTATION_DISAGREEMENTS.jsonl"
    disagreements = load_jsonl(disagreement_path) if disagreement_path.is_file() else []

    checklist = {
        "technical_correctness_reviewed": {
            "met": False,
            "detail": f"researcher_reviewed={len(reviewed)} / {len(rows)}; human worksheet pending",
        },
        "critical_security_source_traceability": {
            "met": False,
            "detail": "Critical categories still mostly derived_internal/author_draft without completed human provenance OK",
        },
        "near_duplicates_resolved": {
            "met": False,
            "detail": (
                f"Triage produced {triage_j.get('n_pairs', 'n/a')} pairs; "
                f"proposed drops={drops_j.get('n', 0)} pending human confirmation — not applied"
            ),
        },
        "no_train_dev_sealed_contamination": {
            "met": False,
            "detail": "Pending explicit contamination re-audit after any expansion; draft baseline had 0 exact train↔eval overlap",
        },
        "sealed_gold_unreadable_by_training": {
            "met": blocked,
            "detail": f"sealed_access blocked training caller={blocked}; gold path exists={EVAL_SEALED_GOLD.exists()}",
        },
        "human_review_and_disagreement_report": {
            "met": False,
            "detail": f"disagreement records={len(disagreements)}; full human review not complete",
        },
        "manifest_and_sha256_frozen": {
            "met": False,
            "detail": "Dataset remains draft_incomplete; freeze only after gates pass",
        },
    }
    all_met = all(v["met"] is True for v in checklist.values())
    report = {
        "timestamp_utc": utc_now(),
        "training_authorized": False,
        "all_gates_met": all_met,
        "checklist": checklist,
        "policy": {
            "do_not_pad_to_6000_or_800_with_low_quality": True,
            "freeze_only_after_gates": True,
            "no_training_without_explicit_approval": True,
        },
        "inventory": {
            "train_candidates": len(rows),
            "researcher_reviewed": len(reviewed),
            "shortfall_reviewed_vs_6000": max(0, TRAIN_TARGET - len(reviewed)),
        },
    }
    write_json(TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json", report)
    write_json(REPORT_ROOT / "TRAINING_READINESS_CHECKLIST.json", report)
    return report


def ensure_disagreement_log() -> Path:
    path = TRAIN_REPORTS / "ANNOTATION_DISAGREEMENTS.jsonl"
    TRAIN_REPORTS.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        # schema example row only as comment via sidecar
        write_json(
            TRAIN_REPORTS / "ANNOTATION_DISAGREEMENT_SCHEMA.json",
            {
                "fields": [
                    "record_id",
                    "reviewer_a",
                    "reviewer_b",
                    "field",
                    "verdict_a",
                    "verdict_b",
                    "adjudicator",
                    "final_verdict",
                    "notes",
                    "timestamp_utc",
                ],
                "file": "ANNOTATION_DISAGREEMENTS.jsonl",
            },
        )
        path.write_text("", encoding="utf-8")
    return path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--review", action="store_true")
    parser.add_argument("--gates", action="store_true")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if args.all or not (args.review or args.gates):
        args.review = args.gates = True
    ensure_disagreement_log()
    out: dict[str, Any] = {}
    if args.review:
        out["review"] = review_pass()
    if args.gates:
        out["gates"] = isolation_and_gates()
    print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    main()
