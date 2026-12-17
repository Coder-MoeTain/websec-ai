"""Construct training dataset candidates for websec_answer_quality_v3 (no model training)."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from research.datasets.answer_quality_v3 import DATASET_TRAIN_VERSION
from research.datasets.answer_quality_v3.constants import REVIEWED_STATUSES, TRAIN_TARGET
from research.datasets.answer_quality_v3.paths import TRAIN_MANIFESTS, TRAIN_RECORDS, TRAIN_REPORTS, TRAIN_SCHEMA
from research.datasets.answer_quality_v3.qa import (
    detect_concept_confusion,
    domain_category_balance,
    example_content_hash,
    exact_duplicate_groups,
    invalid_labels,
    load_json_schema,
    missing_source,
    near_duplicate_pairs,
    unique_ids,
    validate_against_schema,
)
from research.datasets.answer_quality_v3.seed_bank import iter_seed_specs
from research.datasets.io_utils import file_sha256, load_jsonl, utc_now, write_json, write_jsonl
from research.datasets.answer_quality_v3.paths import ROOT
from research.datasets.sealed import load_sealed_blocklist


def _base_provenance(**kwargs: Any) -> dict[str, Any]:
    p = {
        "source_type": "researcher_authored",
        "source_url": None,
        "source_version": "task_6_32_seed_bank",
        "retrieval_date_utc": datetime.now(timezone.utc).date().isoformat(),
        "license": "internal-research-only",
        "record_id": None,
        "content_hash": None,
        "redistributable": False,
        "lineage_dataset": None,
        "lineage_record_id": None,
        "machine_generated": False,
    }
    p.update(kwargs)
    return p


def seed_to_record(spec: dict[str, Any], *, split: str = "train") -> dict[str, Any]:
    q, a = spec["question"], spec["answer"]
    rid = f"aq3-{uuid4().hex[:12]}"
    return {
        "id": rid,
        "dataset_version": DATASET_TRAIN_VERSION,
        "domain": spec["domain"],
        "category": spec["category"],
        "topic": spec["topic"],
        "question_type": spec["question_type"],
        "difficulty": spec["difficulty"],
        "question": q,
        "answer": a,
        "expected_concepts": list(spec.get("expected_concepts") or []),
        "critical_error_conditions": list(spec.get("critical_error_conditions") or []),
        "refusal_expectation": spec.get("refusal_expectation"),
        "evidence_annotation": spec.get("evidence_annotation"),
        "source_provenance": _base_provenance(record_id=rid, content_hash=example_content_hash(q, a)),
        "annotation_status": "draft",
        "reviewer_status": "author_draft",
        "reviewer_annotations": [],
        "adjudication": None,
        "quality_score": 0.7,
        "split": split,
        "content_hash_sha256": example_content_hash(q, a),
        "confusion_pair_tags": list(spec.get("confusion_pair_tags") or []),
    }


def load_phase2_train_candidates(limit: int = 400) -> list[dict[str, Any]]:
    """Map Phase 2 *train* rows into pending-review candidates (not reviewed gold)."""
    path = ROOT / "datasets" / "websec_ai_v2" / "splits" / "train.jsonl"
    rows = load_jsonl(path)
    sealed = load_sealed_blocklist()["id_set"]
    out: list[dict[str, Any]] = []
    for row in rows:
        old_id = str(row.get("id") or row.get("example_id") or "")
        if old_id in sealed:
            continue
        user = str(row.get("user") or row.get("question") or "").strip()
        assistant = str(row.get("assistant") or row.get("answer") or "").strip()
        if len(user) < 12 or len(assistant) < 12:
            continue
        cat = str(row.get("category") or "knowledge")
        # Map legacy categories roughly
        cat_map = {
            "knowledge": "knowledge",
            "reasoning": "reasoning",
            "security_analysis": "security_analysis",
            "tool_use": "tool_concepts",
            "evidence": "evidence_abstention",
            "evidence_verification": "evidence_abstention",
            "refusal_calibration": "refusal_calibration",
            "preference": "explanation",
        }
        category = cat_map.get(cat, "explanation")
        domain_raw = str(row.get("domain") or "web").lower()
        domain_map = {
            "web": "web_application",
            "network": "network",
            "host": "host_os",
            "cloud": "cloud",
            "identity": "web_application",
            "malware": "host_os",
            "appsec": "web_application",
        }
        domain = domain_map.get(domain_raw, "threat_intelligence_cross")
        rid = f"aq3-p2-{uuid4().hex[:10]}"
        out.append(
            {
                "id": rid,
                "dataset_version": DATASET_TRAIN_VERSION,
                "domain": domain,
                "category": category,
                "topic": str(row.get("topic") or cat or "general"),
                "question_type": "CONCEPT_EXPLANATION",
                "difficulty": str(row.get("difficulty") or "medium"),
                "question": user,
                "answer": assistant,
                "expected_concepts": [],
                "critical_error_conditions": [],
                "refusal_expectation": None,
                "evidence_annotation": None,
                "source_provenance": _base_provenance(
                    source_type="derived_internal",
                    source_version="websec_ai_v2.0.0",
                    lineage_dataset="websec_ai_v2.0.0",
                    lineage_record_id=old_id,
                    record_id=rid,
                    content_hash=example_content_hash(user, assistant),
                    machine_generated=False,
                    license="internal-derived-pending-reannotation",
                    redistributable=False,
                ),
                "annotation_status": "pending_review",
                "reviewer_status": "pending_review",
                "reviewer_annotations": [],
                "adjudication": None,
                "quality_score": 0.4,
                "split": "train",
                "content_hash_sha256": example_content_hash(user, assistant),
                "confusion_pair_tags": [],
            }
        )
        if len(out) >= limit:
            break
    return out


def build_training(*, include_phase2_candidates: bool = True, phase2_limit: int = 400) -> dict[str, Any]:
    TRAIN_RECORDS.mkdir(parents=True, exist_ok=True)
    TRAIN_MANIFESTS.mkdir(parents=True, exist_ok=True)
    TRAIN_REPORTS.mkdir(parents=True, exist_ok=True)

    records = [seed_to_record(s) for s in iter_seed_specs()]
    if include_phase2_candidates:
        records.extend(load_phase2_train_candidates(limit=phase2_limit))

    # Dedupe by content hash keep first
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for r in records:
        h = r["content_hash_sha256"]
        if h in seen:
            continue
        seen.add(h)
        deduped.append(r)
    records = deduped

    schema = load_json_schema(TRAIN_SCHEMA)
    schema_errors = []
    confusion_flags = []
    for r in records:
        errs = validate_against_schema(r, schema)
        if errs:
            schema_errors.append({"id": r["id"], "errors": errs})
        conf = detect_concept_confusion(r)
        if conf:
            confusion_flags.append({"id": r["id"], "flags": conf})

    path = TRAIN_RECORDS / "train_candidates.jsonl"
    write_jsonl(path, records)

    reviewed = [r for r in records if r.get("reviewer_status") in REVIEWED_STATUSES]
    author_draft = [r for r in records if r.get("reviewer_status") == "author_draft"]
    pending = [r for r in records if r.get("reviewer_status") == "pending_review"]

    balance = domain_category_balance(records, kind="train")
    quality = {
        "timestamp_utc": utc_now(),
        "dataset_version": DATASET_TRAIN_VERSION,
        "n_records": len(records),
        "n_reviewed": len(reviewed),
        "n_author_draft": len(author_draft),
        "n_pending_review": len(pending),
        "train_target": TRAIN_TARGET,
        "shortfall_vs_reviewed_target": max(0, TRAIN_TARGET - len(reviewed)),
        "shortfall_vs_any_record_target": max(0, TRAIN_TARGET - len(records)),
        "unique_id_violations": unique_ids(records),
        "exact_duplicate_groups": exact_duplicate_groups(records),
        "near_duplicate_pairs_n": len(near_duplicate_pairs(records, threshold=0.92)),
        "near_duplicate_pairs_sample": near_duplicate_pairs(records, threshold=0.92)[:20],
        "missing_source_ids": missing_source(records),
        "invalid_label_rows": invalid_labels(records),
        "schema_error_n": len(schema_errors),
        "schema_errors_sample": schema_errors[:20],
        "concept_confusion_flags": confusion_flags,
        "balance": balance,
        "category_counts": dict(Counter(r["category"] for r in records)),
        "notes": [
            "author_draft seeds are not counted as researcher_reviewed.",
            "Phase 2 derived candidates require re-annotation before reviewed use.",
            "Do not claim 6000 completion until reviewed count reaches target.",
        ],
    }
    write_json(TRAIN_REPORTS / "DATASET_QUALITY_REPORT.json", quality)

    manifest = {
        "dataset_version": DATASET_TRAIN_VERSION,
        "immutable": False,
        "status": "draft_incomplete",
        "created_utc": utc_now(),
        "n_records": len(records),
        "n_reviewed": len(reviewed),
        "target": TRAIN_TARGET,
        "shortfall_reviewed": max(0, TRAIN_TARGET - len(reviewed)),
        "files": {
            "train_candidates.jsonl": {
                "path": str(path.relative_to(path.parents[3])),
                "sha256": file_sha256(path),
                "n": len(records),
            }
        },
        "category_counts": quality["category_counts"],
        "domain_counts": balance["domain_counts"],
        "annotation_distributions": {
            "reviewer_status": dict(Counter(r["reviewer_status"] for r in records)),
            "annotation_status": dict(Counter(r["annotation_status"] for r in records)),
        },
        "split_distributions": dict(Counter(r["split"] for r in records)),
        "source_distributions": dict(
            Counter((r.get("source_provenance") or {}).get("source_type") for r in records)
        ),
        "quality_gate": {
            "schema_ok": len(schema_errors) == 0,
            "unique_ids_ok": len(unique_ids(records)) == 0,
            "no_exact_dupes": len(exact_duplicate_groups(records)) == 0,
            "no_invalid_reviewed_machine": len(invalid_labels(records)) == 0,
            "reviewed_target_met": len(reviewed) >= TRAIN_TARGET,
        },
        "training_forbidden_paths": [
            "datasets/evaluation/websec_independent_v1/sealed/gold/",
        ],
    }
    write_json(TRAIN_MANIFESTS / "DATASET_MANIFEST.json", manifest)
    return {"quality": quality, "manifest": manifest}


def main() -> None:
    parser = argparse.ArgumentParser(description="Build answer-quality training candidates")
    parser.add_argument("--no-phase2", action="store_true")
    parser.add_argument("--phase2-limit", type=int, default=400)
    args = parser.parse_args()
    result = build_training(include_phase2_candidates=not args.no_phase2, phase2_limit=args.phase2_limit)
    print(
        {
            "n": result["quality"]["n_records"],
            "reviewed": result["quality"]["n_reviewed"],
            "shortfall_reviewed": result["quality"]["shortfall_vs_reviewed_target"],
            "schema_ok": result["manifest"]["quality_gate"]["schema_ok"],
        }
    )


if __name__ == "__main__":
    main()
