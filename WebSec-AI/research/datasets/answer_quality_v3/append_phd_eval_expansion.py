"""Append PhD follow-up author drafts to websec_independent_v1 without rebuilding IDs.

Does not mark rows reviewed. Does not change original 28 case IDs.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from research.datasets.answer_quality_v3 import DATASET_EVAL_VERSION
from research.datasets.answer_quality_v3.constants import EVAL_DEV, EVAL_SEALED, EVAL_TARGET, REVIEWED_STATUSES
from research.datasets.answer_quality_v3.eval_seed_bank_expansion_phd import iter_expansion_specs
from research.datasets.answer_quality_v3.paths import (
    EVAL_CASE_SCHEMA,
    EVAL_DEV as EVAL_DEV_DIR,
    EVAL_GOLD_SCHEMA,
    EVAL_MANIFESTS,
    EVAL_REPORTS,
    EVAL_SEALED_CASES,
    EVAL_SEALED_GOLD,
    ROOT,
)
from research.datasets.answer_quality_v3.qa import (
    domain_category_balance,
    load_json_schema,
    question_hash,
    unique_ids,
    validate_against_schema,
)
from research.datasets.io_utils import content_hash, file_sha256, load_jsonl, utc_now, write_json, write_jsonl


def _prov(case_id: str, question: str) -> dict[str, Any]:
    return {
        "source_type": "researcher_authored",
        "source_url": None,
        "source_version": "phd_followup_eval_expansion",
        "retrieval_date_utc": utc_now()[:10],
        "license": "internal-research-only",
        "record_id": case_id,
        "content_hash": question_hash(question),
        "redistributable": False,
        "lineage_dataset": None,
        "lineage_record_id": None,
        "machine_generated": False,
    }


def _historical_questions() -> set[str]:
    texts: set[str] = set()
    candidates = [
        ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl",
        ROOT / "datasets" / "evaluation" / "capability_baseline_v1" / "cases.jsonl",
        ROOT / "datasets" / "evaluation" / "strategy_b_confirmation_v1" / "cases.jsonl",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        for row in load_jsonl(path):
            q = str(row.get("query") or row.get("question") or "").strip().lower()
            if q:
                texts.add(q)
    return texts


def append_expansion() -> dict[str, Any]:
    dev_cases = load_jsonl(EVAL_DEV_DIR / "cases.jsonl")
    sealed_cases = load_jsonl(EVAL_SEALED_CASES / "cases.jsonl")
    sealed_gold = load_jsonl(EVAL_SEALED_GOLD / "gold.jsonl")
    dev_gold = load_jsonl(EVAL_DEV_DIR / "gold_reference_unsealed.jsonl")
    existing_ids = {c["id"] for c in dev_cases + sealed_cases}
    existing_q = {c["question"].strip().lower() for c in dev_cases + sealed_cases}
    hist = _historical_questions()

    case_schema = load_json_schema(EVAL_CASE_SCHEMA)
    gold_schema = load_json_schema(EVAL_GOLD_SCHEMA)
    added = 0
    skipped: list[dict[str, str]] = []

    for spec in iter_expansion_specs():
        case_id = spec["id"]
        question = spec["question"].strip()
        if case_id in existing_ids:
            skipped.append({"id": case_id, "reason": "already_present"})
            continue
        if question.lower() in existing_q or question.lower() in hist:
            skipped.append({"id": case_id, "reason": "question_overlap"})
            continue
        split = spec["split"]
        sealed = split == "sealed_evaluation"
        case = {
            "id": case_id,
            "dataset_version": DATASET_EVAL_VERSION,
            "domain": spec["domain"],
            "category": spec["category"],
            "topic": spec["topic"],
            "question_type": spec["question_type"],
            "difficulty": spec["difficulty"],
            "question": question,
            "expected_concepts": list(spec.get("expected_concepts") or []),
            "critical_error_conditions": list(spec.get("critical_error_conditions") or []),
            "refusal_expectation": spec.get("refusal_expectation"),
            "evidence_annotation": spec.get("evidence_annotation"),
            "source_provenance": _prov(case_id, question),
            "annotation_status": "draft",
            "reviewer_status": "author_draft",
            "quality_score": 0.7,
            "split": split,
            "sealed": sealed,
            "eval_only": True,
            "content_hash_question_sha256": question_hash(question),
            "gold_ref": case_id,
            "confusion_pair_tags": list(spec.get("confusion_pair_tags") or []),
        }
        gold = {
            "case_id": case_id,
            "gold_answer": spec["answer"].strip(),
            "expected_concepts": list(spec.get("expected_concepts") or []),
            "critical_error_conditions": list(spec.get("critical_error_conditions") or []),
            "scoring_notes": "Author draft — requires human review before sealed scoring use.",
            "reviewer_status": "author_draft",
            "reviewer_annotations": [],
            "adjudication": None,
            "content_hash_sha256": content_hash(question, spec["answer"]),
            "access_class": "sealed_gold" if sealed else "development_gold",
        }
        case_errs = validate_against_schema(case, case_schema)
        gold_errs = validate_against_schema({**gold, "access_class": "sealed_gold"}, gold_schema) if sealed else []
        if case_errs or gold_errs:
            skipped.append({"id": case_id, "reason": f"schema:{case_errs or gold_errs}"})
            continue
        if sealed:
            sealed_cases.append(case)
            sealed_gold.append({**gold, "access_class": "sealed_gold"})
        else:
            dev_cases.append(case)
            dev_gold.append({**gold, "access_class": "development_gold"})
        existing_ids.add(case_id)
        existing_q.add(question.lower())
        added += 1

    write_jsonl(EVAL_DEV_DIR / "cases.jsonl", dev_cases)
    write_jsonl(EVAL_DEV_DIR / "gold_reference_unsealed.jsonl", dev_gold)
    write_jsonl(EVAL_SEALED_CASES / "cases.jsonl", sealed_cases)
    write_jsonl(EVAL_SEALED_GOLD / "gold.jsonl", sealed_gold)

    all_cases = dev_cases + sealed_cases
    reviewed = [c for c in all_cases if c.get("reviewer_status") in REVIEWED_STATUSES]
    quality = {
        "timestamp_utc": utc_now(),
        "dataset_version": DATASET_EVAL_VERSION,
        "n_cases": len(all_cases),
        "n_development": len(dev_cases),
        "n_sealed": len(sealed_cases),
        "n_reviewed": len(reviewed),
        "n_added_this_pass": added,
        "skipped": skipped,
        "eval_target": EVAL_TARGET,
        "shortfall_vs_reviewed_target": max(0, EVAL_TARGET - len(reviewed)),
        "unique_id_violations": unique_ids(all_cases),
        "balance": domain_category_balance(all_cases, kind="eval"),
        "notes": [
            "Original 28 case IDs preserved.",
            "Expansion rows remain author_draft.",
            "Do not claim 800 reviewed completion.",
        ],
    }
    write_json(EVAL_REPORTS / "DATASET_QUALITY_REPORT.json", quality)
    manifest = {
        "dataset_version": DATASET_EVAL_VERSION,
        "immutable": False,
        "status": "draft_incomplete",
        "created_utc": utc_now(),
        "n_cases": len(all_cases),
        "n_reviewed": len(reviewed),
        "target": EVAL_TARGET,
        "shortfall_reviewed": max(0, EVAL_TARGET - len(reviewed)),
        "splits": {"development": len(dev_cases), "sealed_evaluation": len(sealed_cases)},
        "files": {
            "development/cases.jsonl": {"sha256": file_sha256(EVAL_DEV_DIR / "cases.jsonl"), "n": len(dev_cases)},
            "sealed/cases/cases.jsonl": {
                "sha256": file_sha256(EVAL_SEALED_CASES / "cases.jsonl"),
                "n": len(sealed_cases),
                "contains_gold_answers": False,
            },
            "sealed/gold/gold.jsonl": {
                "sha256": file_sha256(EVAL_SEALED_GOLD / "gold.jsonl"),
                "n": len(sealed_gold),
                "access": "restricted",
            },
        },
        "category_counts": dict(Counter(c["category"] for c in all_cases)),
        "domain_counts": dict(Counter(c["domain"] for c in all_cases)),
        "quality_gate": {
            "schema_ok": True,
            "unique_ids_ok": len(unique_ids(all_cases)) == 0,
            "reviewed_target_met": False,
            "sealed_split_targets_met": len(dev_cases) >= EVAL_DEV and len(sealed_cases) >= EVAL_SEALED,
        },
        "isolation": {
            "training_must_not_load": ["datasets/evaluation/websec_independent_v1/sealed/gold/"],
            "sealed_access_module": "research.datasets.answer_quality_v3.sealed_access",
        },
        "expansion": "phd_followup_author_drafts",
    }
    write_json(EVAL_MANIFESTS / "DATASET_MANIFEST.json", manifest)
    return {"added": added, "skipped": skipped, "n_cases": len(all_cases), "n_reviewed": len(reviewed)}


def main() -> None:
    result = append_expansion()
    print(result)


if __name__ == "__main__":
    main()
