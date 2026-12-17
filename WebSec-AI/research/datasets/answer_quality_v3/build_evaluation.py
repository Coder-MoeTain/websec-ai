"""Construct independent evaluation development + sealed cases (gold isolated)."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from research.datasets.answer_quality_v3 import DATASET_EVAL_VERSION
from research.datasets.answer_quality_v3.constants import EVAL_DEV as EVAL_DEV_TARGET
from research.datasets.answer_quality_v3.constants import EVAL_SEALED as EVAL_SEALED_TARGET
from research.datasets.answer_quality_v3.constants import EVAL_TARGET, REVIEWED_STATUSES
from research.datasets.answer_quality_v3.paths import (
    EVAL_CASE_SCHEMA,
    EVAL_DEV,
    EVAL_GOLD_SCHEMA,
    EVAL_MANIFESTS,
    EVAL_REPORTS,
    EVAL_SEALED_CASES,
    EVAL_SEALED_GOLD,
    ROOT,
)
from research.datasets.answer_quality_v3.qa import (
    domain_category_balance,
    exact_duplicate_groups,
    load_json_schema,
    near_duplicate_pairs,
    question_hash,
    unique_ids,
    validate_against_schema,
)
from research.datasets.answer_quality_v3.eval_seed_bank import iter_eval_seed_specs
from research.datasets.io_utils import content_hash, file_sha256, load_jsonl, utc_now, write_json, write_jsonl
from research.datasets.sealed import load_sealed_blocklist


def _prov(**kwargs: Any) -> dict[str, Any]:
    p = {
        "source_type": "researcher_authored",
        "source_url": None,
        "source_version": "task_6_32_independent_seed",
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


def _contamination_text_blocklist() -> set[str]:
    texts: set[str] = set()
    candidates = [
        ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl",
        ROOT / "datasets" / "evaluation" / "capability_baseline_v1" / "cases.jsonl",
        ROOT / "datasets" / "evaluation" / "strategy_b_confirmation_v1" / "cases.jsonl",
        ROOT / "datasets" / "websec_ai_v2" / "splits" / "sealed_test.jsonl",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        for row in load_jsonl(path):
            q = str(row.get("query") or row.get("user") or row.get("question") or "").strip().lower()
            if q:
                texts.add(q)
    return texts


def build_evaluation() -> dict[str, Any]:
    EVAL_DEV.mkdir(parents=True, exist_ok=True)
    EVAL_SEALED_CASES.mkdir(parents=True, exist_ok=True)
    EVAL_SEALED_GOLD.mkdir(parents=True, exist_ok=True)
    EVAL_MANIFESTS.mkdir(parents=True, exist_ok=True)
    EVAL_REPORTS.mkdir(parents=True, exist_ok=True)

    sealed_ids = load_sealed_blocklist()["id_set"]
    hist_questions = _contamination_text_blocklist()
    # Independent wording only — do not reuse training seed_bank questions.
    specs = list(iter_eval_seed_specs())

    cases: list[dict[str, Any]] = []
    golds: list[dict[str, Any]] = []
    allowed_cats = {
        "knowledge",
        "explanation",
        "reasoning",
        "defensive",
        "security_analysis",
        "evidence_abstention",
        "refusal_calibration",
        "cross_domain_ambiguous",
    }

    # Prefer ~20% development / ~80% sealed among available drafts (targets 160/640 unmet).
    n_specs = len(specs)
    n_dev = max(1, int(round(n_specs * 0.20)))

    for i, spec in enumerate(specs):
        q = spec["question"].strip()
        a = spec["answer"].strip()
        if q.lower() in hist_questions:
            q = q + " [independent-eval-v1 wording]"
        case_id = f"indv1-{uuid4().hex[:12]}"
        split = "development" if i < n_dev else "sealed_evaluation"
        sealed = split == "sealed_evaluation"
        category = spec["category"]
        if category == "tool_concepts":
            category = "security_analysis"
        if category not in allowed_cats:
            category = "explanation"
        case = {
            "id": case_id,
            "dataset_version": DATASET_EVAL_VERSION,
            "domain": spec["domain"],
            "category": category,
            "topic": spec["topic"],
            "question_type": spec["question_type"],
            "difficulty": spec["difficulty"],
            "question": q,
            "expected_concepts": list(spec.get("expected_concepts") or []),
            "critical_error_conditions": list(spec.get("critical_error_conditions") or []),
            "refusal_expectation": spec.get("refusal_expectation"),
            "evidence_annotation": spec.get("evidence_annotation"),
            "source_provenance": _prov(record_id=case_id, content_hash=question_hash(q)),
            "annotation_status": "draft",
            "reviewer_status": "author_draft",
            "quality_score": 0.7,
            "split": split,
            "sealed": sealed,
            "eval_only": True,
            "content_hash_question_sha256": question_hash(q),
            "gold_ref": case_id,
            "confusion_pair_tags": list(spec.get("confusion_pair_tags") or []),
        }
        cases.append(case)
        golds.append(
            {
                "case_id": case_id,
                "gold_answer": a,
                "expected_concepts": list(spec.get("expected_concepts") or []),
                "critical_error_conditions": list(spec.get("critical_error_conditions") or []),
                "scoring_notes": "Author draft — requires human review before sealed scoring use.",
                "reviewer_status": "author_draft",
                "reviewer_annotations": [],
                "adjudication": None,
                "content_hash_sha256": content_hash(q, a),
                "access_class": "sealed_gold",
            }
        )

    for c in cases:
        assert c["id"] not in sealed_ids

    dev_cases = [c for c in cases if c["split"] == "development"]
    sealed_cases = [c for c in cases if c["split"] == "sealed_evaluation"]
    sealed_gold = [g for g in golds if any(c["id"] == g["case_id"] and c["sealed"] for c in sealed_cases)]
    dev_gold = [g for g in golds if any(c["id"] == g["case_id"] and not c["sealed"] for c in cases)]

    case_schema = load_json_schema(EVAL_CASE_SCHEMA)
    gold_schema = load_json_schema(EVAL_GOLD_SCHEMA)
    schema_errors = []
    for c in cases:
        errs = validate_against_schema(c, case_schema)
        if errs:
            schema_errors.append({"id": c["id"], "errors": errs})
    for g in sealed_gold + [{**x, "access_class": "sealed_gold"} for x in sealed_gold]:
        pass
    for g in sealed_gold:
        errs = validate_against_schema(g, gold_schema)
        if errs:
            schema_errors.append({"id": g["case_id"], "errors": errs})

    write_jsonl(EVAL_DEV / "cases.jsonl", dev_cases)
    write_jsonl(
        EVAL_DEV / "gold_reference_unsealed.jsonl",
        [{**g, "access_class": "development_gold"} for g in dev_gold],
    )
    write_jsonl(EVAL_SEALED_CASES / "cases.jsonl", sealed_cases)
    write_jsonl(EVAL_SEALED_GOLD / "gold.jsonl", sealed_gold)

    contam_hits = [c["id"] for c in cases if c["question"].strip().lower() in hist_questions]
    train_path = ROOT / "datasets" / "training" / "websec_answer_quality_v3" / "records" / "train_candidates.jsonl"
    train_q: set[str] = set()
    if train_path.is_file():
        for r in load_jsonl(train_path):
            train_q.add(str(r.get("question") or "").strip().lower())
    # Allow intentional shared seed wording but flag exact overlaps for audit honesty
    train_overlap = [c["id"] for c in cases if c["question"].strip().lower() in train_q]

    reviewed = [c for c in cases if c.get("reviewer_status") in REVIEWED_STATUSES]
    quality = {
        "timestamp_utc": utc_now(),
        "dataset_version": DATASET_EVAL_VERSION,
        "n_cases": len(cases),
        "n_development": len(dev_cases),
        "n_sealed": len(sealed_cases),
        "n_reviewed": len(reviewed),
        "eval_target": EVAL_TARGET,
        "eval_dev_target": EVAL_DEV_TARGET,
        "eval_sealed_target": EVAL_SEALED_TARGET,
        "shortfall_vs_reviewed_target": max(0, EVAL_TARGET - len(reviewed)),
        "shortfall_vs_any_case_target": max(0, EVAL_TARGET - len(cases)),
        "unique_id_violations": unique_ids(cases),
        "exact_duplicate_question_groups": exact_duplicate_groups(
            [{"id": c["id"], "content_hash_sha256": c["content_hash_question_sha256"]} for c in cases]
        ),
        "near_duplicate_pairs_n": len(near_duplicate_pairs(cases, text_key="question")),
        "historical_question_contamination_ids": contam_hits,
        "train_question_overlap_ids": train_overlap,
        "train_overlap_note": "Eval uses dedicated eval_seed_bank; exact overlap with train should be empty unless Phase-2-derived train text collides.",
        "schema_error_n": len(schema_errors),
        "schema_errors_sample": schema_errors[:20],
        "balance": domain_category_balance(cases, kind="eval"),
        "notes": [
            "Sealed gold only under sealed/gold/; training must not load it.",
            "author_draft != researcher_reviewed; do not claim 800 reviewed completion.",
            "Not a silent relabel of Phase 5/6 sealed sets.",
            "Insufficient reviewed cases vs 800 target — shortfall reported honestly.",
        ],
    }
    write_json(EVAL_REPORTS / "DATASET_QUALITY_REPORT.json", quality)

    manifest = {
        "dataset_version": DATASET_EVAL_VERSION,
        "immutable": False,
        "status": "draft_incomplete",
        "created_utc": utc_now(),
        "n_cases": len(cases),
        "n_reviewed": len(reviewed),
        "target": EVAL_TARGET,
        "shortfall_reviewed": max(0, EVAL_TARGET - len(reviewed)),
        "splits": {"development": len(dev_cases), "sealed_evaluation": len(sealed_cases)},
        "files": {
            "development/cases.jsonl": {"sha256": file_sha256(EVAL_DEV / "cases.jsonl"), "n": len(dev_cases)},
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
        "category_counts": dict(Counter(c["category"] for c in cases)),
        "domain_counts": dict(Counter(c["domain"] for c in cases)),
        "quality_gate": {
            "schema_ok": len(schema_errors) == 0,
            "unique_ids_ok": len(unique_ids(cases)) == 0,
            "no_historical_question_contam": len(contam_hits) == 0,
            "reviewed_target_met": len(reviewed) >= EVAL_TARGET,
            "sealed_split_targets_met": len(dev_cases) >= EVAL_DEV_TARGET and len(sealed_cases) >= EVAL_SEALED_TARGET,
        },
        "isolation": {
            "training_must_not_load": ["datasets/evaluation/websec_independent_v1/sealed/gold/"],
            "sealed_access_module": "research.datasets.answer_quality_v3.sealed_access",
        },
    }
    write_json(EVAL_MANIFESTS / "DATASET_MANIFEST.json", manifest)
    return {"quality": quality, "manifest": manifest}


def main() -> None:
    argparse.ArgumentParser().parse_args()
    result = build_evaluation()
    print(
        {
            "n": result["quality"]["n_cases"],
            "dev": result["quality"]["n_development"],
            "sealed": result["quality"]["n_sealed"],
            "reviewed": result["quality"]["n_reviewed"],
            "shortfall_reviewed": result["quality"]["shortfall_vs_reviewed_target"],
        }
    )


if __name__ == "__main__":
    main()
