"""Validate training/eval datasets and run contamination audit."""

from __future__ import annotations

import argparse
import json
from typing import Any

from research.datasets.answer_quality_v3.paths import (
    EVAL_CASE_SCHEMA,
    EVAL_DEV,
    EVAL_REPORTS,
    EVAL_SEALED_CASES,
    REPORT_ROOT,
    TRAIN_RECORDS,
    TRAIN_REPORTS,
    TRAIN_SCHEMA,
)
from research.datasets.answer_quality_v3.qa import (
    exact_duplicate_groups,
    load_json_schema,
    near_duplicate_pairs,
    unique_ids,
    validate_against_schema,
)
from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
from research.datasets.io_utils import load_jsonl, utc_now, write_json


def validate_training() -> dict[str, Any]:
    path = TRAIN_RECORDS / "train_candidates.jsonl"
    rows = load_jsonl(path)
    schema = load_json_schema(TRAIN_SCHEMA)
    errors = [{"id": r.get("id"), "errors": validate_against_schema(r, schema)} for r in rows]
    errors = [e for e in errors if e["errors"]]
    report = {
        "timestamp_utc": utc_now(),
        "n": len(rows),
        "schema_errors": len(errors),
        "unique_id_violations": unique_ids(rows),
        "exact_dup_groups": len(exact_duplicate_groups(rows)),
        "near_dup_pairs": len(near_duplicate_pairs(rows)),
        "ok": len(errors) == 0 and len(unique_ids(rows)) == 0,
    }
    write_json(TRAIN_REPORTS / "VALIDATION_REPORT.json", report)
    return report


def validate_evaluation() -> dict[str, Any]:
    cases = load_jsonl(EVAL_DEV / "cases.jsonl") + load_jsonl(EVAL_SEALED_CASES / "cases.jsonl")
    schema = load_json_schema(EVAL_CASE_SCHEMA)
    errors = [{"id": r.get("id"), "errors": validate_against_schema(r, schema)} for r in cases]
    errors = [e for e in errors if e["errors"]]
    report = {
        "timestamp_utc": utc_now(),
        "n": len(cases),
        "schema_errors": len(errors),
        "unique_id_violations": unique_ids(cases),
        "ok": len(errors) == 0 and len(unique_ids(cases)) == 0,
    }
    write_json(EVAL_REPORTS / "VALIDATION_REPORT.json", report)
    return report


def contamination_audit() -> dict[str, Any]:
    train = load_jsonl(TRAIN_RECORDS / "train_candidates.jsonl")
    cases = load_jsonl(EVAL_DEV / "cases.jsonl") + load_jsonl(EVAL_SEALED_CASES / "cases.jsonl")
    train_q = {str(r.get("question") or "").strip().lower(): r.get("id") for r in train}
    overlap = []
    for c in cases:
        q = str(c.get("question") or "").strip().lower()
        if q in train_q:
            overlap.append({"case_id": c.get("id"), "train_id": train_q[q]})

    # Prove training cannot load sealed gold via API
    blocked_ok = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="contamination_audit_negative_test")
    except SealedAccessError:
        blocked_ok = True

    # Authorized eval load works
    gold = load_sealed_gold(caller="task_6_32_contamination_audit", reason="audit_count_only")
    report = {
        "timestamp_utc": utc_now(),
        "train_n": len(train),
        "eval_n": len(cases),
        "exact_question_overlap_n": len(overlap),
        "exact_question_overlap_sample": overlap[:30],
        "sealed_gold_blocked_for_training_caller": blocked_ok,
        "sealed_gold_n": len(gold),
        "near_dup_train": len(near_duplicate_pairs(train)),
        "near_dup_eval": len(near_duplicate_pairs(cases, text_key="question")),
        "notes": [
            "Eval uses dedicated eval_seed_bank; exact train↔eval question overlap should be empty.",
            "Historical Phase 5/6 sealed sets were not imported as independent cases.",
            "Near-duplicate pairs among Phase-2-derived train candidates require human triage before reviewed release.",
        ],
    }
    write_json(EVAL_REPORTS / "DUPLICATE_AND_CONTAMINATION_AUDIT.json", report)
    REPORT_ROOT.mkdir(parents=True, exist_ok=True)
    md_path = REPORT_ROOT / "DUPLICATE_AND_CONTAMINATION_AUDIT.md"
    md_path.write_text(
        "\n".join(
            [
                "# Duplicate and Contamination Audit — Task 6.32",
                "",
                f"**UTC:** {report['timestamp_utc']}",
                "",
                f"- Train records: **{report['train_n']}**",
                f"- Eval cases: **{report['eval_n']}**",
                f"- Exact question overlap (train↔eval): **{report['exact_question_overlap_n']}**",
                f"- Sealed gold blocked for training caller: **{report['sealed_gold_blocked_for_training_caller']}**",
                f"- Sealed gold count (authorized audit load): **{report['sealed_gold_n']}**",
                f"- Near-dup pairs (train): **{report['near_dup_train']}**",
                f"- Near-dup pairs (eval questions): **{report['near_dup_eval']}**",
                "",
                "## Notes",
                "",
                *[f"- {n}" for n in report.get("notes") or []],
                "",
                "## Overlap sample",
                "",
                "```json",
                json.dumps(report.get("exact_question_overlap_sample") or [], indent=2),
                "```",
                "",
                "Machine-readable copy: `datasets/evaluation/websec_independent_v1/reports/DUPLICATE_AND_CONTAMINATION_AUDIT.json`",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--training", action="store_true")
    parser.add_argument("--evaluation", action="store_true")
    parser.add_argument("--contamination", action="store_true")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if args.all or not (args.training or args.evaluation or args.contamination):
        args.training = args.evaluation = args.contamination = True
    out: dict[str, Any] = {}
    if args.training:
        out["training"] = validate_training()
    if args.evaluation:
        out["evaluation"] = validate_evaluation()
    if args.contamination:
        out["contamination"] = contamination_audit()
    print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    main()
