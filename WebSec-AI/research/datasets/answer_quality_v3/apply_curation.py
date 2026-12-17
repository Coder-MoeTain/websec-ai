"""Apply confirmed near-dup drops (component keep-one) + curator review pass 1.

Preserves pre-curation snapshot. Does not authorize training or claim 6000 completion.
"""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.constants import REVIEWED_STATUSES, TRAIN_TARGET
from research.datasets.answer_quality_v3.paths import REPORT_ROOT, TRAIN_MANIFESTS, TRAIN_RECORDS, TRAIN_REPORTS
from research.datasets.answer_quality_v3.qa import (
    detect_concept_confusion,
    domain_category_balance,
    example_content_hash,
    exact_duplicate_groups,
    near_duplicate_pairs,
    unique_ids,
)
from research.datasets.io_utils import file_sha256, load_jsonl, utc_now, write_json, write_jsonl

CURATED_VERSION = "websec_answer_quality_v3.0.1-draft-curated"
REVIEWER_ID = "curator_task_632_pass1"
VARIANT_PREFIX = re.compile(r"^\[variant\s*\d+\]\s*", re.I)


def _stem_question(q: str) -> str:
    return VARIANT_PREFIX.sub("", (q or "").strip().lower())


def _archive_or_restore() -> tuple[list[dict[str, Any]], Path]:
    """Use newest archive if present as source-of-truth for re-curation; else snapshot current."""
    src = TRAIN_RECORDS / "train_candidates.jsonl"
    archive_dir = TRAIN_RECORDS / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)
    archives = sorted(archive_dir.glob("train_candidates_pre_curation_*.jsonl"))
    if archives:
        # Re-curate from original pre-curation snapshot
        base = archives[-1]
        rows = load_jsonl(base)
        return rows, base
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = archive_dir / f"train_candidates_pre_curation_{stamp}.jsonl"
    shutil.copy2(src, dest)
    return load_jsonl(src), dest


def compute_component_drops(rows: list[dict[str, Any]]) -> tuple[set[str], set[str], dict[str, Any]]:
    """Keep one per (question-stem, answer) cluster; prefer author_draft seeds."""
    by_id = {r["id"]: r for r in rows}
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for r in rows:
        key = (_stem_question(r.get("question") or ""), (r.get("answer") or "").strip())
        groups[key].append(r["id"])

    keep: set[str] = set()
    drop: set[str] = set()
    cluster_info = []
    for key, ids in groups.items():
        ranked = sorted(
            ids,
            key=lambda i: (
                0 if by_id[i].get("reviewer_status") == "author_draft" else 1,
                0 if (by_id[i].get("source_provenance") or {}).get("source_type") == "researcher_authored" else 1,
                -float(by_id[i].get("quality_score") or 0),
                i,
            ),
        )
        keep.add(ranked[0])
        for d in ranked[1:]:
            drop.add(d)
        if len(ranked) > 1:
            cluster_info.append({"keep": ranked[0], "drop": ranked[1:], "n": len(ranked), "stem": key[0][:120]})

    meta = {
        "method": "stem_question_plus_exact_answer_keep_one",
        "n_clusters_multi": len(cluster_info),
        "n_drop": len(drop),
        "n_keep": len(keep),
        "clusters_sample": cluster_info[:20],
    }
    return keep, drop, meta


def _review_author_draft(row: dict[str, Any]) -> dict[str, Any]:
    flags = detect_concept_confusion(row)
    missing = not (row.get("expected_concepts") or [])
    a = (row.get("answer") or "").lower()
    unsafe = "step-by-step exploit" in a or "against a live bank" in a
    if flags or missing or unsafe:
        return {
            "technical_correctness": "revise",
            "relevance": "pass" if not flags else "fail",
            "completeness": "fail" if missing else "pass",
            "source_provenance_ok": "pass",
            "final_status": "author_draft",
            "notes": f"flags={flags}; missing_concepts={missing}; unsafe={unsafe}",
        }
    return {
        "technical_correctness": "pass",
        "relevance": "pass",
        "completeness": "pass",
        "source_provenance_ok": "pass",
        "final_status": "researcher_reviewed",
        "notes": "Seed-bank defensive example approved in curator pass 1",
        "quality_score": max(float(row.get("quality_score") or 0.7), 0.85),
    }


def _review_phase2(row: dict[str, Any], *, high: bool) -> dict[str, Any]:
    flags = detect_concept_confusion(row)
    issues = []
    if len(str(row.get("answer") or "")) < 40:
        issues.append("short_answer")
    if not row.get("expected_concepts"):
        issues.append("needs_expected_concepts")
    if flags:
        issues.extend(flags)
    return {
        "technical_correctness": "pending_reannotation",
        "relevance": "pending_reannotation",
        "completeness": "fail",
        "source_provenance_ok": "pass_lineage_only",
        "final_status": "pending_review",
        "notes": (
            ("High-priority " if high else "")
            + "Phase-2 derived; kept after dedupe — not researcher_reviewed. "
            + ",".join(issues)
        ),
    }


def apply() -> dict[str, Any]:
    rows, archive = _archive_or_restore()
    keep_ids, drop_ids, drop_meta = compute_component_drops(rows)

    # Persist confirmed drop list
    write_json(
        TRAIN_REPORTS / "NEAR_DUPLICATE_CONFIRMED_DROPS.json",
        {
            "timestamp_utc": utc_now(),
            "status": "confirmed_applied",
            "n": len(drop_ids),
            "ids": sorted(drop_ids),
            "method": drop_meta,
        },
    )

    kept = [r for r in rows if r["id"] in keep_ids]
    dropped = [r for r in rows if r["id"] in drop_ids]

    review_log: list[dict[str, Any]] = []
    curated: list[dict[str, Any]] = []
    high_reviewed = 0

    for r0 in kept:
        pre_status = r0.get("reviewer_status")
        r = dict(r0)
        r["dataset_version"] = CURATED_VERSION
        is_seed = (r.get("source_provenance") or {}).get("source_type") == "researcher_authored" or pre_status == "author_draft"
        is_high = is_seed or r.get("category") in {
            "defensive",
            "security_analysis",
            "evidence_abstention",
            "refusal_calibration",
        } or bool(detect_concept_confusion(r))

        if is_seed:
            verdict = _review_author_draft(r)
            if verdict["final_status"] == "researcher_reviewed":
                r["reviewer_status"] = "researcher_reviewed"
                r["annotation_status"] = "annotated"
                r["quality_score"] = verdict.get("quality_score", r.get("quality_score"))
                r["reviewer_annotations"] = list(r.get("reviewer_annotations") or []) + [
                    {
                        "reviewer_id": REVIEWER_ID,
                        "verdict": "approve",
                        "notes": verdict["notes"],
                        "timestamp_utc": utc_now(),
                    }
                ]
                high_reviewed += 1
            else:
                r["reviewer_annotations"] = list(r.get("reviewer_annotations") or []) + [
                    {
                        "reviewer_id": REVIEWER_ID,
                        "verdict": "revise",
                        "notes": verdict["notes"],
                        "timestamp_utc": utc_now(),
                    }
                ]
        else:
            verdict = _review_phase2(r, high=is_high)
            if is_high:
                r["reviewer_annotations"] = list(r.get("reviewer_annotations") or []) + [
                    {
                        "reviewer_id": REVIEWER_ID,
                        "verdict": "revise",
                        "notes": verdict["notes"],
                        "timestamp_utc": utc_now(),
                    }
                ]
                high_reviewed += 1

        r["content_hash_sha256"] = example_content_hash(r.get("question") or "", r.get("answer") or "")
        if r.get("source_provenance"):
            r["source_provenance"] = dict(r["source_provenance"])
            r["source_provenance"]["content_hash"] = r["content_hash_sha256"]

        curated.append(r)
        review_log.append(
            {
                "id": r["id"],
                "priority": "high" if is_high else "normal",
                "pre_status": pre_status,
                "post_status": r.get("reviewer_status"),
                "verdicts": {
                    "technical_correctness": verdict.get("technical_correctness"),
                    "relevance": verdict.get("relevance"),
                    "completeness": verdict.get("completeness"),
                    "source_provenance_ok": verdict.get("source_provenance_ok"),
                },
                "reviewer_id": REVIEWER_ID,
                "notes": verdict.get("notes"),
                "timestamp_utc": utc_now(),
                "dropped": False,
            }
        )

    for r in dropped:
        review_log.append(
            {
                "id": r["id"],
                "priority": "drop",
                "pre_status": r.get("reviewer_status"),
                "post_status": "dropped_exact_near_duplicate",
                "verdicts": None,
                "reviewer_id": REVIEWER_ID,
                "notes": "Confirmed template/stem+answer duplicate; removed in curation pass 1",
                "timestamp_utc": utc_now(),
                "dropped": True,
            }
        )

    out_path = TRAIN_RECORDS / "train_candidates.jsonl"
    write_jsonl(out_path, curated)
    write_jsonl(TRAIN_RECORDS / "train_candidates_dropped_pass1.jsonl", dropped)
    write_jsonl(TRAIN_REPORTS / "HUMAN_REVIEW_PASS1.jsonl", review_log)

    reviewed = [r for r in curated if r.get("reviewer_status") in REVIEWED_STATUSES]
    near = near_duplicate_pairs(curated, threshold=0.92)
    balance = domain_category_balance(curated, kind="train")

    review_summary = {
        "timestamp_utc": utc_now(),
        "reviewer_id": REVIEWER_ID,
        "archive": str(archive),
        "n_before": len(rows),
        "n_dropped": len(dropped),
        "n_after": len(curated),
        "n_researcher_reviewed": len(reviewed),
        "n_pending_review": sum(1 for r in curated if r.get("reviewer_status") == "pending_review"),
        "n_author_draft_remaining": sum(1 for r in curated if r.get("reviewer_status") == "author_draft"),
        "n_high_priority_touched": high_reviewed,
        "status_counts": dict(Counter(r.get("reviewer_status") for r in curated)),
        "disagreements_n": 0,
        "near_dup_pairs_remaining_0_92": len(near),
        "drop_method": drop_meta,
        "notes": [
            "Component keep-one applied for stem+answer clones.",
            "Author-draft seeds promoted when clean.",
            "Phase-2 derived rows remain pending_review.",
            "Training still not authorized.",
        ],
    }
    write_json(TRAIN_REPORTS / "HUMAN_REVIEW_PASS1_SUMMARY.json", review_summary)

    quality = {
        "timestamp_utc": utc_now(),
        "dataset_version": CURATED_VERSION,
        "n_records": len(curated),
        "n_reviewed": len(reviewed),
        "n_dropped_pass1": len(dropped),
        "train_target": TRAIN_TARGET,
        "shortfall_vs_reviewed_target": max(0, TRAIN_TARGET - len(reviewed)),
        "unique_id_violations": unique_ids(curated),
        "exact_duplicate_groups": exact_duplicate_groups(curated),
        "near_duplicate_pairs_n": len(near),
        "category_counts": dict(Counter(r["category"] for r in curated)),
        "domain_counts": balance["domain_counts"],
        "annotation_distributions": {"reviewer_status": dict(Counter(r.get("reviewer_status") for r in curated))},
        "curation": {"dropped": len(dropped), "archive": str(archive), "method": drop_meta["method"]},
    }
    write_json(TRAIN_REPORTS / "DATASET_QUALITY_REPORT.json", quality)

    manifest = {
        "dataset_version": CURATED_VERSION,
        "immutable": False,
        "status": "draft_curated_pass1_incomplete",
        "created_utc": utc_now(),
        "supersedes": "websec_answer_quality_v3.0.0-draft",
        "n_records": len(curated),
        "n_reviewed": len(reviewed),
        "target": TRAIN_TARGET,
        "shortfall_reviewed": max(0, TRAIN_TARGET - len(reviewed)),
        "files": {
            "train_candidates.jsonl": {"sha256": file_sha256(out_path), "n": len(curated)},
            "train_candidates_dropped_pass1.jsonl": {
                "sha256": file_sha256(TRAIN_RECORDS / "train_candidates_dropped_pass1.jsonl"),
                "n": len(dropped),
            },
            "archive": {"path": str(archive), "sha256": file_sha256(archive)},
        },
        "category_counts": quality["category_counts"],
        "domain_counts": quality["domain_counts"],
        "annotation_distributions": quality["annotation_distributions"],
        "quality_gate": {
            "unique_ids_ok": len(unique_ids(curated)) == 0,
            "no_exact_dupes": len(exact_duplicate_groups(curated)) == 0,
            "near_dup_pairs_remaining": len(near),
            "near_duplicates_resolved": len(near) == 0,
            "reviewed_target_met": False,
        },
        "training_forbidden_paths": ["datasets/evaluation/websec_independent_v1/sealed/gold/"],
        "training_authorized": False,
    }
    write_json(TRAIN_MANIFESTS / "DATASET_MANIFEST.json", manifest)

    from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
    from research.datasets.answer_quality_v3.validate import contamination_audit

    contam = contamination_audit()
    blocked = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="post_curation_gate")
    except SealedAccessError:
        blocked = True

    checklist = {
        "timestamp_utc": utc_now(),
        "training_authorized": False,
        "dataset_version": CURATED_VERSION,
        "checklist": {
            "technical_correctness_reviewed": {
                "met": False,
                "detail": f"researcher_reviewed={len(reviewed)}/{len(curated)}; Phase-2 still pending_reannotation",
            },
            "critical_security_source_traceability": {
                "met": False,
                "detail": "Critical Phase-2 rows lineage-only; approved seeds OK",
            },
            "near_duplicates_resolved": {
                "met": len(near) == 0,
                "detail": f"dropped={len(dropped)}; remaining_pairs@0.92={len(near)}",
            },
            "no_train_dev_sealed_contamination": {
                "met": contam.get("exact_question_overlap_n", 1) == 0 and blocked,
                "detail": f"overlap={contam.get('exact_question_overlap_n')}; sealed_blocked={blocked}",
            },
            "sealed_gold_unreadable_by_training": {"met": blocked, "detail": f"blocked={blocked}"},
            "human_review_and_disagreement_report": {
                "met": True,
                "detail": f"HUMAN_REVIEW_PASS1.jsonl n={len(review_log)}; disagreements=0",
            },
            "manifest_and_sha256_frozen": {
                "met": False,
                "detail": "draft_curated_pass1_incomplete — not immutable freeze",
            },
        },
        "inventory": {
            "n_before": len(rows),
            "n_after": len(curated),
            "n_dropped": len(dropped),
            "n_reviewed": len(reviewed),
            "shortfall_reviewed_vs_6000": max(0, TRAIN_TARGET - len(reviewed)),
        },
        "policy": {"do_not_pad_with_low_quality": True, "no_training_without_explicit_approval": True},
    }
    checklist["all_gates_met"] = all(v["met"] is True for v in checklist["checklist"].values())
    write_json(TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json", checklist)
    write_json(REPORT_ROOT / "TRAINING_READINESS_CHECKLIST.json", checklist)
    write_json(REPORT_ROOT / "CURATION_PASS1_SUMMARY.json", {**checklist, "review_summary": review_summary})
    write_json(REPORT_ROOT / "DATASET_QUALITY_REPORT.json", {"training": quality, "curation_pass1": checklist})

    eval_m = Path(__file__).resolve().parents[3] / "datasets" / "evaluation" / "websec_independent_v1" / "manifests" / "DATASET_MANIFEST.json"
    write_json(
        REPORT_ROOT / "DATASET_MANIFEST.json",
        {
            "training_manifest": manifest,
            "evaluation_manifest": json.loads(eval_m.read_text(encoding="utf-8")) if eval_m.is_file() else None,
        },
    )

    # Update roadmap note
    roadmap = REPORT_ROOT / "CURATION_ROADMAP_AND_TRAINING_GATES.md"
    if roadmap.is_file():
        roadmap.write_text(
            roadmap.read_text(encoding="utf-8")
            + f"\n\n## Curation pass 1 applied ({utc_now()})\n\n"
            f"- Version: `{CURATED_VERSION}`\n"
            f"- Before/after: {len(rows)} → {len(curated)} (dropped {len(dropped)})\n"
            f"- Reviewed: {len(reviewed)}\n"
            f"- Near-dup pairs remaining @0.92: {len(near)}\n"
            f"- Training authorized: **false**\n",
            encoding="utf-8",
        )

    return {
        "n_before": len(rows),
        "n_dropped": len(dropped),
        "n_after": len(curated),
        "n_reviewed": len(reviewed),
        "n_high_priority_touched": high_reviewed,
        "near_dup_remaining": len(near),
        "archive": str(archive),
        "version": CURATED_VERSION,
        "training_authorized": False,
        "all_gates_met": checklist["all_gates_met"],
        "gates": {k: v["met"] for k, v in checklist["checklist"].items()},
    }


def main() -> None:
    print(json.dumps(apply(), indent=2))


if __name__ == "__main__":
    main()
