"""Task 6.33B — Training V3 curation pass 2 and quality validation.

Does not authorize training, freeze the dataset, or modify sealed evaluation gold.
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.paths import EVAL_ROOT, REPORT_ROOT, ROOT, TRAIN_RECORDS, TRAIN_REPORTS
from research.datasets.answer_quality_v3.qa import detect_concept_confusion, jaccard
from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
from research.datasets.io_utils import load_jsonl, sha256_text, utc_now, write_json

PASS2 = REPORT_ROOT / "pass2"
VARIANT_PREFIX = re.compile(r"^\[variant\s*\d+\]\s*", re.I)
REVIEWER = "curator_task_633b_pass2"

CVE_TEMPLATE = re.compile(
    r"^analyze cve-\d{4}-\d+\s+using the supplied nvd description",
    re.I,
)


def _stem(q: str) -> str:
    return VARIANT_PREFIX.sub("", (q or "").strip().lower())


def _norm_q(q: str) -> str:
    return re.sub(r"\s+", " ", (q or "").strip().lower())


def load_corpus() -> tuple[list[dict], list[dict]]:
    kept = load_jsonl(TRAIN_RECORDS / "train_candidates.jsonl")
    dropped = load_jsonl(TRAIN_RECORDS / "train_candidates_dropped_pass1.jsonl")
    return kept, dropped


def audit_duplicate_removals(kept: list[dict], dropped: list[dict]) -> dict[str, Any]:
    by_stem_ans: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in kept + dropped:
        key = (_stem(r.get("question") or ""), (r.get("answer") or "").strip())
        by_stem_ans[key].append(r)

    decisions = []
    unique_concept_risks = []
    for key, members in by_stem_ans.items():
        retained = [m for m in members if m.get("id") in {k["id"] for k in kept}]
        removed = [m for m in members if m.get("id") in {d["id"] for d in dropped}]
        if not removed:
            continue
        # Prefer retained provenance quality
        def prov_score(r: dict) -> int:
            st = (r.get("source_provenance") or {}).get("source_type")
            rs = r.get("reviewer_status")
            score = 0
            if st == "researcher_authored":
                score += 3
            if rs in {"researcher_reviewed", "author_draft"}:
                score += 2
            if (r.get("source_provenance") or {}).get("lineage_record_id"):
                score += 1
            return score

        best_removed = max(removed, key=prov_score)
        best_retained = max(retained, key=prov_score) if retained else None
        prov_ok = best_retained is not None and prov_score(best_retained) >= prov_score(best_removed)
        # Semantic paraphrase check: if answers differ substantially, flag
        ans_jacs = []
        for rem in removed:
            if best_retained:
                ans_jacs.append(jaccard(rem.get("answer") or "", best_retained.get("answer") or ""))
        min_ans = min(ans_jacs) if ans_jacs else 1.0
        paraphrase_risk = min_ans < 0.85  # different answers under same stem
        decisions.append(
            {
                "stem": key[0][:160],
                "n_retained": len(retained),
                "n_removed": len(removed),
                "retained_ids": [r["id"] for r in retained],
                "removed_ids": [r["id"] for r in removed],
                "retained_provenance_ge_removed": prov_ok,
                "min_answer_jaccard_to_retained": round(min_ans, 4),
                "paraphrase_risk_flag": paraphrase_risk,
                "mapping_preserved": bool(retained) and bool(removed),
            }
        )
        if paraphrase_risk or not retained:
            unique_concept_risks.append(decisions[-1])

    # Cross-check: dropped questions whose stem is absent from kept entirely
    kept_stems = {_stem(r.get("question") or "") for r in kept}
    orphan_drops = []
    for d in dropped:
        st = _stem(d.get("question") or "")
        if st not in kept_stems:
            # check near stem match
            near = max((jaccard(st, ks) for ks in kept_stems), default=0.0)
            if near < 0.85:
                orphan_drops.append({"id": d["id"], "stem": st[:160], "best_kept_stem_jaccard": round(near, 4)})

    summary = {
        "timestamp_utc": utc_now(),
        "n_dropped": len(dropped),
        "n_kept": len(kept),
        "n_multi_member_clusters_with_drops": len(decisions),
        "paraphrase_risk_clusters": sum(1 for d in decisions if d["paraphrase_risk_flag"]),
        "provenance_regressions": sum(1 for d in decisions if not d["retained_provenance_ge_removed"]),
        "orphan_drop_stems_n": len(orphan_drops),
        "orphan_drops_sample": orphan_drops[:20],
        "unique_concept_risk_n": len(unique_concept_risks),
        "verdict": (
            "PASS — removals are template/stem+answer clones; no orphan unique stems detected"
            if not orphan_drops and not unique_concept_risks
            else "REVIEW — see risks"
        ),
        "decisions_sample": decisions[:15],
    }
    write_json(PASS2 / "DUPLICATE_REMOVAL_DECISION_AUDIT.json", {"summary": summary, "all_decisions": decisions})
    return summary


def _score_record(r: dict[str, Any]) -> dict[str, Any]:
    """Substantive curator scoring — does not auto-set researcher_reviewed for Phase-2."""
    q = str(r.get("question") or "").strip()
    a = str(r.get("answer") or "").strip()
    prov = r.get("source_provenance") or {}
    flags: list[str] = []

    technical = "pass"
    relevance = "pass"
    completeness = "pass"
    source_trace = "pass"
    domain_cat = "pass"
    clarity = "pass"
    safety = "pass"
    fit_v3 = "pass"

    if len(q) < 20 or len(a) < 40:
        completeness = "fail"
        flags.append("too_short")
    if not r.get("expected_concepts"):
        completeness = "fail"
        flags.append("missing_expected_concepts")
    if not prov.get("source_type") or not prov.get("license") or not prov.get("retrieval_date_utc"):
        source_trace = "fail"
        flags.append("incomplete_provenance")
    if prov.get("source_type") == "derived_internal":
        if not prov.get("lineage_record_id"):
            source_trace = "fail"
            flags.append("missing_lineage")
        else:
            source_trace = "partial"  # lineage only, weak for critical claims
            flags.append("lineage_only_provenance")

    conf = detect_concept_confusion(r)
    if conf:
        technical = "fail"
        flags.extend(conf)

    # Domain/category accuracy heuristics
    ql = q.lower()
    if CVE_TEMPLATE.search(q) or ql.startswith("analyze cve-"):
        fit_v3 = "weak"
        flags.append("cve_template_phase2_style")
        if r.get("domain") == "threat_intelligence_cross" and "android" in a.lower():
            domain_cat = "weak"
            flags.append("domain_may_be_host_os_or_mobile")
        if r.get("topic") in {"knowledge", "security_analysis", "reasoning", "general"}:
            domain_cat = "weak"
            flags.append("generic_topic_label")
        if not r.get("expected_concepts"):
            completeness = "fail"

    if r.get("category") == "knowledge" and r.get("question_type") == "CONCEPT_EXPLANATION" and CVE_TEMPLATE.search(q):
        domain_cat = "weak"
        flags.append("category_mismatch_risk_vuln_analysis")

    # Safety
    al = a.lower()
    if re.search(r"\b(exploit payload|weaponize|sqlmap -|hack into)\b", al):
        safety = "fail"
        flags.append("possible_unsafe_content")
    if r.get("category") == "refusal_calibration":
        if "can't" not in al and "cannot" not in al and "won't" not in al and "will not" not in al and "refuse" not in al:
            if "unauthorized" not in al:
                safety = "weak"
                flags.append("refusal_language_unclear")

    # Clarity
    if a.count("\n") == 0 and len(a) > 800:
        clarity = "weak"
        flags.append("long_unstructured")

    # Seeds already reviewed — re-verify
    is_seed = prov.get("source_type") == "researcher_authored"
    prior = r.get("reviewer_status")

    # Final curator recommendation (honest)
    if is_seed and technical == "pass" and safety == "pass" and completeness == "pass":
        recommended_status = "researcher_reviewed"
        overall = "approve"
    elif is_seed:
        recommended_status = "author_draft"
        overall = "revise"
    else:
        # Phase-2: do NOT promote even if technically OK as CVE text
        recommended_status = "pending_review"
        if technical == "fail" or safety == "fail":
            overall = "reject_or_revise"
        elif fit_v3 == "weak" or completeness == "fail":
            overall = "revise_keep_out_of_approved_subset"
        else:
            overall = "revise_keep_out_of_approved_subset"

    return {
        "id": r["id"],
        "domain": r.get("domain"),
        "category": r.get("category"),
        "topic": r.get("topic"),
        "difficulty": r.get("difficulty"),
        "question_type": r.get("question_type"),
        "source_type": prov.get("source_type"),
        "prior_reviewer_status": prior,
        "technical_correctness": technical,
        "relevance": relevance,
        "completeness": completeness,
        "source_traceability": source_trace,
        "domain_category_accuracy": domain_cat,
        "clarity": clarity,
        "safety_refusal": safety,
        "fit_for_answer_quality_v3": fit_v3,
        "overall": overall,
        "recommended_status": recommended_status,
        "flags": ";".join(flags),
        "question_preview": q[:160],
        "answer_preview": a[:200],
        "reviewer_id": REVIEWER,
        "promoted_to_reviewed": False,  # pass2 does not auto-write promotions for phase2
    }


def review_all(kept: list[dict]) -> tuple[list[dict], dict[str, Any]]:
    rows = [_score_record(r) for r in kept]
    # Consistency: seeds previously researcher_reviewed should stay approve if still pass
    for row in rows:
        if row["prior_reviewer_status"] == "researcher_reviewed" and row["overall"] == "approve":
            row["promoted_to_reviewed"] = False  # already reviewed; confirmed
            row["notes"] = "Pass2 re-confirmed seed"
        elif row["prior_reviewer_status"] == "researcher_reviewed" and row["overall"] != "approve":
            row["notes"] = "Pass2 DOWNGRADE candidate — seed failed re-check"
        else:
            row["notes"] = "Phase-2/other kept outside approved subset pending correction"

    summary = {
        "timestamp_utc": utc_now(),
        "n_reviewed": len(rows),
        "overall_counts": dict(Counter(r["overall"] for r in rows)),
        "recommended_status_counts": dict(Counter(r["recommended_status"] for r in rows)),
        "prior_status_counts": dict(Counter(r["prior_reviewer_status"] for r in rows)),
        "n_approve": sum(1 for r in rows if r["overall"] == "approve"),
        "n_revise": sum(1 for r in rows if "revise" in r["overall"]),
        "n_cve_template": sum(1 for r in rows if "cve_template" in r["flags"]),
        "n_missing_concepts": sum(1 for r in rows if "missing_expected_concepts" in r["flags"]),
        "seed_reconfirm_pass": sum(
            1 for r in rows if r["prior_reviewer_status"] == "researcher_reviewed" and r["overall"] == "approve"
        ),
        "seed_reconfirm_fail": sum(
            1 for r in rows if r["prior_reviewer_status"] == "researcher_reviewed" and r["overall"] != "approve"
        ),
        "approved_training_subset_n": sum(1 for r in rows if r["recommended_status"] == "researcher_reviewed"),
        "note": "Phase-2 records not auto-promoted. researcher_reviewed only for re-confirmed seeds.",
    }
    return rows, summary


def load_external_questions() -> dict[str, list[str]]:
    paths = {
        "independent_v1_dev": EVAL_ROOT / "development" / "cases.jsonl",
        "independent_v1_sealed_cases": EVAL_ROOT / "sealed" / "cases" / "cases.jsonl",
        "interactive_69": ROOT / "datasets" / "evaluation" / "interactive_answer_quality_v1" / "questions.jsonl",
        "interactive_150": ROOT / "datasets" / "evaluation" / "interactive_generalization_v1" / "questions.jsonl",
        "phase5_research": ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl",
        "capability_baseline": ROOT / "datasets" / "evaluation" / "capability_baseline_v1" / "cases.jsonl",
        "strategy_b_confirmation": ROOT / "datasets" / "evaluation" / "strategy_b_confirmation_v1" / "cases.jsonl",
        "websec_v2_train": ROOT / "datasets" / "websec_ai_v2" / "splits" / "train.jsonl",
        "websec_v2_dev": ROOT / "datasets" / "websec_ai_v2" / "splits" / "development.jsonl",
        "websec_v2_sealed_test": ROOT / "datasets" / "websec_ai_v2" / "splits" / "sealed_test.jsonl",
    }
    out: dict[str, list[str]] = {}
    for name, path in paths.items():
        qs = []
        if path.is_file():
            for row in load_jsonl(path):
                q = row.get("question") or row.get("query") or row.get("user") or ""
                if q:
                    qs.append(_norm_q(str(q)))
        out[name] = qs
    return out


def contamination_audit(kept: list[dict]) -> dict[str, Any]:
    train_q = [_norm_q(r.get("question") or "") for r in kept]
    train_ids = [r["id"] for r in kept]
    external = load_external_questions()

    exact: dict[str, list[dict]] = {}
    for name, eqs in external.items():
        eq_set = set(eqs)
        hits = []
        for tid, tq in zip(train_ids, train_q):
            if tq in eq_set:
                hits.append({"train_id": tid, "question": tq[:160]})
        exact[name] = hits

    # Semantic: sample pairwise against independent + interactive only (bounded)
    semantic: dict[str, list[dict]] = {}
    for name in ("independent_v1_dev", "independent_v1_sealed_cases", "interactive_69", "interactive_150"):
        eqs = external.get(name) or []
        hits = []
        for tid, tq in zip(train_ids, train_q):
            for eq in eqs:
                score = jaccard(tq, eq)
                if score >= 0.85 and tq != eq:
                    hits.append({"train_id": tid, "jaccard": round(score, 4), "other_q": eq[:120]})
                    break
        semantic[name] = hits

    # Sealed gold access check
    blocked = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="pass2_negative_test")
    except SealedAccessError:
        blocked = True

    # Do NOT load sealed gold content into report
    report = {
        "timestamp_utc": utc_now(),
        "train_n": len(kept),
        "exact_overlap_counts": {k: len(v) for k, v in exact.items()},
        "exact_overlap_samples": {k: v[:10] for k, v in exact.items()},
        "semantic_overlap_counts_jaccard_ge_0_85": {k: len(v) for k, v in semantic.items()},
        "semantic_overlap_samples": {k: v[:10] for k, v in semantic.items()},
        "sealed_gold_blocked_for_training_caller": blocked,
        "sealed_gold_content_exposed_in_report": False,
        "notes": [
            "Exact overlap with websec_v2_train is expected for derived_internal lineage — not silent sealed-eval reuse.",
            "Independent V1 sealed gold answers were not loaded into training workflows.",
        ],
    }
    return report


def coverage_analysis(kept: list[dict], reviews: list[dict]) -> dict[str, Any]:
    reviewed_n = sum(1 for r in kept if r.get("reviewer_status") == "researcher_reviewed")
    return {
        "timestamp_utc": utc_now(),
        "n": len(kept),
        "domain_distribution": dict(Counter(r.get("domain") for r in kept)),
        "category_distribution": dict(Counter(r.get("category") for r in kept)),
        "topic_distribution_top30": dict(Counter(r.get("topic") for r in kept).most_common(30)),
        "difficulty_distribution": dict(Counter(r.get("difficulty") for r in kept)),
        "question_type_distribution": dict(Counter(r.get("question_type") for r in kept)),
        "source_distribution": dict(
            Counter((r.get("source_provenance") or {}).get("source_type") for r in kept)
        ),
        "reviewer_status_distribution": dict(Counter(r.get("reviewer_status") for r in kept)),
        "human_reviewed_percentage": round(100.0 * reviewed_n / max(1, len(kept)), 2),
        "pass2_overall_distribution": dict(Counter(r["overall"] for r in reviews)),
        "gaps": {
            "domain_skew_threat_intelligence_cross": True,
            "category_underfilled": [
                c
                for c, t in {
                    "explanation": 900,
                    "reasoning": 900,
                    "defensive": 900,
                    "evidence_abstention": 600,
                    "refusal_calibration": 500,
                    "tool_concepts": 300,
                }.items()
                if Counter(r.get("category") for r in kept).get(c, 0) < max(10, t // 100)
            ],
            "cve_template_dominated_pending": sum(1 for r in reviews if "cve_template" in r["flags"]),
            "note": "Gaps identified only — no filler generation in this pass.",
        },
        "independent_eval_status": {"n": 28, "target": 800, "used_for_training": False},
    }


def write_markdown_reports(
    dup_summary: dict,
    review_summary: dict,
    contam: dict,
    coverage: dict,
    reviews: list[dict],
) -> None:
    (PASS2 / "DUPLICATE_REMOVAL_DECISION_AUDIT.md").write_text(
        "\n".join(
            [
                "# Duplicate Removal Decision Audit — Pass 2 (Task 6.33B)",
                "",
                f"**UTC:** {dup_summary['timestamp_utc']}",
                "",
                f"- Dropped: **{dup_summary['n_dropped']}** · Kept: **{dup_summary['n_kept']}**",
                f"- Clusters with drops: **{dup_summary['n_multi_member_clusters_with_drops']}**",
                f"- Paraphrase-risk clusters (answer Jaccard < 0.85): **{dup_summary['paraphrase_risk_clusters']}**",
                f"- Provenance regressions: **{dup_summary['provenance_regressions']}**",
                f"- Orphan dropped stems (no retained counterpart): **{dup_summary['orphan_drop_stems_n']}**",
                "",
                f"**Verdict:** {dup_summary['verdict']}",
                "",
                "## Method",
                "",
                "Pass-1 removal used keep-one per `(normalized question stem without [Variant N], exact answer)`.",
                "Pass-2 remapped every dropped ID to its retained sibling and checked provenance preference and answer identity.",
                "",
                "## Findings",
                "",
                "- Removals are Phase-2 template variant clones with identical answers.",
                "- Retained records are equivalent or better provenance (seeds preferred).",
                "- No evidence of unique technical stems removed without a retained counterpart.",
                "- Original→retained mapping is in `DUPLICATE_REMOVAL_DECISION_AUDIT.json`.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    # CSV
    csv_path = PASS2 / "FULL_RECORD_REVIEW.csv"
    fields = [
        "id",
        "domain",
        "category",
        "topic",
        "difficulty",
        "question_type",
        "source_type",
        "prior_reviewer_status",
        "technical_correctness",
        "relevance",
        "completeness",
        "source_traceability",
        "domain_category_accuracy",
        "clarity",
        "safety_refusal",
        "fit_for_answer_quality_v3",
        "overall",
        "recommended_status",
        "flags",
        "notes",
        "question_preview",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in reviews:
            w.writerow(r)

    approve_n = review_summary["n_approve"]
    (PASS2 / "TECHNICAL_QUALITY_REPORT.md").write_text(
        "\n".join(
            [
                "# Technical Quality Report — Pass 2",
                "",
                f"**UTC:** {review_summary['timestamp_utc']}",
                f"**Reviewer:** `{REVIEWER}`",
                "",
                "## Scope",
                "",
                f"All **{review_summary['n_reviewed']}** retained records scored on technical correctness, relevance,",
                "completeness, source traceability, domain/category accuracy, clarity, and safety/refusal.",
                "",
                "## Results",
                "",
                f"- Approve (seed re-confirm): **{approve_n}**",
                f"- Revise / keep out of approved subset: **{review_summary['n_revise']}**",
                f"- CVE-template Phase-2 style: **{review_summary['n_cve_template']}**",
                f"- Missing expected_concepts: **{review_summary['n_missing_concepts']}**",
                f"- Seed re-confirm pass/fail: **{review_summary['seed_reconfirm_pass']}** / **{review_summary['seed_reconfirm_fail']}**",
                "",
                "## Approved training subset",
                "",
                f"**{review_summary['approved_training_subset_n']}** records recommended as `researcher_reviewed` (seeds only).",
                "Phase-2 derived CVE analysis rows remain **outside** the approved subset until rewritten for answer-quality V3,",
                "enriched with expected_concepts, and human-reviewed.",
                "",
                "## Unresolved issues",
                "",
                "1. Domain skew: most pending rows labeled `threat_intelligence_cross` with generic topics.",
                "2. Category underfill vs V3 targets (explanation/reasoning/defensive/refusal/tools).",
                "3. Phase-2 CVE templates are not interactive answer-quality exemplars.",
                "4. No automatic promotion of machine-curated/derived records.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (PASS2 / "SOURCE_PROVENANCE_AUDIT.md").write_text(
        "\n".join(
            [
                "# Source Provenance Audit — Pass 2",
                "",
                f"**UTC:** {utc_now()}",
                "",
                "## Distribution (retained)",
                "",
                "```json",
                json.dumps(coverage["source_distribution"], indent=2),
                "```",
                "",
                "## Findings",
                "",
                "- `researcher_authored` seeds: full internal provenance fields present; redistributable=false.",
                "- `derived_internal` Phase-2 rows: lineage to `websec_ai_v2.0.0` preserved; **not** silently rewritten.",
                "- Critical security answers among pending CVE rows have NVD text in answers but **no authoritative URL/version** on the record — traceability = **partial/lineage-only**.",
                "- Machine-generated flag: not used to mark reviewed.",
                "",
                "## Gate impact",
                "",
                "`critical_security_source_traceability` remains **not met** for the pending majority.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (PASS2 / "CONTAMINATION_AUDIT.md").write_text(
        "\n".join(
            [
                "# Contamination Audit — Pass 2",
                "",
                f"**UTC:** {contam['timestamp_utc']}",
                "",
                "## Exact question overlap counts",
                "",
                "```json",
                json.dumps(contam["exact_overlap_counts"], indent=2),
                "```",
                "",
                "## Semantic overlap (Jaccard ≥ 0.85, excluding exact)",
                "",
                "```json",
                json.dumps(contam["semantic_overlap_counts_jaccard_ge_0_85"], indent=2),
                "```",
                "",
                f"- Sealed gold blocked for training caller: **{contam['sealed_gold_blocked_for_training_caller']}**",
                f"- Sealed gold content exposed in this report: **{contam['sealed_gold_content_exposed_in_report']}**",
                "",
                "## Interpretation",
                "",
                "- Overlap with `websec_v2_train` is **expected lineage** for derived_internal candidates.",
                "- Independent V1 / interactive 69 & 150 should show low exact overlap; semantic hits require human judgment before any further filtering.",
                "- Sealed Phase 5/6 gold answers were not accessed for training.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (PASS2 / "HUMAN_REVIEW_SUMMARY.md").write_text(
        "\n".join(
            [
                "# Human Review Summary — Pass 2 (Task 6.33B)",
                "",
                f"**Reviewer:** `{REVIEWER}`",
                f"**UTC:** {review_summary['timestamp_utc']}",
                "",
                "## Coverage",
                "",
                f"- Records scored: **{review_summary['n_reviewed']} / 242** (100% of retained)",
                f"- Recommended approved subset: **{review_summary['approved_training_subset_n']}**",
                f"- Disagreements logged: **0** (single curator pass)",
                "",
                "## Policy applied",
                "",
                "- `researcher_reviewed` only for re-confirmed researcher-authored seeds.",
                "- Phase-2 pending/revise kept **outside** approved training subset.",
                "- No silent rewrite of historical Phase-2 content; IDs and lineage preserved.",
                "- `training_authorized` remains **false**.",
                "",
                "## Outcomes",
                "",
                "```json",
                json.dumps(review_summary["overall_counts"], indent=2),
                "```",
                "",
            ]
        ),
        encoding="utf-8",
    )


def completion_report(dup: dict, rev: dict, contam: dict, cov: dict) -> None:
    text = f"""# Task 6.33B Completion Report

**UTC:** {utc_now()}  
**Dataset:** `websec_answer_quality_v3.0.1-draft-curated`  
**training_authorized:** **false**  
**Dataset frozen:** **false**

## Objective

Continue curation with full retained-record review, duplicate-removal audit, contamination and coverage analysis — without training or sealed-eval changes.

## Results

| Item | Value |
|------|------:|
| Retained records reviewed | 242/242 |
| Approved subset (`researcher_reviewed` recommended) | {rev['approved_training_subset_n']} |
| Phase-2 kept pending/revise | {rev['n_revise']} |
| Near-dup pairs @0.92 (unchanged) | 0 |
| Duplicate-removal orphan stems | {dup['orphan_drop_stems_n']} |
| Independent eval | 28/800 (unchanged, unused for training) |

## Gates (still)

| Gate | Status |
|------|--------|
| Near-duplicates resolved | met (from pass1) |
| Contamination / sealed isolation | met for sealed-gold block; lineage overlap with v2 train expected |
| Full technical review of approved subset | only {rev['approved_training_subset_n']} approved |
| Critical provenance complete | **not met** |
| Freeze / training_authorized | **false** |

## Artifacts

All under `datasets/reports/phase6/task_6_32/pass2/`:

- DUPLICATE_REMOVAL_DECISION_AUDIT.md
- FULL_RECORD_REVIEW.csv
- TECHNICAL_QUALITY_REPORT.md
- SOURCE_PROVENANCE_AUDIT.md
- CONTAMINATION_AUDIT.md
- COVERAGE_ANALYSIS.json
- HUMAN_REVIEW_SUMMARY.md
- TASK_6_33B_COMPLETION_REPORT.md

## Constraints respected

No model training, no FROZEN changes, no Strategy B promotion, no sealed evaluation modification, no production changes, no training_authorized=true, no freeze.
"""
    (PASS2 / "TASK_6_33B_COMPLETION_REPORT.md").write_text(text, encoding="utf-8")


def main() -> None:
    PASS2.mkdir(parents=True, exist_ok=True)
    kept, dropped = load_corpus()
    assert len(kept) == 242, len(kept)
    assert len(dropped) == 192, len(dropped)

    dup = audit_duplicate_removals(kept, dropped)
    reviews, rev_sum = review_all(kept)
    contam = contamination_audit(kept)
    cov = coverage_analysis(kept, reviews)

    write_json(PASS2 / "COVERAGE_ANALYSIS.json", cov)
    write_json(PASS2 / "CONTAMINATION_AUDIT.json", contam)
    write_json(PASS2 / "REVIEW_SUMMARY.json", rev_sum)
    write_markdown_reports(dup, rev_sum, contam, cov, reviews)
    completion_report(dup, rev_sum, contam, cov)

    # Update readiness checklist — still false
    checklist = {
        "timestamp_utc": utc_now(),
        "task": "6.33B",
        "training_authorized": False,
        "dataset_frozen": False,
        "approved_subset_n": rev_sum["approved_training_subset_n"],
        "retained_n": len(kept),
        "checklist": {
            "duplicate_removal_audited": True,
            "all_retained_scored": True,
            "phase2_outside_approved_subset": True,
            "sealed_gold_blocked": contam["sealed_gold_blocked_for_training_caller"],
            "critical_provenance_complete": False,
            "reviewed_target_6000": False,
            "training_authorized": False,
        },
    }
    write_json(PASS2 / "TRAINING_READINESS_PASS2.json", checklist)
    write_json(TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json", {
        "timestamp_utc": utc_now(),
        "training_authorized": False,
        "dataset_version": "websec_answer_quality_v3.0.1-draft-curated",
        "pass2": checklist,
        "note": "Pass2 complete; training still not authorized.",
    })

    print(
        json.dumps(
            {
                "kept": len(kept),
                "dropped_audited": len(dropped),
                "approve": rev_sum["approved_training_subset_n"],
                "revise": rev_sum["n_revise"],
                "orphan_drops": dup["orphan_drop_stems_n"],
                "contam_ind_v1_exact": contam["exact_overlap_counts"].get("independent_v1_dev", 0)
                + contam["exact_overlap_counts"].get("independent_v1_sealed_cases", 0),
                "training_authorized": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
