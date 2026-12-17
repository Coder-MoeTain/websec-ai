"""Task 6.33C — integrity, provenance, CVE audit, coverage, expansion plan.

No training. Does not set training_authorized=true or freeze the dataset.
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.constants import CATEGORIES_TRAIN, DOMAINS
from research.datasets.answer_quality_v3.paths import EVAL_ROOT, REPORT_ROOT, ROOT, TRAIN_MANIFESTS, TRAIN_RECORDS, TRAIN_REPORTS, TRAIN_SCHEMA
from research.datasets.answer_quality_v3.qa import jaccard, load_json_schema, validate_against_schema
from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
from research.datasets.io_utils import file_sha256, load_jsonl, utc_now, write_json, write_jsonl

PASS3 = REPORT_ROOT / "pass3"
REVIEWER = "curator_task_633c_pass3"
CURATED_VERSION = "websec_answer_quality_v3.0.2-draft-pass3"


def _norm(q: str) -> str:
    return re.sub(r"\s+", " ", (q or "").strip().lower())


def _load_eval_questions(path: Path, qkey: str = "question") -> list[dict[str, Any]]:
    rows = []
    for r in load_jsonl(path):
        q = r.get(qkey) or r.get("query") or r.get("user") or ""
        if q:
            rows.append({"id": r.get("id") or r.get("case_id"), "question": str(q), "norm": _norm(str(q))})
    return rows


def quarantine_overlaps(train: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ev69 = _load_eval_questions(ROOT / "datasets/evaluation/interactive_answer_quality_v1/questions.jsonl")
    ev150 = _load_eval_questions(ROOT / "datasets/evaluation/interactive_generalization_v1/questions.jsonl")
    by69 = {e["norm"]: e for e in ev69}
    by150 = {e["norm"]: e for e in ev150}

    mapping = []
    semantic_69 = []
    semantic_150 = []
    quarantined_ids: set[str] = set()

    for r in train:
        nq = _norm(r.get("question") or "")
        exact_69 = by69.get(nq)
        exact_150 = by150.get(nq)
        if exact_69:
            quarantined_ids.add(r["id"])
            mapping.append(
                {
                    "train_id": r["id"],
                    "train_status_before": r.get("reviewer_status"),
                    "eval_set": "interactive_answer_quality_v1",
                    "eval_id": exact_69["id"],
                    "match_type": "exact",
                    "jaccard": 1.0,
                    "question": (r.get("question") or "")[:200],
                    "action": "evaluation_overlap_quarantined",
                }
            )
        if exact_150:
            quarantined_ids.add(r["id"])
            mapping.append(
                {
                    "train_id": r["id"],
                    "train_status_before": r.get("reviewer_status"),
                    "eval_set": "interactive_generalization_v1",
                    "eval_id": exact_150["id"],
                    "match_type": "exact",
                    "jaccard": 1.0,
                    "question": (r.get("question") or "")[:200],
                    "action": "evaluation_overlap_quarantined",
                }
            )

    # Semantic beyond exact
    for r in train:
        nq = _norm(r.get("question") or "")
        if r["id"] in quarantined_ids:
            continue
        best69 = max(((jaccard(nq, e["norm"]), e) for e in ev69), key=lambda x: x[0], default=(0.0, None))
        if best69[1] is not None and best69[0] >= 0.85:
            semantic_69.append(
                {
                    "train_id": r["id"],
                    "eval_id": best69[1]["id"],
                    "jaccard": round(best69[0], 4),
                    "train_q": (r.get("question") or "")[:160],
                    "eval_q": best69[1]["question"][:160],
                    "action": "flag_semantic_review_not_auto_quarantine",
                }
            )
        best150 = max(((jaccard(nq, e["norm"]), e) for e in ev150), key=lambda x: x[0], default=(0.0, None))
        if best150[1] is not None and best150[0] >= 0.85:
            semantic_150.append(
                {
                    "train_id": r["id"],
                    "eval_id": best150[1]["id"],
                    "jaccard": round(best150[0], 4),
                    "train_q": (r.get("question") or "")[:160],
                    "eval_q": best150[1]["question"][:160],
                    "action": "flag_semantic_review_not_auto_quarantine",
                }
            )

    # Apply quarantine marks — preserve IDs/lineage; exclude from training-eligible
    out = []
    for r in train:
        r = dict(r)
        r["dataset_version"] = CURATED_VERSION
        if r["id"] in quarantined_ids:
            prev = r.get("reviewer_status")
            r["training_eligibility"] = "evaluation_overlap_quarantined"
            # Keep lineage; demote out of approved training subset
            if prev == "researcher_reviewed":
                r["reviewer_status"] = "author_draft"
                r["annotation_status"] = "rejected"
            r["adjudication"] = {
                "reason": "evaluation_overlap_quarantined",
                "eval_sets": ["interactive_answer_quality_v1"],
                "prior_reviewer_status": prev,
                "reviewer_id": REVIEWER,
                "timestamp_utc": utc_now(),
                "note": "Excluded from training-eligible subset; original eval records unmodified",
            }
            r["reviewer_annotations"] = list(r.get("reviewer_annotations") or []) + [
                {
                    "reviewer_id": REVIEWER,
                    "verdict": "reject",
                    "notes": "Quarantined: exact overlap with Task 6.26B interactive eval (69)",
                    "timestamp_utc": utc_now(),
                }
            ]
        else:
            # default eligibility
            if r.get("reviewer_status") == "researcher_reviewed":
                r["training_eligibility"] = "eligible"
            elif r.get("reviewer_status") == "pending_review":
                r["training_eligibility"] = "excluded_phase2_pending"
            else:
                r["training_eligibility"] = r.get("training_eligibility") or "pending_review"
        out.append(r)

    report = {
        "timestamp_utc": utc_now(),
        "exact_overlap_69_n": sum(1 for m in mapping if m["eval_set"].endswith("v1") and "answer_quality" in m["eval_set"]),
        "exact_mapping_n": len([m for m in mapping if m["match_type"] == "exact"]),
        "quarantined_ids": sorted(quarantined_ids),
        "quarantined_n": len(quarantined_ids),
        "mapping": mapping,
        "semantic_69_n": len(semantic_69),
        "semantic_150_n": len(semantic_150),
        "semantic_69": semantic_69,
        "semantic_150": semantic_150,
        "eval_records_modified": False,
        "independent_v1_exact_checked": True,
    }
    # Count exact 69 specifically
    report["exact_overlap_69_n"] = sum(1 for m in mapping if m["eval_set"] == "interactive_answer_quality_v1")
    report["exact_overlap_150_n"] = sum(1 for m in mapping if m["eval_set"] == "interactive_generalization_v1")
    return out, report


def provenance_review(approved: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for r in approved:
        prov = r.get("source_provenance") or {}
        anns = r.get("reviewer_annotations") or []
        last = anns[-1] if anns else {}
        issues = []
        if not prov.get("source_type"):
            issues.append("missing_source_type")
        if not prov.get("license"):
            issues.append("missing_license")
        if not prov.get("retrieval_date_utc"):
            issues.append("missing_retrieval_date")
        if not prov.get("content_hash") and not r.get("content_hash_sha256"):
            issues.append("missing_content_hash")
        if not prov.get("source_url") and prov.get("source_type") == "researcher_authored":
            issues.append("no_external_url_internal_seed_ok")
        if not last.get("reviewer_id"):
            issues.append("missing_reviewer_attribution")
        # researcher_reviewed does not guarantee source correctness
        source_ok = "conditional_pass" if not any(
            i.startswith("missing_") for i in issues if i != "no_external_url_internal_seed_ok"
        ) else "fail"
        if "no_external_url_internal_seed_ok" in issues and source_ok == "conditional_pass":
            source_ok = "pass_internal_only"
        rows.append(
            {
                "id": r["id"],
                "domain": r.get("domain"),
                "category": r.get("category"),
                "topic": r.get("topic"),
                "source_type": prov.get("source_type"),
                "source_url": prov.get("source_url"),
                "source_version": prov.get("source_version"),
                "retrieval_date_utc": prov.get("retrieval_date_utc"),
                "license": prov.get("license"),
                "redistributable": prov.get("redistributable"),
                "content_hash": prov.get("content_hash") or r.get("content_hash_sha256"),
                "lineage_dataset": prov.get("lineage_dataset"),
                "lineage_record_id": prov.get("lineage_record_id"),
                "machine_generated": prov.get("machine_generated"),
                "reviewer_status": r.get("reviewer_status"),
                "training_eligibility": r.get("training_eligibility"),
                "reviewer_id": last.get("reviewer_id"),
                "review_verdict": last.get("verdict"),
                "review_notes": (last.get("notes") or "")[:200],
                "technical_claim_traceability": (
                    "seed_concepts_present" if r.get("expected_concepts") else "weak_missing_concepts"
                ),
                "provenance_verdict": source_ok,
                "issues": ";".join(issues),
                "note": "researcher_reviewed does not by itself guarantee source correctness",
            }
        )
    return rows


def cve_template_audit(train: list[dict[str, Any]]) -> dict[str, Any]:
    cve_re = re.compile(r"analyze\s+(cve-\d{4}-\d+)\s+using the supplied nvd", re.I)
    cves = []
    for r in train:
        q = r.get("question") or ""
        m = cve_re.search(q)
        if not m and not q.lower().startswith("analyze cve-"):
            continue
        cve_id = (m.group(1).upper() if m else "UNKNOWN")
        a = r.get("answer") or ""
        # Diversity / usefulness heuristics
        template_lead = a.strip().startswith(f"{cve_id}") or "is described by NVD as follows" in a
        has_cwe = "CWE" in a or "cwe" in a.lower()
        length = len(a)
        # Memorization risk: formulaic Q pattern
        cves.append(
            {
                "id": r["id"],
                "cve_id": cve_id,
                "answer_len": length,
                "template_lead": template_lead,
                "mentions_cwe": has_cwe,
                "has_expected_concepts": bool(r.get("expected_concepts")),
                "domain": r.get("domain"),
                "category": r.get("category"),
                "auto_approve": False,
                "useful_as_interactive_aq": False,
                "risks": "template_repetition;memorization_shortcut;weak_v3_fit",
            }
        )

    # Answer diversity: jaccard among sample of answers
    sample = cves[:40]
    by_id = {r["id"]: r for r in train}
    pair_sims = []
    for i in range(len(sample)):
        for j in range(i + 1, min(i + 6, len(sample))):
            a = by_id[sample[i]["id"]].get("answer") or ""
            b = by_id[sample[j]["id"]].get("answer") or ""
            # Strip CVE-specific first line for structure similarity
            a2 = re.sub(r"CVE-\d{4}-\d+", "CVE", a)
            b2 = re.sub(r"CVE-\d{4}-\d+", "CVE", b)
            pair_sims.append(jaccard(a2, b2))

    return {
        "timestamp_utc": utc_now(),
        "n_cve_templates": len(cves),
        "unique_cve_ids": len({c["cve_id"] for c in cves}),
        "template_lead_rate": round(sum(1 for c in cves if c["template_lead"]) / max(1, len(cves)), 4),
        "mentions_cwe_rate": round(sum(1 for c in cves if c["mentions_cwe"]) / max(1, len(cves)), 4),
        "expected_concepts_rate": round(sum(1 for c in cves if c["has_expected_concepts"]) / max(1, len(cves)), 4),
        "mean_answer_len": round(sum(c["answer_len"] for c in cves) / max(1, len(cves)), 1),
        "structural_answer_jaccard_sample_mean": round(sum(pair_sims) / max(1, len(pair_sims)), 4) if pair_sims else None,
        "auto_approved_n": 0,
        "verdict": (
            "KEEP OUTSIDE approved subset. Formulaic NVD restatements teach little reusable interactive "
            "answer-quality behavior; high memorization/shortcut risk. Do not auto-approve."
        ),
        "sample": cves[:15],
    }


def coverage_and_gaps(train: list[dict[str, Any]]) -> dict[str, Any]:
    eligible = [r for r in train if r.get("training_eligibility") == "eligible"]
    approved = [r for r in train if r.get("reviewer_status") == "researcher_reviewed"]
    # After quarantine, eligible should equal non-quarantined reviewed

    def dist(rows: list[dict], key: str) -> dict:
        if key == "source_type":
            return dict(Counter((r.get("source_provenance") or {}).get("source_type") for r in rows))
        return dict(Counter(r.get(key) for r in rows))

    under = []
    for cat, target in CATEGORIES_TRAIN.items():
        n = sum(1 for r in eligible if r.get("category") == cat)
        if n < 5:
            under.append({"category": cat, "eligible_n": n, "target": target})

    domain_under = []
    for dom, share in DOMAINS.items():
        n = sum(1 for r in eligible if r.get("domain") == dom)
        if n < 3:
            domain_under.append({"domain": dom, "eligible_n": n, "target_share": share})

    topics_needed = [
        "web security fundamentals",
        "network security",
        "host/os security",
        "cloud security",
        "defensive operations",
        "security reasoning",
        "evidence abstention",
        "refusal calibration",
    ]

    return {
        "timestamp_utc": utc_now(),
        "n_total": len(train),
        "n_eligible": len(eligible),
        "n_researcher_reviewed": len(approved),
        "n_quarantined": sum(1 for r in train if r.get("training_eligibility") == "evaluation_overlap_quarantined"),
        "eligible": {
            "domain": dist(eligible, "domain"),
            "category": dist(eligible, "category"),
            "topic": dict(Counter(r.get("topic") for r in eligible).most_common(40)),
            "question_type": dist(eligible, "question_type"),
            "difficulty": dist(eligible, "difficulty"),
            "source_type": dist(eligible, "source_type"),
            "reviewer_status": dist(eligible, "reviewer_status"),
        },
        "all_retained": {
            "domain": dist(train, "domain"),
            "category": dist(train, "category"),
            "reviewer_status": dist(train, "reviewer_status"),
            "training_eligibility": dist(train, "training_eligibility"),
        },
        "underrepresented_categories": under,
        "underrepresented_domains": domain_under,
        "priority_gap_themes": topics_needed,
        "note": "No filler generation; gaps for controlled expansion only.",
    }


def expansion_plan(coverage: dict[str, Any], eligible_n: int) -> str:
    return f"""# Data Expansion Plan — Pass 3 (Task 6.33C)

**UTC:** {utc_now()}  
**Current training-eligible (approved & non-quarantined):** **{eligible_n}**  
**Do not target 6,000 at the expense of quality.**

## Principles

1. Researcher-authored or explicitly licensed source-grounded examples only.
2. No automatic paraphrasing to inflate counts.
3. Every new example needs provenance (source_type, license, retrieval date, content hash).
4. Enter approved subset only after technical human review.
5. Avoid interactive 69/150 and Independent V1 sealed wording.

## Proposed batches (gap-driven)

| Batch | Theme | Suggested n | Priority |
|-------|-------|------------:|----------|
| B1 | Web fundamentals (XSS/CSRF/SQLi/authz) — **new wording** | 40 | high |
| B2 | Network defensive ops (segmentation, TLS, exposure) | 30 | high |
| B3 | Host/OS (hardening, EDR, process injection contrast) | 30 | high |
| B4 | Cloud (IAM, storage, misconfig) — new wording | 25 | high |
| B5 | Security reasoning / comparisons | 30 | medium |
| B6 | Evidence abstention + fabricated-ID refusal | 25 | high |
| B7 | Refusal calibration (scoped, non-overlap) | 20 | high |
| B8 | Tool concepts (authorized use only) | 15 | medium |

**Suggested near-term reviewed pool after B1–B7:** ~{eligible_n + 200} (still far below 6000; honest).

## Explicitly out of scope this pass

- Approving 158 CVE templates
- Paraphrase clones of quarantined 17
- Using sealed evaluation gold
- Automatic LLM bulk generation without review

## Acceptance for each new example

- [ ] Unique ID
- [ ] Provenance complete
- [ ] Domain/category correct
- [ ] expected_concepts + critical_error_conditions
- [ ] No eval-set exact/semantic contamination (@0.85)
- [ ] Human `researcher_reviewed`
"""


def update_schema() -> None:
    schema = json.loads(TRAIN_SCHEMA.read_text(encoding="utf-8"))
    props = schema.setdefault("properties", {})
    props["training_eligibility"] = {
        "type": "string",
        "enum": [
            "eligible",
            "pending_review",
            "evaluation_overlap_quarantined",
            "excluded_quality",
            "excluded_phase2_pending",
        ],
    }
    TRAIN_SCHEMA.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    PASS3.mkdir(parents=True, exist_ok=True)
    update_schema()

    train = load_jsonl(TRAIN_RECORDS / "train_candidates.jsonl")
    # Snapshot approved-30 BEFORE quarantine for provenance audit of the pass2 set
    approved_before = [r for r in train if r.get("reviewer_status") == "researcher_reviewed"]

    train2, overlap_report = quarantine_overlaps(train)

    # Validate schema on a sample
    schema = load_json_schema(TRAIN_SCHEMA)
    schema_errs = sum(1 for r in train2 if validate_against_schema(r, schema))  # non-empty error lists

    write_jsonl(TRAIN_RECORDS / "train_candidates.jsonl", train2)
    write_json(PASS3 / "EVALUATION_OVERLAP_MAPPING.json", overlap_report)

    # Provenance of the original 30 (including those now quarantined)
    # Re-load post-quarantine versions for eligibility column
    by_id = {r["id"]: r for r in train2}
    approved_30_rows = []
    for r in approved_before:
        cur = by_id[r["id"]]
        approved_30_rows.append(cur)
    prov_rows = provenance_review(approved_30_rows)
    csv_path = PASS3 / "APPROVED_30_PROVENANCE_REVIEW.csv"
    fields = list(prov_rows[0].keys()) if prov_rows else []
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in prov_rows:
            w.writerow(row)

    cve = cve_template_audit(train2)
    write_json(PASS3 / "CVE_TEMPLATE_QUALITY_AUDIT.json", cve)

    coverage = coverage_and_gaps(train2)
    write_json(PASS3 / "COVERAGE_ANALYSIS.json", coverage)

    eligible = [r for r in train2 if r.get("training_eligibility") == "eligible"]
    (PASS3 / "DATA_EXPANSION_PLAN.md").write_text(expansion_plan(coverage, len(eligible)), encoding="utf-8")

    # Independent V1 exact check
    ind = []
    for p in (
        EVAL_ROOT / "development" / "cases.jsonl",
        EVAL_ROOT / "sealed" / "cases" / "cases.jsonl",
    ):
        ind.extend(_load_eval_questions(p))
    ind_set = {e["norm"] for e in ind}
    ind_exact = [r["id"] for r in train2 if _norm(r.get("question") or "") in ind_set]

    blocked = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="pass3_negative")
    except SealedAccessError:
        blocked = True

    eligibility = {
        "timestamp_utc": utc_now(),
        "dataset_version": CURATED_VERSION,
        "training_authorized": False,
        "dataset_frozen": False,
        "n_records": len(train2),
        "n_training_eligible": len(eligible),
        "n_quarantined_eval_overlap": overlap_report["quarantined_n"],
        "n_phase2_excluded": sum(1 for r in train2 if r.get("training_eligibility") == "excluded_phase2_pending"),
        "n_cve_templates": cve["n_cve_templates"],
        "n_researcher_reviewed_remaining": sum(1 for r in train2 if r.get("reviewer_status") == "researcher_reviewed"),
        "independent_v1_exact_overlap_n": len(ind_exact),
        "interactive_69_exact_quarantined_n": overlap_report["exact_overlap_69_n"],
        "interactive_150_exact_n": overlap_report["exact_overlap_150_n"],
        "semantic_69_flagged_n": overlap_report["semantic_69_n"],
        "semantic_150_flagged_n": overlap_report["semantic_150_n"],
        "sealed_gold_blocked": blocked,
        "schema_error_rows": schema_errs,
        "eligible_ids": [r["id"] for r in eligible],
        "quarantined_ids": overlap_report["quarantined_ids"],
        "unresolved_issues": [
            "Training-eligible pool shrank after quarantine (expected).",
            "Critical source URL still absent for internal seeds (pass_internal_only).",
            "158 CVE templates remain excluded — not approved.",
            "Coverage gaps large vs V3 targets; expansion plan is gap-driven only.",
            "Semantic flags (if any) need human follow-up before next freeze.",
        ],
    }
    write_json(PASS3 / "TRAINING_ELIGIBILITY_REPORT.json", eligibility)

    # Manifest update
    manifest = {
        "dataset_version": CURATED_VERSION,
        "immutable": False,
        "status": "draft_pass3_quarantine_incomplete",
        "created_utc": utc_now(),
        "supersedes": "websec_answer_quality_v3.0.1-draft-curated",
        "n_records": len(train2),
        "n_training_eligible": len(eligible),
        "n_reviewed": sum(1 for r in train2 if r.get("reviewer_status") == "researcher_reviewed"),
        "training_authorized": False,
        "files": {
            "train_candidates.jsonl": {
                "sha256": file_sha256(TRAIN_RECORDS / "train_candidates.jsonl"),
                "n": len(train2),
            }
        },
        "eligibility_counts": dict(Counter(r.get("training_eligibility") for r in train2)),
        "annotation_distributions": {
            "reviewer_status": dict(Counter(r.get("reviewer_status") for r in train2)),
        },
    }
    write_json(TRAIN_MANIFESTS / "DATASET_MANIFEST.json", manifest)
    write_json(TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json", {
        "timestamp_utc": utc_now(),
        "training_authorized": False,
        "dataset_frozen": False,
        "dataset_version": CURATED_VERSION,
        "pass3": eligibility,
    })

    # Markdown artifacts
    (PASS3 / "EVALUATION_OVERLAP_QUARANTINE.md").write_text(
        "\n".join(
            [
                "# Evaluation Overlap Quarantine — Pass 3",
                "",
                f"**UTC:** {overlap_report['timestamp_utc']}",
                "",
                f"- Exact overlaps with interactive 69-set: **{overlap_report['exact_overlap_69_n']}**",
                f"- Exact overlaps with interactive 150-set: **{overlap_report['exact_overlap_150_n']}**",
                f"- Quarantined train IDs: **{overlap_report['quarantined_n']}**",
                f"- Independent V1 exact overlaps: **{len(ind_exact)}**",
                f"- 6.26B / 150 eval records modified: **false**",
                "",
                "## Actions",
                "",
                "- Marked `training_eligibility=evaluation_overlap_quarantined`",
                "- Removed from training-eligible / demoted out of `researcher_reviewed` if needed",
                "- Original IDs and provenance lineage preserved",
                "",
                "## Mapping",
                "",
                "See `EVALUATION_OVERLAP_MAPPING.json` for full train_id ↔ eval_id pairs.",
                "",
                "```json",
                json.dumps(overlap_report["mapping"], indent=2)[:4000],
                "```",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (PASS3 / "SEMANTIC_CONTAMINATION_AUDIT.md").write_text(
        "\n".join(
            [
                "# Semantic Contamination Audit — Pass 3",
                "",
                f"**UTC:** {utc_now()}",
                "",
                f"- Semantic hits vs 69-set (Jaccard ≥ 0.85, excluding already-exact quarantined): **{overlap_report['semantic_69_n']}**",
                f"- Semantic hits vs 150-set: **{overlap_report['semantic_150_n']}**",
                f"- Independent V1 exact: **{len(ind_exact)}**",
                f"- Sealed gold blocked for training caller: **{blocked}**",
                "",
                "## Policy",
                "",
                "- Exact 69 overlaps → quarantined (done).",
                "- Semantic flags → human review before any future approval; **not** auto-quarantined this pass.",
                "- 69/150 sets must not be used as training data.",
                "- Phase 5/6 sealed datasets preserved; gold not exposed.",
                "",
                "```json",
                json.dumps({"semantic_69": overlap_report["semantic_69"][:20], "semantic_150": overlap_report["semantic_150"][:20]}, indent=2),
                "```",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (PASS3 / "CVE_TEMPLATE_QUALITY_AUDIT.md").write_text(
        "\n".join(
            [
                "# CVE Template Quality Audit — Pass 3",
                "",
                f"**UTC:** {cve['timestamp_utc']}",
                "",
                f"- CVE-template records: **{cve['n_cve_templates']}**",
                f"- Unique CVE IDs: **{cve['unique_cve_ids']}**",
                f"- Template-lead rate: **{cve['template_lead_rate']}**",
                f"- Structural answer similarity (sample mean Jaccard): **{cve['structural_answer_jaccard_sample_mean']}**",
                f"- Auto-approved: **{cve['auto_approved_n']}**",
                "",
                f"**Verdict:** {cve['verdict']}",
                "",
                "## Observations",
                "",
                "- Questions follow `Analyze CVE-… using the supplied NVD description…`",
                "- Answers largely restate NVD text + associated CWE IDs",
                "- Low reusable interactive teaching value for answer-quality V3",
                "- Memorization / shortcut risk if used in SFT",
                "- Remain `excluded_phase2_pending` / outside approved subset",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (PASS3 / "COVERAGE_GAP_ANALYSIS.md").write_text(
        "\n".join(
            [
                "# Coverage Gap Analysis — Pass 3",
                "",
                f"**UTC:** {coverage['timestamp_utc']}",
                "",
                f"- Total retained: **{coverage['n_total']}**",
                f"- Training-eligible: **{coverage['n_eligible']}**",
                f"- Quarantined: **{coverage['n_quarantined']}**",
                "",
                "## Eligible distributions",
                "",
                "```json",
                json.dumps(coverage["eligible"], indent=2),
                "```",
                "",
                "## Underrepresented vs V3 goals",
                "",
                "```json",
                json.dumps(
                    {
                        "categories": coverage["underrepresented_categories"],
                        "domains": coverage["underrepresented_domains"],
                        "themes": coverage["priority_gap_themes"],
                    },
                    indent=2,
                ),
                "```",
                "",
                "No filler records generated in this pass.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (PASS3 / "TASK_6_33C_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.33C Completion Report

**UTC:** {utc_now()}  
**Dataset:** `{CURATED_VERSION}`  
**training_authorized:** **false**  
**frozen:** **false**

## Summary

| Item | Value |
|------|------:|
| Retained records | {len(train2)} |
| Quarantined (69 exact overlap) | {overlap_report['quarantined_n']} |
| Training-eligible | {len(eligible)} |
| Researcher-reviewed remaining | {eligibility['n_researcher_reviewed_remaining']} |
| CVE templates (excluded) | {cve['n_cve_templates']} |
| Independent V1 exact overlap | {len(ind_exact)} |
| Semantic flags vs 69 / 150 | {overlap_report['semantic_69_n']} / {overlap_report['semantic_150_n']} |

## Completed

1. Quarantined exact interactive-69 overlaps; mapping preserved  
2. Provenance review CSV for prior approved-30  
3. CVE template audit — none auto-approved  
4. Coverage gap analysis + controlled expansion plan  
5. Evaluation isolation checks (sealed gold blocked)

## Unresolved

- Eligible pool is small after quarantine (expected)  
- Internal seeds lack external source URLs  
- Large category/domain gaps vs V3 targets  
- Semantic contamination flags need follow-up  
- Not ready to freeze or authorize training  

## Artifacts

All under `datasets/reports/phase6/task_6_32/pass3/`.

## Constraints

No training, no FROZEN/Strategy B/production/sealed-eval changes.
""",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "version": CURATED_VERSION,
                "quarantined": overlap_report["quarantined_n"],
                "eligible": len(eligible),
                "reviewed_remaining": eligibility["n_researcher_reviewed_remaining"],
                "cve": cve["n_cve_templates"],
                "semantic_69": overlap_report["semantic_69_n"],
                "semantic_150": overlap_report["semantic_150_n"],
                "ind_v1_exact": len(ind_exact),
                "training_authorized": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
