"""Near-duplicate triage for websec_answer_quality_v3 candidates.

Classifies pairs as:
  - exact_duplicate: identical normalized question+answer (or content hash)
  - semantic_duplicate: high overlap; recommend keep-one
  - legitimate_paraphrase: related but distinct teaching value; keep both pending review
  - uncertain: needs human adjudication

Does not delete records; writes triage decisions for human confirmation.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.paths import REPORT_ROOT, TRAIN_RECORDS, TRAIN_REPORTS
from research.datasets.answer_quality_v3.qa import jaccard
from research.datasets.io_utils import load_jsonl, utc_now, write_json, write_jsonl

STOP = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "your",
    "what",
    "how",
    "why",
    "when",
    "are",
    "is",
    "a",
    "an",
    "to",
    "of",
    "in",
    "on",
    "or",
    "be",
    "as",
    "by",
    "it",
    "you",
    "we",
    "can",
    "should",
    "does",
    "do",
}


def _norm(text: str) -> str:
    t = re.sub(r"\s+", " ", (text or "").strip().lower())
    t = re.sub(r"[^\w\s\-]", "", t)
    return t


def _content_tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]{3,}", (text or "").lower()) if t not in STOP}


def classify_pair(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    qa = _norm(a.get("question") or "")
    qb = _norm(b.get("question") or "")
    aa = _norm(a.get("answer") or "")
    ab = _norm(b.get("answer") or "")
    q_jac = jaccard(a.get("question") or "", b.get("question") or "")
    a_jac = jaccard(a.get("answer") or "", b.get("answer") or "")
    same_hash = (a.get("content_hash_sha256") or "") == (b.get("content_hash_sha256") or "") and bool(
        a.get("content_hash_sha256")
    )
    same_q = qa == qb
    same_qa = same_q and aa == ab

    variant_pat = re.compile(r"^\[variant\s*\d+\]\s*", re.I)
    qa_novar = variant_pat.sub("", qa).strip()
    qb_novar = variant_pat.sub("", qb).strip()
    variant_clone = (qa_novar == qb_novar and qa_novar) and (variant_pat.search(qa) or variant_pat.search(qb))

    # Exact / template clones (Phase-2 style "[Variant N]" with identical answers)
    if same_hash or same_qa:
        label = "exact_duplicate"
        action = "keep_one"
        rationale = "Identical content hash or normalized Q+A"
    elif variant_clone and a_jac >= 0.99:
        label = "exact_duplicate"
        action = "keep_one"
        rationale = "Template variant clone (same stem question; identical/near-identical answer)"
    elif same_q and a_jac >= 0.85:
        label = "exact_duplicate"
        action = "keep_one"
        rationale = "Identical question with near-identical answers"
    elif q_jac >= 0.92 and a_jac >= 0.99:
        label = "exact_duplicate"
        action = "keep_one"
        rationale = "Near-identical questions with identical answers"
    elif q_jac >= 0.92 and a_jac >= 0.85:
        label = "semantic_duplicate"
        action = "keep_one"
        rationale = "Very high question and answer overlap"
    elif q_jac >= 0.92 and a_jac < 0.55:
        label = "legitimate_paraphrase"
        action = "keep_both_pending_review"
        rationale = "Similar questions but divergent answers — possible useful contrast or conflict"
    elif 0.75 <= q_jac < 0.92 and a.get("topic") == b.get("topic") and a.get("category") == b.get("category"):
        tok_a, tok_b = _content_tokens(a.get("question") or ""), _content_tokens(b.get("question") or "")
        overlap = len(tok_a & tok_b) / max(1, len(tok_a | tok_b))
        if overlap >= 0.7 and a_jac >= 0.7:
            label = "semantic_duplicate"
            action = "keep_one"
            rationale = "Same topic/category with high lexical overlap"
        else:
            label = "legitimate_paraphrase"
            action = "keep_both_pending_review"
            rationale = "Related wording; distinct enough to review as paraphrase"
    elif q_jac >= 0.85:
        label = "uncertain"
        action = "human_adjudication"
        rationale = "High question similarity; borderline class"
    else:
        label = "uncertain"
        action = "human_adjudication"
        rationale = "Above near-dup threshold but weak signals"

    # Prefer keeping researcher-authored seed over phase2 pending
    prefer = None
    ra = str(a.get("reviewer_status") or "")
    rb = str(b.get("reviewer_status") or "")
    if label in {"exact_duplicate", "semantic_duplicate"}:
        if ra == "author_draft" and rb == "pending_review":
            prefer = a.get("id")
        elif rb == "author_draft" and ra == "pending_review":
            prefer = b.get("id")
        else:
            # higher quality_score, else first id
            qa_s = float(a.get("quality_score") or 0)
            qb_s = float(b.get("quality_score") or 0)
            prefer = a.get("id") if qa_s >= qb_s else b.get("id")

    return {
        "id_a": a.get("id"),
        "id_b": b.get("id"),
        "label": label,
        "recommended_action": action,
        "prefer_keep_id": prefer,
        "question_jaccard": round(q_jac, 4),
        "answer_jaccard": round(a_jac, 4),
        "same_topic": a.get("topic") == b.get("topic"),
        "same_category": a.get("category") == b.get("category"),
        "rationale": rationale,
        "question_a": (a.get("question") or "")[:180],
        "question_b": (b.get("question") or "")[:180],
        "human_verdict": None,
        "adjudicator_notes": None,
    }


def triage(*, threshold: float = 0.85, limit_pairs: int | None = None) -> dict[str, Any]:
    rows = load_jsonl(TRAIN_RECORDS / "train_candidates.jsonl")
    by_id = {r["id"]: r for r in rows}
    texts = [(r["id"], str(r.get("question") or "")) for r in rows]

    pairs: list[dict[str, Any]] = []
    for i in range(len(texts)):
        for j in range(i + 1, len(texts)):
            score = jaccard(texts[i][1], texts[j][1])
            if score >= threshold:
                decision = classify_pair(by_id[texts[i][0]], by_id[texts[j][0]])
                decision["pair_threshold"] = threshold
                pairs.append(decision)
                if limit_pairs is not None and len(pairs) >= limit_pairs:
                    break
        if limit_pairs is not None and len(pairs) >= limit_pairs:
            break

    # Propose drop set from keep_one recommendations (union of non-preferred ids)
    drop: set[str] = set()
    keep: set[str] = set()
    for p in pairs:
        if p["recommended_action"] == "keep_one" and p.get("prefer_keep_id"):
            keep.add(p["prefer_keep_id"])
            other = p["id_b"] if p["prefer_keep_id"] == p["id_a"] else p["id_a"]
            drop.add(other)
    # never drop if also preferred elsewhere as keep — resolve conflicts to keep
    drop -= keep

    summary = {
        "timestamp_utc": utc_now(),
        "n_records": len(rows),
        "threshold": threshold,
        "n_pairs": len(pairs),
        "label_counts": dict(Counter(p["label"] for p in pairs)),
        "action_counts": dict(Counter(p["recommended_action"] for p in pairs)),
        "proposed_drop_n": len(drop),
        "proposed_drop_ids_sample": sorted(drop)[:50],
        "notes": [
            "Automated triage only — human confirmation required before dropping.",
            "legitimate_paraphrase pairs are retained for review, not auto-dropped.",
            "This does not freeze the dataset or authorize training.",
        ],
    }

    TRAIN_REPORTS.mkdir(parents=True, exist_ok=True)
    REPORT_ROOT.mkdir(parents=True, exist_ok=True)
    write_jsonl(TRAIN_REPORTS / "NEAR_DUPLICATE_TRIAGE_PAIRS.jsonl", pairs)
    write_json(TRAIN_REPORTS / "NEAR_DUPLICATE_TRIAGE_SUMMARY.json", summary)
    write_json(
        TRAIN_REPORTS / "NEAR_DUPLICATE_PROPOSED_DROPS.json",
        {
            "timestamp_utc": utc_now(),
            "n": len(drop),
            "ids": sorted(drop),
            "status": "proposed_pending_human_confirmation",
        },
    )
    # Mirror short summary into task report folder
    write_json(REPORT_ROOT / "NEAR_DUPLICATE_TRIAGE_SUMMARY.json", summary)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.92,
        help="Question Jaccard threshold (Task 6.32 audit used 0.92 → 1262 pairs)",
    )
    parser.add_argument("--limit-pairs", type=int, default=None)
    args = parser.parse_args()
    summary = triage(threshold=args.threshold, limit_pairs=args.limit_pairs)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
