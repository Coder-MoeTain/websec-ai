"""Inter-rater agreement — only over completed real reviewer records (no fabrication)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from research.finding_recommendation_review_v1.package import DATA_DIR, REPORT_DIR, REVIEWER_SLOT_IDS


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def _cohen_kappa(labels_a: list[str], labels_b: list[str]) -> float | None:
    if not labels_a or len(labels_a) != len(labels_b):
        return None
    n = len(labels_a)
    if n == 0:
        return None
    cats = sorted(set(labels_a) | set(labels_b))
    # Observed agreement
    po = sum(1 for a, b in zip(labels_a, labels_b) if a == b) / n
    # Expected agreement
    ca = Counter(labels_a)
    cb = Counter(labels_b)
    pe = sum((ca[c] / n) * (cb[c] / n) for c in cats)
    if abs(1.0 - pe) < 1e-12:
        return 1.0 if po == 1.0 else 0.0
    return round((po - pe) / (1.0 - pe), 4)


def load_completed_paired(
    data_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    root = data_dir or DATA_DIR
    slots = {}
    for slot in REVIEWER_SLOT_IDS:
        path = root / "reviewer_slots" / slot / "responses.jsonl"
        rows = _load_jsonl(path)
        slots[slot] = {r["case_id"]: r for r in rows}

    paired: list[dict[str, Any]] = []
    meta = {
        "n_slots": len(REVIEWER_SLOT_IDS),
        "slot_completion": {},
        "n_paired_completed": 0,
    }
    case_ids = sorted(slots[REVIEWER_SLOT_IDS[0]].keys()) if REVIEWER_SLOT_IDS else []
    for slot in REVIEWER_SLOT_IDS:
        completed = sum(1 for r in slots[slot].values() if r.get("completed") is True and r.get("judgment"))
        meta["slot_completion"][slot] = {
            "n_completed": completed,
            "n_total": len(slots[slot]),
        }

    if len(REVIEWER_SLOT_IDS) < 2:
        return paired, meta

    a_id, b_id = REVIEWER_SLOT_IDS[0], REVIEWER_SLOT_IDS[1]
    for cid in case_ids:
        ra = slots[a_id].get(cid) or {}
        rb = slots[b_id].get(cid) or {}
        if (
            ra.get("completed") is True
            and rb.get("completed") is True
            and ra.get("judgment")
            and rb.get("judgment")
        ):
            # Reject fabricated placeholder names if any — still count judgments if completed
            paired.append(
                {
                    "case_id": cid,
                    "judgment_01": ra["judgment"],
                    "judgment_02": rb["judgment"],
                    "agree": ra["judgment"] == rb["judgment"],
                    "confidence_01": ra.get("confidence"),
                    "confidence_02": rb.get("confidence"),
                }
            )
    meta["n_paired_completed"] = len(paired)
    return paired, meta


def compute_agreement_report(*, write: bool = True, data_dir: Path | None = None) -> dict[str, Any]:
    paired, meta = load_completed_paired(data_dir)
    sufficient = len(paired) >= 2  # need at least 2 paired cases for a meaningful kappa note

    if not paired:
        report = {
            "status": "INSUFFICIENT_REVIEWER_DATA",
            "human_validation_claimed": False,
            "n_paired_completed": 0,
            "percent_agreement": None,
            "cohen_kappa": None,
            "message": (
                "No completed paired reviewer records exist yet. "
                "Inter-rater agreement will be computed after at least two independent "
                "reviewers complete overlapping cases. No judgments were fabricated."
            ),
            "slot_completion": meta["slot_completion"],
        }
    else:
        agrees = sum(1 for p in paired if p["agree"])
        labels_a = [p["judgment_01"] for p in paired]
        labels_b = [p["judgment_02"] for p in paired]
        kappa = _cohen_kappa(labels_a, labels_b)
        report = {
            "status": "COMPUTED" if sufficient else "LIMITED_SAMPLE",
            "human_validation_claimed": False,
            "n_paired_completed": len(paired),
            "percent_agreement": round(agrees / len(paired), 4),
            "cohen_kappa": kappa,
            "pairs": paired,
            "slot_completion": meta["slot_completion"],
            "message": (
                "Agreement computed over completed paired records only. "
                "This does not constitute expert validation of the evaluation labels."
                if sufficient
                else "Only one paired case completed — treat agreement as illustrative only."
            ),
        }

    if write:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        (REPORT_DIR / "INTER_RATER_AGREEMENT.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        (REPORT_DIR / "INTER_RATER_AGREEMENT_REPORT.md").write_text(
            _agreement_md(report), encoding="utf-8"
        )
    return report


def _agreement_md(report: dict[str, Any]) -> str:
    return f"""# Inter-Rater Agreement Report — Phase 8.9D

## Status

**{report["status"]}**

Human validation claimed: **{report["human_validation_claimed"]}**

{report["message"]}

## Slot completion

```json
{json.dumps(report.get("slot_completion") or {}, indent=2)}
```

## Metrics

| Metric | Value |
|--------|-------|
| Paired completed cases | {report.get("n_paired_completed")} |
| Percent agreement | {report.get("percent_agreement")} |
| Cohen's κ | {report.get("cohen_kappa")} |

## Notes

- Agreement is computed only when both `reviewer_slot_01` and `reviewer_slot_02`
  have `completed=true` with a non-null `judgment` for the same `case_id`.
- Empty UNASSIGNED templates do not count.
- Author-intended labels are not used in agreement calculation.
- Adjudication records are separate and are not mixed into initial rater labels.
"""
