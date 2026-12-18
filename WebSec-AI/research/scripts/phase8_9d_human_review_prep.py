"""CLI: prepare Phase 8.9D blinded human-review package (no fabricated judgments)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_review_v1.agreement import compute_agreement_report
from research.finding_recommendation_review_v1.package import REPORT_DIR, build_review_package


def main() -> int:
    pack = build_review_package(write=True)
    agreement = compute_agreement_report(write=True)
    summary = {
        "package_id": pack["manifest"]["package_id"],
        "n_blinded": pack["n_blinded"],
        "human_validation_claimed": pack["manifest"]["human_validation_claimed"],
        "reviews_completed": pack["manifest"]["reviews_completed"],
        "fabricated_judgments": pack["manifest"]["fabricated_judgments"],
        "agreement_status": agreement["status"],
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
        "paths": pack["paths"],
    }
    # Completion report
    (REPORT_DIR / "PHASE_8_9D_COMPLETION_REPORT.md").write_text(
        _completion_md(summary, pack, agreement), encoding="utf-8"
    )
    (REPORT_DIR / "INDEPENDENT_HUMAN_REVIEW_REPORT.md").write_text(
        _independent_report_md(summary, agreement), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    return 0


def _completion_md(summary: dict, pack: dict, agreement: dict) -> str:
    return f"""# Phase 8.9D — Independent Human Review Preparation

## Summary

Blinded independent human-review workflow prepared for the Phase 8.9C
recommendation evaluation dataset (**29 cases**).

**No reviewer judgments were fabricated. Human validation is not claimed.**

## Deliverables

| Artifact | Location |
|----------|----------|
| Blinded cases | `{pack["paths"]["blinded_cases"]}` |
| Tool registry snapshot | `datasets/phase8/task_8_9d/blinded/tool_registry_snapshot.json` |
| Annotation schema | `datasets/phase8/task_8_9d/annotation_schema.json` |
| Reviewer slots (×2 empty) | `datasets/phase8/task_8_9d/reviewer_slots/` |
| Adjudication templates | `datasets/phase8/task_8_9d/adjudication/` |
| Author labels (separate) | `{pack["paths"]["author_labels"]}` |
| Reviewer UI | `{pack["paths"]["reviewer_ui"]}` |
| Inter-rater report | `datasets/reports/practical_validation/task_8_9d_human_review/INTER_RATER_AGREEMENT_REPORT.md` |
| Independent review report | `.../INDEPENDENT_HUMAN_REVIEW_REPORT.md` |

## Blinded package contents (per case)

- Finding description, evidence references, asset/scanner
- Available tool registry
- System recommended tool (or none if not actionable)
- Abstention / out-of-scope / evidence-sufficiency flags
- **No** expected_decision / preferred tools / case_kind gold fields

## Reviewer recording

Judgments: `correct_recommendation` | `incorrect_recommendation` |
`acceptable_abstention` | `insufficient_evidence`, plus rationale and confidence.
Two slots: `reviewer_slot_01`, `reviewer_slot_02` (UNASSIGNED templates).

## Agreement

Status: **{agreement["status"]}** — {agreement["message"]}

## Constraints respected

- Original 8.9C dataset not overwritten
- Sealed held_out cases not modified
- No scanners / no GPU inference
- FROZEN / Strategy B unchanged
- No fabricated reviewer identities or judgments
- Human validation claimed: **false**
"""


def _independent_report_md(summary: dict, agreement: dict) -> str:
    return f"""# Independent Human-Review Report — Phase 8.9D

## Preparation status

| Item | Value |
|------|-------|
| Package | `{summary["package_id"]}` |
| Blinded cases | {summary["n_blinded"]} |
| Reviews completed | **{summary["reviews_completed"]}** |
| Human validation claimed | **{summary["human_validation_claimed"]}** |
| Fabricated judgments | **{summary["fabricated_judgments"]}** |
| Agreement status | **{agreement["status"]}** |

## Findings

1. A blinded review package and dual-slot response templates are ready for
   independent reviewers.
2. Author-intended labels are preserved separately and excluded from the
   blinded interface.
3. Adjudication is templated separately from initial reviewer decisions.
4. Inter-rater agreement cannot yet be computed over real paired completions
   ({agreement["status"]}).

## Explicit non-claim

This report documents **workflow preparation only**. It does **not** assert
that humans validated Phase 8.9C labels or system recommendations.
"""


if __name__ == "__main__":
    raise SystemExit(main())
