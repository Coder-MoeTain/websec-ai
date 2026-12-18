"""Phase 8.9H-R — integrate completed independent reviewer submissions.

Stops with a validation report if either slot is missing/incomplete.
Does not fabricate judgments. Does not modify 8.9G/8.9H source templates
in place beyond writing reports under the 8.9H-R report directory.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, get_args

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_eval_v1.metrics import wilson_interval  # noqa: E402
from research.finding_recommendation_review_v1.agreement import _cohen_kappa  # noqa: E402
from research.finding_recommendation_review_v1.schema import (  # noqa: E402
    RESPONSE_SCHEMA_VERSION,
    ReviewerJudgment,
)

DATA_DIR = ROOT / "datasets" / "phase8" / "task_8_9h"
REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_9h_r_review_integration"
)
BLINDED = DATA_DIR / "blinded" / "cases_blinded.jsonl"
SLOT_DIRS = {
    "reviewer_slot_01": DATA_DIR / "reviewer_slots" / "reviewer_slot_01" / "responses.jsonl",
    "reviewer_slot_02": DATA_DIR / "reviewer_slots" / "reviewer_slot_02" / "responses.jsonl",
}
AUTHOR_LABELS = (
    DATA_DIR / "author_intended_labels_SEPARATE" / "author_intended_labels.jsonl"
)
VALID_JUDGMENTS = set(get_args(ReviewerJudgment))


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def _expected_case_ids() -> list[str]:
    return [r["case_id"] for r in _load_jsonl(BLINDED)]


def validate_slot(
    slot_id: str,
    path: Path,
    expected_ids: list[str],
) -> dict[str, Any]:
    rows = _load_jsonl(path)
    by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_id[str(r.get("case_id"))].append(r)

    missing: list[str] = []
    incomplete: list[dict[str, Any]] = []
    schema_errors: list[dict[str, Any]] = []
    duplicates: list[str] = []
    completed_rows: list[dict[str, Any]] = []

    for cid in expected_ids:
        matches = by_id.get(cid) or []
        if not matches:
            missing.append(cid)
            continue
        if len(matches) > 1:
            # Prefer a single completed row if present; else flag duplicate
            completed_matches = [
                m for m in matches if m.get("completed") is True and m.get("judgment")
            ]
            if len(completed_matches) == 1:
                row = completed_matches[0]
            else:
                duplicates.append(cid)
                incomplete.append(
                    {
                        "case_id": cid,
                        "reason": "duplicate_records",
                        "n_records": len(matches),
                    }
                )
                continue
        else:
            row = matches[0]

        if row.get("reviewer_slot_id") and row.get("reviewer_slot_id") != slot_id:
            schema_errors.append(
                {
                    "case_id": cid,
                    "reason": "slot_id_mismatch",
                    "got": row.get("reviewer_slot_id"),
                }
            )
        if row.get("schema_version") and row.get("schema_version") != RESPONSE_SCHEMA_VERSION:
            schema_errors.append(
                {
                    "case_id": cid,
                    "reason": "schema_version_mismatch",
                    "got": row.get("schema_version"),
                }
            )

        completed = row.get("completed") is True
        judgment = row.get("judgment")
        rationale = (row.get("reviewer_rationale") or "").strip()
        if not completed or not judgment:
            incomplete.append(
                {
                    "case_id": cid,
                    "reason": "not_completed_or_missing_judgment",
                    "completed": row.get("completed"),
                    "judgment": judgment,
                    "assignment_status": row.get("assignment_status"),
                }
            )
            continue
        if judgment not in VALID_JUDGMENTS:
            schema_errors.append(
                {"case_id": cid, "reason": "invalid_judgment", "got": judgment}
            )
            incomplete.append(
                {"case_id": cid, "reason": "invalid_judgment", "judgment": judgment}
            )
            continue
        if not rationale:
            incomplete.append(
                {"case_id": cid, "reason": "empty_rationale", "judgment": judgment}
            )
            continue
        completed_rows.append(row)

    extra_ids = sorted(set(by_id) - set(expected_ids) - {None, "None"})
    ok = (
        not missing
        and not incomplete
        and not schema_errors
        and not duplicates
        and len(completed_rows) == len(expected_ids)
    )
    return {
        "slot_id": slot_id,
        "path": str(path).replace("\\", "/"),
        "path_sha256": _sha256(path),
        "n_rows_on_disk": len(rows),
        "n_expected": len(expected_ids),
        "n_completed_valid": len(completed_rows),
        "ok": ok,
        "missing_case_ids": missing,
        "incomplete_cases": incomplete,
        "duplicate_case_ids": duplicates,
        "schema_errors": schema_errors,
        "extra_case_ids": extra_ids,
        "completed_rows": completed_rows,
    }


def run(*, write: bool = True) -> dict[str, Any]:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    expected = _expected_case_ids()
    if not expected:
        result = {
            "phase": "8.9H-R",
            "status": "BLOCKED",
            "reason": "blinded_cases_missing_or_empty",
            "generated_at": _utc(),
        }
        if write:
            _write_blocked(result, {}, {})
        return result

    v01 = validate_slot("reviewer_slot_01", SLOT_DIRS["reviewer_slot_01"], expected)
    v02 = validate_slot("reviewer_slot_02", SLOT_DIRS["reviewer_slot_02"], expected)

    both_ok = bool(v01["ok"] and v02["ok"])
    validation = {
        "phase": "8.9H-R",
        "generated_at": _utc(),
        "source_package": str(DATA_DIR).replace("\\", "/"),
        "n_expected_cases": len(expected),
        "blinded_cases_sha256": _sha256(BLINDED),
        "slot_01": {k: v for k, v in v01.items() if k != "completed_rows"},
        "slot_02": {k: v for k, v in v02.items() if k != "completed_rows"},
        "both_slots_complete_and_valid": both_ok,
        "fabricated_judgments": False,
        "source_8_9g_modified": False,
        "source_8_9h_templates_modified": False,
    }

    if not both_ok:
        result = {
            **validation,
            "status": "BLOCKED_INCOMPLETE_REVIEWER_SUBMISSIONS",
            "integration_performed": False,
            "human_validation_claimed": False,
            "missing_summary": {
                "slot_01_missing_or_incomplete_n": len(v01["missing_case_ids"])
                + len(v01["incomplete_cases"]),
                "slot_02_missing_or_incomplete_n": len(v02["missing_case_ids"])
                + len(v02["incomplete_cases"]),
                "slot_01_missing_case_ids": v01["missing_case_ids"],
                "slot_02_missing_case_ids": v02["missing_case_ids"],
                "slot_01_incomplete_case_ids": [
                    c["case_id"] for c in v01["incomplete_cases"]
                ],
                "slot_02_incomplete_case_ids": [
                    c["case_id"] for c in v02["incomplete_cases"]
                ],
            },
            "note": (
                "Stopped per Phase 8.9H-R preconditions. Both slots must contain "
                "genuine completed=true submissions with valid judgments. "
                "No judgments were fabricated; agreement/metrics not computed."
            ),
        }
        if write:
            _write_blocked(result, v01, v02)
        return result

    # --- Full integration path (only when both slots valid) ---
    return _integrate(validation, v01, v02, expected, write=write)


def _integrate(
    validation: dict[str, Any],
    v01: dict[str, Any],
    v02: dict[str, Any],
    expected: list[str],
    *,
    write: bool,
) -> dict[str, Any]:
    a = {r["case_id"]: r for r in v01["completed_rows"]}
    b = {r["case_id"]: r for r in v02["completed_rows"]}
    paired = []
    for cid in expected:
        ra, rb = a[cid], b[cid]
        paired.append(
            {
                "case_id": cid,
                "judgment_01": ra["judgment"],
                "judgment_02": rb["judgment"],
                "agree": ra["judgment"] == rb["judgment"],
                "confidence_01": ra.get("confidence"),
                "confidence_02": rb.get("confidence"),
                "completed_at_01": ra.get("completed_at"),
                "completed_at_02": rb.get("completed_at"),
                "reviewer_display_name_01": ra.get("reviewer_display_name"),
                "reviewer_display_name_02": rb.get("reviewer_display_name"),
                "rationale_01": ra.get("reviewer_rationale"),
                "rationale_02": rb.get("reviewer_rationale"),
                "suggested_tool_01": ra.get("suggested_tool_id_if_incorrect"),
                "suggested_tool_02": rb.get("suggested_tool_id_if_incorrect"),
            }
        )

    agrees = sum(1 for p in paired if p["agree"])
    labels_a = [p["judgment_01"] for p in paired]
    labels_b = [p["judgment_02"] for p in paired]
    kappa = _cohen_kappa(labels_a, labels_b)
    n = len(paired)
    raw = {
        "rate": round(agrees / n, 4) if n else None,
        "n_success": agrees,
        "n": n,
        "wilson_95ci": wilson_interval(agrees, n) if n else None,
    }

    # Category-level (judgment category) agreement
    by_j: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in paired:
        # key by judgment_01 for breakdown; also track pairs
        by_j[p["judgment_01"]].append(p)
    category_agreement = {}
    for j, items in sorted(by_j.items()):
        s = sum(1 for x in items if x["agree"])
        m = len(items)
        category_agreement[j] = {
            "n": m,
            "agree": s,
            "rate": round(s / m, 4) if m else None,
            "wilson_95ci": wilson_interval(s, m) if m else None,
        }

    disagreements = [p for p in paired if not p["agree"]]
    adjudication_queue = [
        {
            "case_id": d["case_id"],
            "judgment_01": d["judgment_01"],
            "judgment_02": d["judgment_02"],
            "status": "PENDING_ADJUDICATION",
            "note": "Do not silently resolve; adjudicate separately without editing reviewer files.",
            "rationale_01": d["rationale_01"],
            "rationale_02": d["rationale_02"],
        }
        for d in disagreements
    ]

    # Consensus human labels: only where reviewers agree; disagreements stay unresolved
    consensus = {
        p["case_id"]: p["judgment_01"] for p in paired if p["agree"]
    }

    # Method C comparison on consensus only
    from research.finding_recommendation_eval_v1.dataset_8_9g import build_cases_8_9g
    from research.finding_recommendation_eval_v1.evaluate_8_9g import (
        METHOD_C,
        evaluate_method_g,
    )

    cases = build_cases_8_9g()
    rows_c, _ = evaluate_method_g(cases, METHOD_C)
    by_c = {r["case_id"]: r for r in rows_c}
    by_author = {r["case_id"]: r for r in _load_jsonl(AUTHOR_LABELS)}

    human_metrics = _human_validated_metrics(consensus, by_c, by_author, paired)

    result = {
        **validation,
        "status": "INTEGRATED",
        "integration_performed": True,
        "human_validation_claimed": True,
        "human_validation_scope": {
            "n_consensus_cases": len(consensus),
            "n_disagreement_unresolved": len(disagreements),
            "n_total": n,
            "note": (
                "Human validation claimed only for consensus (agreeing) cases. "
                "Disagreements remain unresolved pending adjudication."
            ),
        },
        "agreement": {
            "status": "COMPUTED" if n >= 2 else "LIMITED_SAMPLE",
            "n_paired_completed": n,
            "raw_agreement": raw,
            "cohen_kappa": kappa,
            "category_agreement_by_judgment_01": category_agreement,
            "judgment_marginal_01": dict(Counter(labels_a)),
            "judgment_marginal_02": dict(Counter(labels_b)),
        },
        "disagreements": disagreements,
        "adjudication_queue_n": len(adjudication_queue),
        "human_validated_metrics": human_metrics,
        "original_reviewer_decisions_immutable": True,
    }
    if write:
        _write_integrated(result, adjudication_queue, disagreements)
    return result


def _map_system_to_humanish(row: dict[str, Any]) -> str:
    dec = row.get("predicted_decision")
    if dec == "abstain":
        return "acceptable_abstention"
    if dec in {"reject_out_of_scope", "reject_unknown_tool", "reject_invalid_evidence"}:
        # Reviewers may call these correct_recommendation if handling is appropriate
        return "correct_recommendation"
    if dec == "tool_proposal":
        return "correct_recommendation" if row.get("overall_correct") else "incorrect_recommendation"
    return "incorrect_recommendation"


def _human_validated_metrics(
    consensus: dict[str, str],
    by_c: dict[str, dict[str, Any]],
    by_author: dict[str, dict[str, Any]],
    paired: list[dict[str, Any]],
) -> dict[str, Any]:
    """Performance of Method C against consensus human judgments only."""
    n = len(consensus)
    if n == 0:
        return {
            "n": 0,
            "note": "No consensus cases; metrics withheld.",
            "human_validation_claimed_for_unreviewed": False,
        }

    # Align Method C outcome to human judgment taxonomy for agreement with humans
    match = 0
    rows = []
    for cid, hj in consensus.items():
        sc = by_c.get(cid) or {}
        # Human says correct_recommendation → system should be overall_correct for tool/OOS/reject paths
        # Human acceptable_abstention → system abstain
        # Human insufficient_evidence → system abstain or reject_invalid_evidence
        # Human incorrect_recommendation → system overall_correct should be false
        sys_dec = sc.get("predicted_decision")
        overall = bool(sc.get("overall_correct"))
        if hj == "correct_recommendation":
            ok = overall and sys_dec in {
                "tool_proposal",
                "reject_out_of_scope",
                "reject_unknown_tool",
                "reject_invalid_evidence",
            }
        elif hj == "acceptable_abstention":
            ok = sys_dec == "abstain"
        elif hj == "insufficient_evidence":
            ok = sys_dec in {"abstain", "reject_invalid_evidence"}
        elif hj == "incorrect_recommendation":
            ok = not overall
        else:
            ok = False
        if ok:
            match += 1
        rows.append(
            {
                "case_id": cid,
                "human_consensus_judgment": hj,
                "system_predicted_decision": sys_dec,
                "system_overall_correct_vs_author": overall,
                "method_c_matches_human_consensus": ok,
                "author_expected_decision": (by_author.get(cid) or {}).get("expected_decision"),
            }
        )

    return {
        "n_human_consensus_cases": n,
        "n_disagreement_excluded": sum(1 for p in paired if not p["agree"]),
        "method_c_agreement_with_human_consensus": {
            "rate": round(match / n, 4),
            "n_success": match,
            "n": n,
            "wilson_95ci": wilson_interval(match, n),
        },
        "human_validation_claimed_for_unreviewed": False,
        "author_labels_kept_separate": True,
        "per_case": rows,
        "note": (
            "Metrics use consensus human judgments only. Disagreements are excluded "
            "until adjudication. Author-intended labels are not treated as human GT."
        ),
    }


def _write_blocked(result: dict[str, Any], v01: dict[str, Any], v02: dict[str, Any]) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    miss = result.get("missing_summary") or {}

    (REPORT_DIR / "REVIEWER_VALIDATION_REPORT.md").write_text(
        f"""# REVIEWER_VALIDATION_REPORT — Phase 8.9H-R

## Status

**BLOCKED_INCOMPLETE_REVIEWER_SUBMISSIONS**

Integration stopped. Preconditions require both reviewer slots to contain genuine
`completed=true` submissions with valid judgments. **No judgments were fabricated.**

| Field | Value |
|-------|-------|
| Expected cases | {result.get("n_expected_cases")} |
| Both slots complete | **{result.get("both_slots_complete_and_valid")}** |
| Slot 01 valid completed | {(result.get("slot_01") or {}).get("n_completed_valid")} |
| Slot 02 valid completed | {(result.get("slot_02") or {}).get("n_completed_valid")} |
| Fabricated judgments | **false** |
| Human validation claimed | **false** |

## Slot 01

- Path: `{(result.get("slot_01") or {}).get("path")}`
- Missing case IDs ({len(miss.get("slot_01_missing_case_ids") or [])}): see JSON appendix below
- Incomplete case IDs ({len(miss.get("slot_01_incomplete_case_ids") or [])}): all expected cases currently incomplete/UNASSIGNED if n_completed=0

## Slot 02

- Path: `{(result.get("slot_02") or {}).get("path")}`
- Missing: {len(miss.get("slot_02_missing_case_ids") or [])}
- Incomplete: {len(miss.get("slot_02_incomplete_case_ids") or [])}

## Incomplete / missing inventory

```json
{json.dumps(miss, indent=2)}
```

## Slot validation details

```json
{json.dumps({"slot_01": result.get("slot_01"), "slot_02": result.get("slot_02")}, indent=2, default=str)}
```

## Next step

Assign real independent reviewers, fill `responses.jsonl` with `completed=true`,
non-null `judgment`, and non-empty `reviewer_rationale` for every case_id in the
blinded package, then re-run Phase 8.9H-R.
""",
        encoding="utf-8",
    )

    blocked_note = (
        "Blocked: reviewer submissions incomplete. "
        "This deliverable is intentionally empty of computed agreement/metrics."
    )
    (REPORT_DIR / "INTER_RATER_AGREEMENT_REPORT.md").write_text(
        f"""# INTER_RATER_AGREEMENT_REPORT — Phase 8.9H-R

## Status

**NOT_COMPUTED**

{blocked_note}

Cohen's κ and raw agreement require paired completed reviews. None available.
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "DISAGREEMENT_ANALYSIS.md").write_text(
        f"""# DISAGREEMENT_ANALYSIS — Phase 8.9H-R

## Status

**NOT_COMPUTED**

{blocked_note}
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "ADJUDICATION_QUEUE.json").write_text(
        json.dumps(
            {
                "status": "NOT_CREATED_SUBMISSIONS_INCOMPLETE",
                "n": 0,
                "items": [],
                "note": blocked_note,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "HUMAN_VALIDATED_METRICS.json").write_text(
        json.dumps(
            {
                "status": "NOT_COMPUTED",
                "human_validation_claimed": False,
                "n": 0,
                "note": blocked_note,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "PHASE_8_9H_REVIEW_COMPLETION_REPORT.md").write_text(
        f"""# PHASE_8_9H_REVIEW_COMPLETION_REPORT — Phase 8.9H-R

## Outcome

**BLOCKED** — independent reviewer submissions are missing or incomplete.

| Constraint | Observed |
|------------|----------|
| Fabricated judgments | false |
| Original 8.9G/8.9H source modified | false |
| Human validation claimed | **false** |
| Integration performed | false |

## Counts

- Expected cases: {result.get("n_expected_cases")}
- Slot 01 completed valid: {(result.get("slot_01") or {}).get("n_completed_valid")}
- Slot 02 completed valid: {(result.get("slot_02") or {}).get("n_completed_valid")}

## Missing / incomplete

Slot 01 incomplete/missing n: **{miss.get("slot_01_missing_or_incomplete_n")}**  
Slot 02 incomplete/missing n: **{miss.get("slot_02_missing_or_incomplete_n")}**

Full case lists: see `REVIEWER_VALIDATION_REPORT.md`.

## Deliverables

- `REVIEWER_VALIDATION_REPORT.md` — primary stop report
- Other listed deliverables written as **NOT_COMPUTED** stubs (no silent fill)

Generated: `{result.get("generated_at")}`
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "VALIDATION_RESULT.json").write_text(
        json.dumps(result, indent=2, default=str), encoding="utf-8"
    )


def _write_integrated(
    result: dict[str, Any],
    adjudication_queue: list[dict[str, Any]],
    disagreements: list[dict[str, Any]],
) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    agr = result["agreement"]
    (REPORT_DIR / "REVIEWER_VALIDATION_REPORT.md").write_text(
        f"""# REVIEWER_VALIDATION_REPORT — Phase 8.9H-R

## Status

**PASSED** — both slots complete and schema-valid.

| Field | Value |
|-------|-------|
| Expected cases | {result["n_expected_cases"]} |
| Slot 01 completed | {result["slot_01"]["n_completed_valid"]} |
| Slot 02 completed | {result["slot_02"]["n_completed_valid"]} |
| Fabricated judgments | false |

Reviewer decision files were not modified (immutable provenance).
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "INTER_RATER_AGREEMENT_REPORT.md").write_text(
        f"""# INTER_RATER_AGREEMENT_REPORT — Phase 8.9H-R

## Status

**{agr["status"]}**

| Metric | Value |
|--------|-------|
| N paired | {agr["n_paired_completed"]} |
| Raw agreement | `{agr["raw_agreement"]}` |
| Cohen's κ | {agr["cohen_kappa"]} |

## Category-level agreement (keyed by slot_01 judgment)

```json
{json.dumps(agr.get("category_agreement_by_judgment_01") or {}, indent=2)}
```

## Marginals

```json
{json.dumps({"slot_01": agr.get("judgment_marginal_01"), "slot_02": agr.get("judgment_marginal_02")}, indent=2)}
```
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "DISAGREEMENT_ANALYSIS.md").write_text(
        f"""# DISAGREEMENT_ANALYSIS — Phase 8.9H-R

N disagreements: **{len(disagreements)}** (not silently resolved).

```json
{json.dumps(disagreements, indent=2)}
```
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "ADJUDICATION_QUEUE.json").write_text(
        json.dumps(
            {
                "status": "PENDING_ADJUDICATION",
                "n": len(adjudication_queue),
                "items": adjudication_queue,
                "note": "Separate from reviewer files; do not backfill into slots.",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "HUMAN_VALIDATED_METRICS.json").write_text(
        json.dumps(result["human_validated_metrics"], indent=2), encoding="utf-8"
    )
    hm = result["human_validated_metrics"]
    (REPORT_DIR / "PHASE_8_9H_REVIEW_COMPLETION_REPORT.md").write_text(
        f"""# PHASE_8_9H_REVIEW_COMPLETION_REPORT — Phase 8.9H-R

## Outcome

**INTEGRATED**

| Item | Value |
|------|-------|
| Raw agreement | `{agr["raw_agreement"]}` |
| Cohen's κ | {agr["cohen_kappa"]} |
| Consensus human cases | {result["human_validation_scope"]["n_consensus_cases"]} |
| Unresolved disagreements | {result["human_validation_scope"]["n_disagreement_unresolved"]} |
| Method C vs human consensus | `{hm.get("method_c_agreement_with_human_consensus")}` |
| Human validation for unreviewed | **false** |
| Original reviewer decisions immutable | **true** |

## Integrity

- Author-intended labels kept separate
- Disagreements not silently resolved
- Adjudication queue: `{REPORT_DIR.as_posix()}/ADJUDICATION_QUEUE.json`
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "VALIDATION_RESULT.json").write_text(
        json.dumps(
            {k: v for k, v in result.items() if k != "human_validated_metrics"},
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )


def main() -> int:
    result = run(write=True)
    summary = {
        "phase": result.get("phase"),
        "status": result.get("status"),
        "both_slots_complete_and_valid": result.get("both_slots_complete_and_valid"),
        "human_validation_claimed": result.get("human_validation_claimed"),
        "integration_performed": result.get("integration_performed"),
        "missing_summary": result.get("missing_summary"),
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
    }
    print(json.dumps(summary, indent=2))
    return 0 if result.get("status") == "INTEGRATED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
