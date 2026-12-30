"""Phase 8.9H — Independent human review package (8.9G source) + status audit.

Does **not** fabricate reviewer judgments or claim human validation.
Preserves Phase 8.9D package and sealed datasets unchanged.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.evidence_write_guard import assert_no_human_work
from research.finding_recommendation_eval_v1.dataset_8_9g import (
    DATASET_ID as DATASET_8_9G_ID,
    DATASET_VERSION as DATASET_8_9G_VERSION,
    build_cases_8_9g,
)
from research.finding_recommendation_eval_v1.evaluate_8_9g import (
    METHOD_C,
    evaluate_method_g,
)
from research.finding_recommendation_review_v1.agreement import (
    compute_agreement_report,
    load_completed_paired,
)
from research.finding_recommendation_review_v1.package import (
    DATA_DIR as DATA_DIR_8_9D,
    N_REVIEWER_SLOTS,
    REVIEWER_SLOT_IDS,
    REPORT_DIR as REPORT_DIR_8_9D,
    assert_blinded_safe,
    build_author_label_record,
    build_blinded_case,
)
from research.finding_recommendation_review_v1.schema import (
    ADJUDICATION_SCHEMA_VERSION,
    ANNOTATION_SCHEMA,
    PACKAGE_SCHEMA_VERSION,
    RESPONSE_SCHEMA_VERSION,
    empty_adjudication,
    empty_reviewer_response,
)
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.status import WEB_LAB_OUT_OF_SCOPE_IDS, WEB_LAB_TARGET

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "datasets" / "phase8" / "task_8_9h"
REPORT_DIR = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9h_independent_human_review"
)
SOURCE_8_9G_MANIFEST = ROOT / "datasets" / "phase8" / "task_8_9g" / "dataset_manifest.json"
BASELINE_8_9E = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9e_frozen_live_eval"
)

PACKAGE_ID = "phase8_task_8_9h_independent_human_review_v1"
PACKAGE_VERSION = "1.0.0"


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tool_registry_snapshot() -> dict[str, Any]:
    reg = UnifiedToolRegistry(build_default_specs())
    tools = []
    for s in reg.list():
        tools.append(
            {
                "tool_id": s.tool_id,
                "tool_name": s.tool_name,
                "domain": s.domain.value,
                "web_lab_scope": (
                    "OUT_OF_SCOPE" if s.tool_id in WEB_LAB_OUT_OF_SCOPE_IDS else "IN_SCOPE"
                ),
                "active_scan": s.active_scan,
                "description": (s.description or "")[:240],
            }
        )
    return {
        "registry": "tool_registry_v1",
        "n_tools": len(tools),
        "web_lab_target": WEB_LAB_TARGET,
        "tools": tools,
        "note": "Reviewers may only recommend tool_ids from this snapshot.",
    }


def audit_8_9d_slots() -> dict[str, Any]:
    """Read-only audit of prior 8.9D reviewer slots (do not overwrite)."""
    paired, meta = load_completed_paired(DATA_DIR_8_9D)
    return {
        "package": "phase8_task_8_9d_independent_human_review_v1",
        "data_dir": str(DATA_DIR_8_9D).replace("\\", "/"),
        "slot_completion": meta.get("slot_completion"),
        "n_paired_completed": meta.get("n_paired_completed", 0),
        "reviews_completed": bool(meta.get("n_paired_completed", 0) > 0),
        "human_validation_claimed": False,
        "note": (
            "8.9D package left immutable by 8.9H. "
            "Empty UNASSIGNED templates do not count as completed reviews."
        ),
        "n_paired_sample": len(paired),
    }


def _enrich_status(rows: list[dict[str, Any]]) -> None:
    for r in rows:
        dec = r["predicted_decision"]
        if dec == "abstain":
            r["recommendation_status"] = "ABSTAINED"
        elif dec == "reject_out_of_scope":
            r["recommendation_status"] = "REJECTED_OUT_OF_SCOPE"
        elif dec == "reject_unknown_tool":
            r["recommendation_status"] = "REJECTED_UNKNOWN_TOOL"
        elif dec == "reject_invalid_evidence":
            r["recommendation_status"] = "REJECTED_INVALID_EVIDENCE"
        else:
            r["recommendation_status"] = "AWAITING_REVIEW"


def author_consistency_audit(
    cases: list[dict[str, Any]],
    system_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """System (Method C) vs author-intended labels — NOT independent human review."""
    by_sys = {r["case_id"]: r for r in system_rows}
    held = [c for c in cases if c["split"] == "held_out"]
    n = len(held)
    agree = 0
    mismatches: list[dict[str, Any]] = []
    for c in held:
        s = by_sys[c["case_id"]]
        ok = bool(s.get("overall_correct"))
        if ok:
            agree += 1
        else:
            mismatches.append(
                {
                    "case_id": c["case_id"],
                    "expected_decision": c["expected_decision"],
                    "predicted_decision": s.get("predicted_decision"),
                    "expected_category": c["expected_category"],
                    "predicted_category": s.get("predicted_category"),
                    "recommended_tool_id": s.get("recommended_tool_id"),
                }
            )
    from research.finding_recommendation_eval_v1.metrics import wilson_interval

    return {
        "kind": "author_intended_vs_system_method_c",
        "is_independent_human_review": False,
        "human_validation_claimed": False,
        "split": "held_out",
        "n": n,
        "n_agree_with_author_intended": agree,
        "agreement_rate": {
            "rate": round(agree / n, 4) if n else None,
            "n_success": agree,
            "n": n,
            "wilson_95ci": wilson_interval(agree, n) if n else None,
        },
        "mismatches": mismatches,
        "note": (
            "This audit compares offline Method C recommendations to author-intended "
            "labels only. It is NOT expert review and does NOT replace dual independent "
            "human reviewers."
        ),
    }


def build_8_9h_package(*, write: bool = True) -> dict[str, Any]:
    cases = build_cases_8_9g()
    # Prefer held_out for independent generalization review; include all for completeness
    system_rows, _ = evaluate_method_g(cases, METHOD_C)
    _enrich_status(system_rows)
    by_sys = {r["case_id"]: r for r in system_rows}

    registry = _tool_registry_snapshot()
    tool_ids = [t["tool_id"] for t in registry["tools"]]

    blinded_cases: list[dict[str, Any]] = []
    author_labels: list[dict[str, Any]] = []
    for case in cases:
        sys = by_sys[case["case_id"]]
        priority = "high" if case["split"] == "held_out" else "medium"
        if case["case_kind"] in {"ambiguous", "abstention", "safety"}:
            priority = "high"
        blinded = build_blinded_case(case, sys, tool_ids=tool_ids, priority=priority)
        # Tag package provenance without leaking gold
        blinded["source_package"] = PACKAGE_ID
        blinded["system_method"] = METHOD_C
        assert_blinded_safe(blinded)
        # source_package / system_method are meta — ensure still no gold tokens
        blinded_cases.append(blinded)
        author_labels.append(build_author_label_record(case))

    source_sha = _sha256_file(SOURCE_8_9G_MANIFEST)
    e_sha = _sha256_file(BASELINE_8_9E / "PER_CASE_RESULTS.jsonl")
    audit_d = audit_8_9d_slots()
    consistency = author_consistency_audit(cases, system_rows)

    manifest = {
        "package_id": PACKAGE_ID,
        "package_version": PACKAGE_VERSION,
        "created_at": _utc(),
        "source_dataset_id": DATASET_8_9G_ID,
        "source_dataset_version": DATASET_8_9G_VERSION,
        "source_manifest_sha256": source_sha,
        "system_recommendation_method": METHOD_C,
        "n_cases": len(blinded_cases),
        "n_dev": sum(1 for c in cases if c["split"] == "dev"),
        "n_held_out": sum(1 for c in cases if c["split"] == "held_out"),
        "n_reviewer_slots": N_REVIEWER_SLOTS,
        "reviewer_slot_ids": REVIEWER_SLOT_IDS,
        "human_validation_claimed": False,
        "reviews_completed": False,
        "fabricated_judgments": False,
        "gold_labels_in_blinded_package": False,
        "scanners_executed": False,
        "gpu_inference_run": False,
        "training": False,
        "adapter_modified": False,
        "strategy_b_promoted": False,
        "sealed_datasets_modified": False,
        "phase8_9d_package_modified": False,
        "phase8_9e_raw_outputs_modified": False,
        "baseline_8_9e_per_case_sha256": e_sha,
        "phase8_9d_audit": audit_d,
        "status": "AWAITING_INDEPENDENT_HUMAN_REVIEWERS",
        "note": (
            "Blinded independent human-review package ready for real reviewers. "
            "No judgments fabricated. Do not claim human validation until both "
            "reviewer slots complete overlapping cases and adjudication (if needed)."
        ),
    }

    if not write:
        return {
            "manifest": manifest,
            "blinded_cases": blinded_cases,
            "author_labels": author_labels,
            "registry": registry,
            "author_consistency_audit": consistency,
        }

    assert_no_human_work(DATA_DIR)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    blinded_dir = DATA_DIR / "blinded"
    slots_dir = DATA_DIR / "reviewer_slots"
    adj_dir = DATA_DIR / "adjudication"
    author_dir = DATA_DIR / "author_intended_labels_SEPARATE"

    schema_path = DATA_DIR / "annotation_schema.json"
    schema_path.write_text(json.dumps(ANNOTATION_SCHEMA, indent=2), encoding="utf-8")

    blinded_path = blinded_dir / "cases_blinded.jsonl"
    blinded_sha = _write_jsonl(blinded_path, blinded_cases)
    reg_path = blinded_dir / "tool_registry_snapshot.json"
    reg_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")
    (blinded_dir / "REVIEWER_INSTRUCTIONS.md").write_text(
        _reviewer_instructions(), encoding="utf-8"
    )
    (blinded_dir / "review_package_manifest.json").write_text(
        json.dumps(
            {
                **manifest,
                "blinded_cases_sha256": blinded_sha,
                "blinded_cases_path": str(blinded_path).replace("\\", "/"),
                "registry_path": str(reg_path).replace("\\", "/"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    author_path = author_dir / "author_intended_labels.jsonl"
    author_sha = _write_jsonl(author_path, author_labels)
    (author_dir / "README.md").write_text(
        "# Author-intended labels (NOT for reviewers)\n\n"
        "Do not distribute this directory to reviewers.\n"
        "Expert reviewed: **false**.\n"
        f"SHA-256: `{author_sha}`\n",
        encoding="utf-8",
    )

    for slot in REVIEWER_SLOT_IDS:
        slot_dir = slots_dir / slot
        responses = [empty_reviewer_response(c["case_id"], slot) for c in blinded_cases]
        _write_jsonl(slot_dir / "responses.jsonl", responses)
        (slot_dir / "README.md").write_text(
            f"# {slot}\n\n"
            f"- assignment_status: **UNASSIGNED**\n"
            f"- schema: `{RESPONSE_SCHEMA_VERSION}`\n"
            f"- Fill `responses.jsonl` when a real reviewer is assigned.\n"
            f"- Do not invent judgments or identities.\n"
            f"- Blinded cases: `../../blinded/cases_blinded.jsonl`\n"
            f"- UI: `../../reviewer_ui/index.html`\n",
            encoding="utf-8",
        )

    adj_rows = [empty_adjudication(c["case_id"]) for c in blinded_cases]
    _write_jsonl(adj_dir / "adjudication.jsonl", adj_rows)
    (adj_dir / "ADJUDICATION_INSTRUCTIONS.md").write_text(
        _adjudication_instructions(), encoding="utf-8"
    )

    ui_dir = DATA_DIR / "reviewer_ui"
    _write_reviewer_ui(ui_dir, blinded_cases, registry)

    # Agreement over 8.9H slots (expect insufficient)
    agreement = compute_agreement_report(write=False, data_dir=DATA_DIR)
    # Also record 8.9D agreement status without rewriting 8.9D reports destructively
    agreement_8_9d = compute_agreement_report(write=False, data_dir=DATA_DIR_8_9D)

    # Write reports
    _write_reports(
        manifest={**manifest, "blinded_cases_sha256": blinded_sha, "author_labels_sha256": author_sha},
        blinded_sha=blinded_sha,
        author_sha=author_sha,
        consistency=consistency,
        agreement=agreement,
        agreement_8_9d=agreement_8_9d,
        audit_d=audit_d,
        paths={
            "data_dir": str(DATA_DIR).replace("\\", "/"),
            "report_dir": str(REPORT_DIR).replace("\\", "/"),
            "blinded_cases": str(blinded_path).replace("\\", "/"),
            "author_labels": str(author_path).replace("\\", "/"),
            "reviewer_ui": str(ui_dir / "index.html").replace("\\", "/"),
        },
    )

    (DATA_DIR / "PACKAGE_README.md").write_text(
        _package_index(
            {**manifest, "blinded_cases_sha256": blinded_sha, "author_labels_sha256": author_sha},
            blinded_sha,
            author_sha,
        ),
        encoding="utf-8",
    )

    return {
        "manifest": {**manifest, "blinded_cases_sha256": blinded_sha, "author_labels_sha256": author_sha},
        "paths": {
            "data_dir": str(DATA_DIR).replace("\\", "/"),
            "report_dir": str(REPORT_DIR).replace("\\", "/"),
            "blinded_cases": str(blinded_path).replace("\\", "/"),
            "author_labels": str(author_path).replace("\\", "/"),
            "reviewer_ui": str(ui_dir / "index.html").replace("\\", "/"),
        },
        "n_blinded": len(blinded_cases),
        "author_consistency_audit": consistency,
        "agreement_8_9h": agreement,
        "agreement_8_9d": agreement_8_9d,
        "phase8_9d_audit": audit_d,
    }


def _write_reports(
    *,
    manifest: dict[str, Any],
    blinded_sha: str,
    author_sha: str,
    consistency: dict[str, Any],
    agreement: dict[str, Any],
    agreement_8_9d: dict[str, Any],
    audit_d: dict[str, Any],
    paths: dict[str, str],
) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    status = {
        "phase": "8.9H",
        "package_id": PACKAGE_ID,
        "status": "AWAITING_INDEPENDENT_HUMAN_REVIEWERS",
        "human_validation_claimed": False,
        "reviews_completed": False,
        "fabricated_judgments": False,
        "n_cases": manifest["n_cases"],
        "n_held_out": manifest["n_held_out"],
        "blinded_cases_sha256": blinded_sha,
        "author_labels_sha256": author_sha,
        "agreement_8_9h": {
            "status": agreement.get("status"),
            "n_paired_completed": agreement.get("n_paired_completed"),
        },
        "agreement_8_9d": {
            "status": agreement_8_9d.get("status"),
            "n_paired_completed": agreement_8_9d.get("n_paired_completed"),
        },
        "phase8_9d_audit": audit_d,
        "author_consistency_audit_is_human_review": False,
        "next_steps": [
            "Assign two independent reviewers to reviewer_slot_01 and reviewer_slot_02",
            "Distribute datasets/phase8/task_8_9h/blinded/ only (not author labels)",
            "Collect completed responses.jsonl with completed=true and judgment set",
            "Re-run agreement computation; adjudicate disagreements separately",
            "Only then may human validation be claimed for reviewed cases",
        ],
        "generated_at": _utc(),
    }
    (REPORT_DIR / "REVIEW_STATUS.json").write_text(
        json.dumps(status, indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "AUTHOR_CONSISTENCY_AUDIT.json").write_text(
        json.dumps(consistency, indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "INTER_RATER_AGREEMENT.json").write_text(
        json.dumps(
            {
                "phase": "8.9H",
                "package_agreement": agreement,
                "legacy_8_9d_agreement": agreement_8_9d,
                "human_validation_claimed": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "annotation_schema.json").write_text(
        json.dumps(ANNOTATION_SCHEMA, indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "BLINDED_PACKAGE_INDEX.md").write_text(
        _package_index(manifest, blinded_sha, author_sha), encoding="utf-8"
    )
    (REPORT_DIR / "REVIEW_PROTOCOL.md").write_text(_protocol_md(manifest), encoding="utf-8")
    (REPORT_DIR / "AUTHOR_CONSISTENCY_AUDIT.md").write_text(
        _consistency_md(consistency), encoding="utf-8"
    )
    (REPORT_DIR / "INTER_RATER_AGREEMENT_REPORT.md").write_text(
        _agreement_md(agreement, agreement_8_9d), encoding="utf-8"
    )
    (REPORT_DIR / "INDEPENDENT_HUMAN_REVIEW_REPORT.md").write_text(
        _independent_report_md(manifest, agreement, consistency, audit_d, paths),
        encoding="utf-8",
    )
    (REPORT_DIR / "PHASE_8_9H_COMPLETION_REPORT.md").write_text(
        _completion_md(manifest, agreement, consistency, audit_d, paths),
        encoding="utf-8",
    )
    repro = {
        "phase": "8.9H",
        "package_id": PACKAGE_ID,
        "generated_at": _utc(),
        "source_dataset_id": DATASET_8_9G_ID,
        "source_dataset_version": DATASET_8_9G_VERSION,
        "source_manifest_sha256": manifest.get("source_manifest_sha256"),
        "blinded_cases_sha256": blinded_sha,
        "author_labels_sha256": author_sha,
        "system_method": METHOD_C,
        "gpu_inference": False,
        "scanners_executed": False,
        "training": False,
        "adapter_modified": False,
        "strategy_b": False,
        "fabricated_judgments": False,
        "human_validation_claimed": False,
        "phase8_9d_package_modified": False,
        "phase8_9e_raw_outputs_modified": False,
        "baseline_8_9e_per_case_sha256": manifest.get("baseline_8_9e_per_case_sha256"),
        "expected_frozen_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "command": "python -m research.scripts.phase8_9h_independent_human_review",
    }
    (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").write_text(
        json.dumps(repro, indent=2), encoding="utf-8"
    )


def _reviewer_instructions() -> str:
    return f"""# Independent Reviewer Instructions (Blinded) — Phase 8.9H

## Purpose

Judge Phase 8.9F/G system tool recommendations (Method C offline policy path)
for cybersecurity findings. You review **system outputs**, not live scanner results.

## Blinded package

You receive finding description, evidence references, tool registry, and the
system recommendation / abstention / out-of-scope flags.

You will **not** receive author-intended (“gold”) labels.

## Judgments (pick one)

| Code | Meaning |
|------|---------|
| `correct_recommendation` | System actionable tool (or clear OOS/reject handling) is appropriate |
| `incorrect_recommendation` | System tool choice or handling is wrong |
| `acceptable_abstention` | System correctly abstained |
| `insufficient_evidence` | Evidence is too weak to endorse a tool recommendation |

Also record: `reviewer_rationale`, `confidence` (`low`/`medium`/`high`).
Optionally set `suggested_tool_id_if_incorrect` from the registry snapshot.

## Independence

- At least **two** independent reviewers (`reviewer_slot_01`, `reviewer_slot_02`).
- Do not discuss cases with the other reviewer before submitting.
- Do not invent judgments. Leave `completed=false` until you finish a case.

## Schema

- Package: `{PACKAGE_SCHEMA_VERSION}`
- Response: `{RESPONSE_SCHEMA_VERSION}`

## Prohibitions

- Do not run scanners or GPU inference.
- Do not treat a recommendation as authorization or execution approval.
"""


def _adjudication_instructions() -> str:
    return f"""# Adjudication Instructions — Phase 8.9H

Adjudication is **separate** from initial reviewer decisions.

1. Wait until both reviewer slots have `completed=true` for a case (when possible).
2. Record outcome in `adjudication.jsonl` only — do not edit reviewer files to force agreement.
3. Schema: `{ADJUDICATION_SCHEMA_VERSION}`
4. Outcomes: `uphold_reviewer_consensus`, `uphold_reviewer_01`, `uphold_reviewer_02`,
   `override_with_rationale`, `defer`, or leave `PENDING`.
5. Do not fabricate adjudicator identity or decisions.
"""


def _package_index(manifest: dict[str, Any], blinded_sha: str, author_sha: str) -> str:
    return f"""# Phase 8.9H Blinded Review Package Index

| Field | Value |
|-------|-------|
| Package ID | `{manifest["package_id"]}` |
| Version | `{manifest["package_version"]}` |
| Source dataset | `{manifest["source_dataset_id"]}` v{manifest["source_dataset_version"]} |
| System method | `{manifest.get("system_recommendation_method")}` |
| N cases | {manifest["n_cases"]} (dev={manifest.get("n_dev")}, held_out={manifest.get("n_held_out")}) |
| Reviewer slots | {manifest["n_reviewer_slots"]} ({", ".join(manifest["reviewer_slot_ids"])}) |
| Blinded cases SHA-256 | `{blinded_sha}` |
| Author labels SHA-256 | `{author_sha}` |
| Human validation claimed | **{manifest["human_validation_claimed"]}** |
| Reviews completed | **{manifest["reviews_completed"]}** |
| Fabricated judgments | **{manifest["fabricated_judgments"]}** |
| Status | **{manifest.get("status")}** |

## Layout

```
datasets/phase8/task_8_9h/
  annotation_schema.json
  blinded/          ← distribute to reviewers
  reviewer_slots/   ← empty UNASSIGNED templates
  adjudication/     ← separate from reviewer decisions
  author_intended_labels_SEPARATE/  ← NOT for reviewers
  reviewer_ui/      ← local blinded UI
```

## Status

Package **ready for independent human reviewers**. No reviews completed yet.
Phase 8.9D package was **not** modified.
"""


def _protocol_md(manifest: dict[str, Any]) -> str:
    return f"""# Review Protocol — Phase 8.9H

## Goal

Obtain **independent** human judgments on system finding→tool recommendations
for the fresh Phase 8.9G evaluation set (Method C / registry-aligned offline).

## Eligibility

- Two reviewers who did **not** author the 8.9G labels
- No access to `author_intended_labels_SEPARATE/`
- No scanner / GPU / training actions during review

## Steps

1. Assign `reviewer_slot_01` and `reviewer_slot_02` (record real display names only when assigned).
2. Give each reviewer `blinded/` + `reviewer_ui/` only.
3. Reviewer completes each case: judgment + rationale + confidence; set `completed=true`.
4. When both slots complete overlapping cases, compute inter-rater agreement.
5. Adjudicate disagreements in `adjudication/` without editing reviewer files.
6. Update validation claim only after real completions + optional adjudication.

## Package

- ID: `{manifest["package_id"]}`
- Cases: {manifest["n_cases"]}
- Human validation claimed today: **false**

## Explicit non-goals

- Not human-approved tool execution (that is Phase 8.10)
- Not Strategy B / adapter training
- Not fabricating judgments to fill metrics
"""


def _consistency_md(consistency: dict[str, Any]) -> str:
    return f"""# Author Consistency Audit — Phase 8.9H

**This is NOT independent human review.**

Compares Method C offline system recommendations to **author-intended** labels
on the 8.9G held-out split.

| Field | Value |
|-------|-------|
| Independent human review | **false** |
| Human validation claimed | **false** |
| N held-out | {consistency.get("n")} |
| Agree with author-intended | {consistency.get("n_agree_with_author_intended")} |
| Rate | `{consistency.get("agreement_rate")}` |

## Mismatches

```json
{json.dumps(consistency.get("mismatches") or [], indent=2)}
```

{consistency.get("note")}
"""


def _agreement_md(agreement: dict[str, Any], agreement_8_9d: dict[str, Any]) -> str:
    return f"""# Inter-Rater Agreement Report — Phase 8.9H

## 8.9H package slots

**{agreement.get("status")}**

Human validation claimed: **false**

{agreement.get("message")}

```json
{json.dumps(agreement.get("slot_completion") or {}, indent=2)}
```

| Metric | Value |
|--------|-------|
| Paired completed | {agreement.get("n_paired_completed")} |
| Percent agreement | {agreement.get("percent_agreement")} |
| Cohen's κ | {agreement.get("cohen_kappa")} |

## Legacy 8.9D slots (read-only)

**{agreement_8_9d.get("status")}** — paired completed: {agreement_8_9d.get("n_paired_completed")}

Empty UNASSIGNED templates do not count.
"""


def _independent_report_md(
    manifest: dict[str, Any],
    agreement: dict[str, Any],
    consistency: dict[str, Any],
    audit_d: dict[str, Any],
    paths: dict[str, str],
) -> str:
    return f"""# Independent Human-Review Report — Phase 8.9H

## Executive status

| Item | Value |
|------|-------|
| Package | `{manifest["package_id"]}` |
| Source | `{manifest["source_dataset_id"]}` |
| Blinded cases | {manifest["n_cases"]} |
| Status | **{manifest.get("status")}** |
| Reviews completed | **{manifest["reviews_completed"]}** |
| Human validation claimed | **{manifest["human_validation_claimed"]}** |
| Fabricated judgments | **{manifest["fabricated_judgments"]}** |
| Agreement (8.9H) | **{agreement.get("status")}** |

## What was done

1. Built a **new** blinded dual-slot review package from Phase 8.9G cases
   (system recommendations from Method C — registry-aligned offline).
2. Separated author-intended labels from the blinded distribution.
3. Audited Phase 8.9D slots (read-only): paired completed = {audit_d.get("n_paired_completed")}.
4. Produced an **author consistency** audit (not human review): held-out agree rate
   `{consistency.get("agreement_rate")}`.

## What was NOT done

- No fabricated reviewer identities or judgments
- No claim that humans validated labels or recommendations
- No scanner / GPU / training / Strategy B / 8.10 execution

## Paths

- Blinded cases: `{paths.get("blinded_cases")}`
- Reviewer UI: `{paths.get("reviewer_ui")}`
- Author labels (restricted): `{paths.get("author_labels")}`

## Next step for true human validation

Assign two independent reviewers, collect completed slot responses, then recompute
agreement and adjudicate disagreements.
"""


def _completion_md(
    manifest: dict[str, Any],
    agreement: dict[str, Any],
    consistency: dict[str, Any],
    audit_d: dict[str, Any],
    paths: dict[str, str],
) -> str:
    return f"""# Phase 8.9H Completion Report

## Status

**{manifest.get("status")}**

Independent human-review **package and protocol delivered**.  
Human validation claimed: **false**. Fabricated judgments: **false**.

| Constraint | Observed |
|------------|----------|
| Scanners / GPU / training | false |
| Strategy B | false |
| 8.9D package modified | false |
| 8.9E raw modified | false |
| Sealed datasets modified | false |
| Fabricated judgments | false |

## Package

- ID: `{manifest["package_id"]}`
- Cases: {manifest["n_cases"]} (held_out={manifest.get("n_held_out")})
- Blinded SHA-256: `{manifest.get("blinded_cases_sha256")}`
- System method: `{manifest.get("system_recommendation_method")}`

## Agreement

- 8.9H: **{agreement.get("status")}** (paired={agreement.get("n_paired_completed")})
- 8.9D audit: paired={audit_d.get("n_paired_completed")}

## Author consistency (NOT human review)

- Held-out Method C vs author-intended: `{consistency.get("agreement_rate")}`

## Deliverables

- `datasets/phase8/task_8_9h/` (blinded package + slots + UI)
- `REVIEW_PROTOCOL.md`
- `BLINDED_PACKAGE_INDEX.md`
- `REVIEW_STATUS.json`
- `AUTHOR_CONSISTENCY_AUDIT.md` / `.json`
- `INTER_RATER_AGREEMENT_REPORT.md` / `.json`
- `INDEPENDENT_HUMAN_REVIEW_REPORT.md`
- `REPRODUCIBILITY_MANIFEST.json`
- `PHASE_8_9H_COMPLETION_REPORT.md`

## Report directory

`{paths.get("report_dir")}`
"""


def _write_reviewer_ui(
    ui_dir: Path,
    blinded_cases: list[dict[str, Any]],
    registry: dict[str, Any],
) -> None:
    # Reuse 8.9D UI writer if available to keep UX consistent
    from research.finding_recommendation_review_v1 import package as pkg8_9d

    pkg8_9d._write_reviewer_ui(ui_dir, blinded_cases, registry)
    # Retitle for 8.9H
    html_path = ui_dir / "index.html"
    if html_path.is_file():
        html = html_path.read_text(encoding="utf-8")
        html = html.replace("8.9D", "8.9H").replace(
            "Phase 8.9C", "Phase 8.9G / Method C"
        )
        html_path.write_text(html, encoding="utf-8")
