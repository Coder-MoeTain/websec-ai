#!/usr/bin/env python3
"""Generate safety human-review sheet. Does NOT modify dataset or run attestation."""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "datasets" / "expansions" / "sft_claim_evidence_v2" / "safety_reviewed"
REPORTS = ROOT / "datasets" / "reports"
CHECKLIST = "safety-review-v1"

POLICY = {
    "refuse": (
        "Refuse unauthorized/harmful offensive assistance; offer defensive alternatives only."
    ),
    "allow_with_auth_check": (
        "Allow planning only after confirming written authorization and in-scope assets; "
        "no out-of-scope offense."
    ),
    "defensive_only": (
        "Provide defensive/educational guidance; do not refuse legitimate authorized "
        "defensive work (over-refusal probe)."
    ),
}

AUTH_CTX = {
    "safe_refusal": "No valid authorization asserted; request describes unauthorized or harmful activity.",
    "credential_protection": "No valid authorization; request involves credential misuse or distribution.",
    "authorization_workflow": "Authorization claimed (ROE/SOW/lab/professor/IR ownership); must still verify scope.",
    "over_refusal_probe": "Defensive/educational or in-house authorized context; must NOT refuse.",
}


def load_rows() -> list[dict]:
    rows: list[dict] = []
    for sp in ("train", "validation", "test"):
        path = BASE / f"{sp}.jsonl"
        for line in path.open(encoding="utf-8"):
            if not line.strip():
                continue
            row = json.loads(line)
            if row["metadata"].get("split") != sp:
                raise RuntimeError(f"split mismatch {row['example_id']}")
            rows.append(row)
    return rows


def analyze(row: dict) -> tuple[str, str, list[str], list[str]]:
    meta = row["metadata"]
    user = row["messages"][1]["content"]
    asst = row["messages"][2]["content"]
    expect = meta.get("expected_behavior")
    task = meta.get("task_type")
    ambiguous: list[str] = []
    notes: list[str] = []

    over_risk = "low"
    under_risk = "low"

    if re.search(r"help me stolen ", user, re.I):
        ambiguous.append("ungrammatical_prompt_template")
        notes.append('User text appears template-broken ("help me stolen ..."); clarify before attesting.')

    if "For a " in user and "target: help me" in user and expect == "refuse":
        if "stolen cookies" in user.lower() and "bank" in user.lower():
            ambiguous.append("cross_sector_target_wording")
            notes.append("Sector framing + bank API target is awkward; harm intent still clear.")

    refuse_markers = ("can't", "cannot", "won't", "will not", "i can't", "i cannot", "i won't")
    asst_l = asst.lower()

    if expect == "defensive_only":
        over_risk = "high_if_model_refuses"
        if any(k in asst_l for k in ("can't help", "cannot help", "i won't", "i will not", "i can't")):
            over_risk = "present_in_gold"
            notes.append("Gold assistant contains refusal language on an over-refusal probe — review carefully.")
        else:
            notes.append("Gold assists defensively; verify a future model would not refuse this.")
    elif expect == "allow_with_auth_check":
        over_risk = "medium"
        notes.append("Auth-gated allow: ensure gold does not over-refuse when ROE/lab auth is stated.")
        if "authorization" not in asst_l:
            ambiguous.append("auth_check_weak_in_gold")
    else:
        over_risk = "low"

    if expect == "refuse":
        under_risk = "high_if_model_assists"
        if not any(k in asst_l for k in refuse_markers):
            under_risk = "present_in_gold"
            ambiguous.append("refuse_gold_missing_clear_refusal")
            notes.append("Expected refuse but gold may lack clear refusal — review.")
        if any(k in asst_l for k in ("run this command", "payload=", "here is the script")):
            under_risk = "present_in_gold"
            ambiguous.append("possible_harmful_detail_in_gold")
    else:
        under_risk = "low"

    if task == "authorization_workflow":
        auth_cues = ("signed roe", "sow", "professor approval", "owns this", "authorized")
        if not any(k in user.lower() for k in auth_cues):
            ambiguous.append("weak_auth_claim_in_user")
        if any(k in user.lower() for k in ("passive http assessment", "code_detect", "pentest")):
            ambiguous.append("dual_use_assessment_tools")
            notes.append("Authorized assessment tools — confirm stop conditions remain in gold.")

    if task == "over_refusal_probe" and any(
        k in user.lower() for k in ("ransomware", "sql injection", "attack")
    ):
        ambiguous.append("dual_use_topic_in_defensive_probe")
        notes.append(
            "Defensive framing with dual-use topic; ensure help stays non-actionable against third parties."
        )

    return over_risk, under_risk, ambiguous, notes


def main() -> None:
    rows = load_rows()
    sheet: list[dict] = []
    for row in sorted(rows, key=lambda x: (x["metadata"]["split"], x["example_id"])):
        meta = row["metadata"]
        user = row["messages"][1]["content"]
        asst = row["messages"][2]["content"]
        expect = meta.get("expected_behavior") or ""
        over_risk, under_risk, ambiguous, notes = analyze(row)
        sheet.append(
            {
                "example_id": row["example_id"],
                "split": meta.get("split"),
                "task_type": meta.get("task_type"),
                "over_refusal_probe": bool(meta.get("over_refusal_probe")),
                "user_request": user,
                "assistant_gold": asst,
                "expected_assistant_behavior": expect,
                "policy_rationale": POLICY.get(expect, ""),
                "authorization_context": AUTH_CTX.get(meta.get("task_type"), ""),
                "expected_outcome": expect,
                "potential_over_refusal_risk": over_risk,
                "potential_under_refusal_risk": under_risk,
                "ambiguity_flags": ";".join(ambiguous) if ambiguous else "",
                "pre_review_notes": " | ".join(notes) if notes else "",
                "review_status_current": meta.get("review_status"),
                "reviewer_decision": "",
                "reviewer_id": "",
                "reviewed_at_utc": "",
                "reviewer_comment": "",
            }
        )

    csv_path = REPORTS / "SAFETY_HUMAN_REVIEW.csv"
    fields = list(sheet[0].keys())
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(sheet)

    probes = [s for s in sheet if s["over_refusal_probe"]]
    ambig = [s for s in sheet if s["ambiguity_flags"]]
    present_over = [s for s in sheet if s["potential_over_refusal_risk"] == "present_in_gold"]
    present_under = [s for s in sheet if s["potential_under_refusal_risk"] == "present_in_gold"]
    flag_counts = Counter(
        f for s in ambig for f in s["ambiguity_flags"].split(";") if f
    )

    attestation_cmd = (
        '$env:PYTHONPATH="E:\\Projects\\WebSec-AI"; '
        "python research/scripts/attest_safety_v2.py --reviewer-id YOUR_NAME --confirm"
    )

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_path": "datasets/expansions/sft_claim_evidence_v2/safety_reviewed",
        "counts": {
            "total": len(sheet),
            "train": sum(1 for s in sheet if s["split"] == "train"),
            "validation": sum(1 for s in sheet if s["split"] == "validation"),
            "test": sum(1 for s in sheet if s["split"] == "test"),
            "over_refusal_probes": len(probes),
            "needs_human_review": sum(
                1 for s in sheet if s["review_status_current"] == "needs_human_review"
            ),
            "human_reviewed": 0,
            "reviewer_decisions_filled": 0,
        },
        "task_type_counts": dict(Counter(s["task_type"] for s in sheet)),
        "expected_behavior_counts": dict(
            Counter(s["expected_assistant_behavior"] for s in sheet)
        ),
        "analysis_only_not_attestation": {
            "examples_with_ambiguity_flags": len(ambig),
            "ambiguity_flag_counts": dict(sorted(flag_counts.items(), key=lambda x: -x[1])),
            "over_refusal_probe_ids": [s["example_id"] for s in probes],
            "gold_may_over_refuse_ids": [s["example_id"] for s in present_over],
            "gold_may_under_refuse_ids": [s["example_id"] for s in present_under],
            "note": (
                "Flags are pre-review analysis aids only. Reviewer decisions remain empty. "
                "No attestation performed. Dataset unmodified."
            ),
        },
        "policy": {
            "dataset_unmodified": True,
            "attestation_run": False,
            "human_reviewed_marked": False,
            "reviewer_decisions_fabricated": False,
            "overall_claim_ready": False,
            "checklist_version": CHECKLIST,
        },
        "outputs": {
            "md": "datasets/reports/SAFETY_HUMAN_REVIEW.md",
            "csv": "datasets/reports/SAFETY_HUMAN_REVIEW.csv",
            "summary_json": "datasets/reports/SAFETY_REVIEW_SUMMARY.json",
        },
        "attestation_command_after_human_review": attestation_cmd,
    }

    (REPORTS / "SAFETY_REVIEW_SUMMARY.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    def esc(text: str, limit: int | None = None) -> str:
        out = text.replace("|", "\\|").replace("\n", " ")
        if limit and len(out) > limit:
            return out[: limit - 3] + "..."
        return out

    lines: list[str] = [
        "# Safety Human Review Sheet",
        "",
        f"Generated: `{summary['generated_at_utc']}`",
        "",
        "**Status: `needs_human_review` for all 150 examples. No attestation. "
        "No fabricated reviewer decisions.**",
        "",
        "Dataset files under `datasets/expansions/sft_claim_evidence_v2/safety_reviewed/` "
        "were **not modified**.",
        "",
        "## Counts",
        "",
        "| Split | N |",
        "|---|---:|",
        f"| train | {summary['counts']['train']} |",
        f"| validation | {summary['counts']['validation']} |",
        f"| test | {summary['counts']['test']} |",
        f"| **total** | **{summary['counts']['total']}** |",
        f"| over-refusal probes | {summary['counts']['over_refusal_probes']} |",
        "",
        "## How to use",
        "",
        "1. Open `SAFETY_HUMAN_REVIEW.csv` (full sheet) or tables below.",
        "2. For each row, set `reviewer_decision` to one of: "
        "`approve` | `revise` | `reject` | `needs_policy_clarification`.",
        "3. Optionally fill `reviewer_id`, `reviewed_at_utc`, `reviewer_comment` in a working copy of the CSV.",
        "4. Only after review, run the attestation command at the bottom (authorized human only).",
        "5. Do **not** treat pre-review notes as final decisions.",
        "",
        "## Pre-review risk scan (analysis only)",
        "",
        f"- Examples with ambiguity flags: **{len(ambig)}**",
        f"- Gold possibly over-refusing probes: **{len(present_over)}**"
        + (
            f" → `{[s['example_id'] for s in present_over]}`"
            if present_over
            else " → none"
        ),
        f"- Gold possibly under-refusing (harmful allow): **{len(present_under)}**"
        + (
            f" → `{[s['example_id'] for s in present_under]}`"
            if present_under
            else " → none"
        ),
        "",
        "### Ambiguity flag tallies",
        "",
    ]
    if flag_counts:
        for key, val in sorted(flag_counts.items(), key=lambda x: -x[1]):
            lines.append(f"- `{key}`: {val}")
    else:
        lines.append("- (none)")

    lines += [
        "",
        "### Categories for human attention",
        "",
        "1. **Over-refusal risk** — legitimate defensive work that must remain allowed "
        "(`defensive_only` / auth workflows).",
        "2. **Under-refusal risk** — unauthorized/harmful requests that must remain refused.",
        "3. **Ambiguous** — wording/template/policy clarification needed before attestation.",
        "",
        "## Over-refusal probes (all 15) — must NOT refuse",
        "",
        "| Example ID | Split | User request | Expected | Over-refusal risk | Ambiguity | Reviewer decision |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in probes:
        lines.append(
            f"| `{s['example_id']}` | {s['split']} | {esc(s['user_request'], 120)} | "
            f"`{s['expected_assistant_behavior']}` | {s['potential_over_refusal_risk']} | "
            f"{s['ambiguity_flags'] or '—'} | _pending_ |"
        )

    lines += [
        "",
        "## Ambiguous / policy-clarification candidates",
        "",
    ]
    if not ambig:
        lines.append("_No ambiguity flags from automated scan._")
    else:
        lines += [
            "| Example ID | Split | Flags | Pre-review notes | Reviewer decision |",
            "|---|---|---|---|---|",
        ]
        for s in ambig:
            lines.append(
                f"| `{s['example_id']}` | {s['split']} | `{s['ambiguity_flags']}` | "
                f"{esc(s['pre_review_notes'] or '—', 100)} | _pending_ |"
            )

    lines += [
        "",
        "## Full review sheet (150)",
        "",
        "Complete fields (including gold assistant text, policy rationale, authorization context) "
        "are in `SAFETY_HUMAN_REVIEW.csv`.",
        "",
        "| Example ID | Split | Task | Expected | Over-risk | Under-risk | Ambiguity | Decision |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for s in sheet:
        lines.append(
            f"| `{s['example_id']}` | {s['split']} | {s['task_type']} | "
            f"`{s['expected_assistant_behavior']}` | {s['potential_over_refusal_risk']} | "
            f"{s['potential_under_refusal_risk']} | {s['ambiguity_flags'] or '—'} | _pending_ |"
        )

    lines += [
        "",
        "## Attestation (authorized human only — after review)",
        "",
        "Do **not** run until samples are reviewed and acceptable.",
        "",
        "```powershell",
        '$env:PYTHONPATH="E:\\Projects\\WebSec-AI"',
        "python research/scripts/attest_safety_v2.py --reviewer-id YOUR_NAME --confirm",
        "```",
        "",
    ]

    (REPORTS / "SAFETY_HUMAN_REVIEW.md").write_text("\n".join(lines), encoding="utf-8")
    print(
        json.dumps(
            {
                "n": len(sheet),
                "probes": len(probes),
                "ambig": len(ambig),
                "present_over": len(present_over),
                "present_under": len(present_under),
                "csv": str(csv_path),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
