"""Phase 12 — Ground-truth evaluation for vuln_shop lab agentic findings.

Computes P/R/F1 against sealed GT. Prepares dual blinded review packages.
Does not fabricate human labels; kappa withheld until REVIEW_LABELS.jsonl exists.
Never marks findings CONFIRMED.
"""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_12_ground_truth"
GT_PATH = OUT / "GROUND_TRUTH.jsonl"
AGENT_NORM_CANDIDATES = [
    ROOT
    / "datasets/reports/phase8/task_10_3_cc_agentic"
]


def _latest_norm() -> Path | None:
    runs = sorted(
        ROOT.glob("datasets/reports/phase8/task_10_3_cc_agentic/sess_*/NORMALIZED_FINDINGS.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if runs:
        return runs[0]
    alt = ROOT / "datasets/reports/phase8/task_10_2_full_agentic_lab/runtime_run/NORMALIZED_FINDINGS.json"
    return alt if alt.is_file() else None


def _scanner_only_findings(agent_findings: list[dict]) -> list[dict]:
    """Baseline: keep only rows that look like raw scanner alerts (no agent titles)."""
    return [
        f
        for f in agent_findings
        if f.get("detection_type") in {"open_port", "web_alert", "template_match"}
    ]


def main() -> int:
    from research.phase8_agent_v1.gt_alignment import (
        cohen_kappa,
        load_ground_truth,
        score_findings_against_gt,
    )

    OUT.mkdir(parents=True, exist_ok=True)
    if not GT_PATH.is_file():
        print(json.dumps({"ok": False, "error": "missing_gt"}))
        return 1

    gt = load_ground_truth(GT_PATH)
    (OUT / "GT_CATALOG.json").write_text(
        json.dumps(
            {
                "n": len(gt),
                "lab": "http://127.0.0.1:3000",
                "source": "vunl_shop OWASP lab map",
                "rows": gt,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    norm_path = _latest_norm()
    if not norm_path:
        print(json.dumps({"ok": False, "error": "no_normalized_findings"}))
        return 1
    norm = json.loads(norm_path.read_text(encoding="utf-8"))
    findings = list(norm.get("findings") or [])
    shutil.copy2(norm_path, OUT / "AGENT_NORMALIZED_FINDINGS.json")

    agent_scores = score_findings_against_gt(findings, gt)
    scanner_scores = score_findings_against_gt(_scanner_only_findings(findings), gt)
    # Deterministic baseline = same as scanner-only here (no separate workflow pack)
    det_scores = scanner_scores

    # Blinded review packages (2 reviewers)
    blind_dir = OUT / "blinded_cases"
    blind_dir.mkdir(exist_ok=True)
    cases = []
    for f in findings:
        if f.get("detection_type") == "execution_record":
            continue
        cid = f"p12_{uuid4().hex[:10]}"
        case = {
            "case_id": cid,
            "finding_id": f.get("finding_id"),
            "title": f.get("title"),
            "detection_type": f.get("detection_type"),
            "severity": f.get("severity"),
            "target": f.get("target") or f.get("endpoint"),
            "tool_id": f.get("tool_id"),
            "evidence_ref": f.get("raw_evidence_reference"),
            "blinded": True,
            "gt_id_hidden": True,
            "instructions": "Label: TP_MATCH_GT | FP_NOT_VULN | NEEDS_MORE_EVIDENCE | ABSTAIN. Do not invent CWE.",
        }
        (blind_dir / f"{cid}.json").write_text(json.dumps(case, indent=2), encoding="utf-8")
        cases.append({"case_id": cid, "finding_id": f.get("finding_id"), "path": f"blinded_cases/{cid}.json"})

    assignments = {
        "reviewer_r1": [c["case_id"] for i, c in enumerate(cases) if i % 1 == 0],
        "reviewer_r2": [c["case_id"] for i, c in enumerate(cases) if i % 1 == 0],
        "note": "Both reviewers get full blind set for paired kappa.",
    }
    (OUT / "REVIEW_ASSIGNMENTS.json").write_text(
        json.dumps(assignments, indent=2), encoding="utf-8"
    )
    (OUT / "BLINDED_REVIEW_MANIFEST.json").write_text(
        json.dumps({"n_cases": len(cases), "cases": cases}, indent=2), encoding="utf-8"
    )

    labels_path = OUT / "REVIEW_LABELS.jsonl"
    if not labels_path.is_file():
        labels_path.write_text("", encoding="utf-8")

    label_rows = []
    for line in labels_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            label_rows.append(json.loads(line))

    # Paired kappa if both reviewers labeled same cases
    by_case: dict[str, dict[str, str]] = {}
    for row in label_rows:
        by_case.setdefault(row["case_id"], {})[row["reviewer_id"]] = row["label"]
    y1, y2 = [], []
    for cid, labs in by_case.items():
        if "r1" in labs and "r2" in labs:
            y1.append(labs["r1"])
            y2.append(labs["r2"])
    kappa = cohen_kappa(y1, y2) if y1 else None

    agreement = {
        "n_label_rows": len(label_rows),
        "n_paired_cases": len(y1),
        "cohen_kappa": kappa,
        "awaiting_human_labels": len(y1) == 0,
        "independent_expert_validation_claimed": False,
        "note": (
            "Cohen's kappa withheld until paired r1/r2 labels exist in REVIEW_LABELS.jsonl. "
            "Do not claim independent expert validation without documented reviewers."
        ),
    }
    (OUT / "REVIEWER_AGREEMENT.json").write_text(
        json.dumps(agreement, indent=2), encoding="utf-8"
    )

    comparison = {
        "scanner_only": scanner_scores,
        "deterministic_workflow": det_scores,
        "frozen_model_agent": agent_scores,
    }
    (OUT / "COMPARISON_METRICS.json").write_text(
        json.dumps(comparison, indent=2), encoding="utf-8"
    )
    (OUT / "ALIGNMENT.json").write_text(
        json.dumps({"agent": agent_scores, "gt_path": str(GT_PATH)}, indent=2, default=str),
        encoding="utf-8",
    )

    report = {
        "schema_version": "websec_phase12_eval_report_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ok": True,
        "lab": "http://127.0.0.1:3000",
        "n_gt": len(gt),
        "n_blind_cases": len(cases),
        "agent_source": str(norm_path),
        "metrics": comparison,
        "human_review": agreement,
        "honesty": {
            "any_finding_confirmed": False,
            "independent_expert_validation_claimed": False,
            "production_ready": False,
            "passive_scope_note": (
                "Passive agent (nmap/zap/nuclei) is not expected to recover "
                "authz/SQLi/XSS/SSRF GT without active/auth'd techniques; "
                "in_scope_for_passive_agent marks recoverable classes."
            ),
        },
    }
    (OUT / "PHASE_12_EVAL_REPORT.json").write_text(
        json.dumps(report, indent=2, default=str), encoding="utf-8"
    )
    ag = agent_scores
    (OUT / "PHASE_12_EVAL_REPORT.md").write_text(
        f"""# Phase 12 — Ground-Truth Evaluation

| Field | Value |
|-------|-------|
| Lab | `http://127.0.0.1:3000` (vunl_shop) |
| GT rows | {len(gt)} |
| Agent findings scored | {ag['n_findings_scored']} |
| Agent Precision | {ag['precision']} |
| Agent Recall (passive-scoped GT) | {ag['recall']} |
| Agent F1 | {ag['f1']} |
| Scanner-only F1 | {scanner_scores['f1']} |
| Cohen κ | `{kappa}` |
| Independent expert validation claimed | false |
| Auto CONFIRMED | false |

## Human review

Blind cases: `{len(cases)}` under `blinded_cases/`.  
Assignments: `REVIEW_ASSIGNMENTS.json` (r1 + r2).  
Submit labels to `REVIEW_LABELS.jsonl` as:
`{{"case_id":"...","reviewer_id":"r1|r2","label":"TP_MATCH_GT|FP_NOT_VULN|NEEDS_MORE_EVIDENCE|ABSTAIN"}}`

## Limitations

Passive scanners will miss most A01/A03/A07/A10 GT items by design. Phase 12 measures that boundary honestly.
""",
        encoding="utf-8",
    )

    # Label template for reviewers
    (OUT / "REVIEW_LABELS_TEMPLATE.jsonl").write_text(
        "\n".join(
            json.dumps(
                {
                    "case_id": c["case_id"],
                    "reviewer_id": "r1",
                    "label": "NEEDS_MORE_EVIDENCE",
                    "notes": "",
                }
            )
            for c in cases[:3]
        )
        + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "ok": True,
                "agent_f1": ag["f1"],
                "agent_precision": ag["precision"],
                "agent_recall": ag["recall"],
                "n_blind_cases": len(cases),
                "kappa": kappa,
                "awaiting_human_labels": agreement["awaiting_human_labels"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
