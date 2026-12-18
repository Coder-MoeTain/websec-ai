"""Phase 8.17 — Offline human-GT integrity re-audit.

No GPU, no LIVE scanners, no sealed writes.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/practical_validation/task_8_17_human_gt_integrity"


def _case(
    *,
    case_id: str,
    findings: list[dict],
    expect_withheld: bool,
    expect_tp: int | None = None,
    expect_fp: int | None = None,
    expect_fn: int | None = None,
    expect_precision: float | None = None,
) -> dict:
    from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
    from research.autonomous_assessment_v1.human_gt_metrics import build_human_gt_metrics_pack
    from research.autonomous_execution_v1.session import STORE as AUTO_STORE

    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    case_dir = OUT / "cases" / case_id
    rec = ASSESSMENT_STORE.create(
        objective=f"8.17 {case_id}",
        operator_id="auditor",
        mode="DRY_RUN",
        obs_root=case_dir / "obs",
    )
    for row in findings:
        rec.findings.append(
            AssessmentFinding(
                finding_id=row["finding_id"],
                assessment_id=rec.assessment_id,
                title=row["finding_id"],
                tool_id=row["tool_id"],
                verification_state=row["state"],
                observation_ids=[f"obs_{row['finding_id']}"],
                artifact_sha256s=["b" * 64],
                execution_ids=[f"aex_{row['finding_id']}"],
                is_simulation=True,
                independent_sources=1,
                confirmed=bool(row.get("confirmed")),
                human_review_id=row.get("review_id"),
                system_prediction=row.get("prediction", "POSITIVE"),
            )
        )
    pack = build_human_gt_metrics_pack(rec, out_dir=case_dir / "gt")
    m = pack["metrics"]
    checks = [
        {
            "id": "withheld",
            "pass": bool(m.get("withheld")) == expect_withheld,
            "got": m.get("withheld"),
            "expected": expect_withheld,
        },
        {
            "id": "keying_finding_id",
            "pass": pack.get("keying") == "finding_id",
        },
        {
            "id": "predictions_file",
            "pass": (case_dir / "gt" / "PRE_REVIEW_PREDICTIONS.jsonl").is_file(),
        },
        {
            "id": "human_labels_file",
            "pass": (case_dir / "gt" / "HUMAN_LABELS.jsonl").is_file(),
        },
    ]
    if expect_tp is not None:
        checks.append({"id": "tp", "pass": m.get("tp") == expect_tp, "got": m.get("tp")})
    if expect_fp is not None:
        checks.append({"id": "fp", "pass": m.get("fp") == expect_fp, "got": m.get("fp")})
    if expect_fn is not None:
        checks.append({"id": "fn", "pass": m.get("fn") == expect_fn, "got": m.get("fn")})
    if expect_precision is not None:
        checks.append(
            {
                "id": "precision",
                "pass": m.get("precision") == expect_precision,
                "got": m.get("precision"),
            }
        )
    if expect_withheld:
        checks.append(
            {
                "id": "wilson_absent_when_withheld",
                "pass": pack.get("wilson_precision_95") is None,
            }
        )
        checks.append(
            {
                "id": "precision_not_meaningful",
                "pass": pack.get("precision_meaningful") is False,
            }
        )
    else:
        wilson = pack.get("wilson_precision_95") or {}
        den = int(m.get("precision_denominator") or 0)
        checks.append(
            {
                "id": "wilson_uses_real_denominator",
                "pass": wilson.get("n") == den and den > 0,
                "got": wilson.get("n"),
                "expected": den,
            }
        )
    return {
        "case_id": case_id,
        "all_pass": all(c["pass"] for c in checks),
        "checks": checks,
        "metrics": m,
        "precision_meaningful": pack.get("precision_meaningful"),
        "n_human_gt_rows": pack.get("n_human_gt_rows"),
    }


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)
    OUT.mkdir(parents=True, exist_ok=True)

    from research.autonomous_assessment_v1.states import VerificationState as VS

    rows = []
    rows.append(
        _case(
            case_id="same_tool_multi",
            findings=[
                {
                    "finding_id": "find_1",
                    "tool_id": "echo_probe",
                    "state": VS.HUMAN_CONFIRMED.value,
                    "review_id": "hr1",
                    "confirmed": True,
                },
                {
                    "finding_id": "find_2",
                    "tool_id": "echo_probe",
                    "state": VS.HUMAN_REJECTED.value,
                    "review_id": "hr2",
                },
            ],
            expect_withheld=False,
            expect_tp=1,
            expect_fp=1,
            expect_fn=0,
            expect_precision=0.5,
        )
    )
    rows.append(
        _case(
            case_id="rejected_only_single",
            findings=[
                {
                    "finding_id": "find_r",
                    "tool_id": "nmap_scan",
                    "state": VS.HUMAN_REJECTED.value,
                    "review_id": "hr1",
                }
            ],
            expect_withheld=True,
        )
    )
    rows.append(
        _case(
            case_id="confirmed_only_single",
            findings=[
                {
                    "finding_id": "find_c",
                    "tool_id": "nmap_scan",
                    "state": VS.HUMAN_CONFIRMED.value,
                    "review_id": "hr1",
                    "confirmed": True,
                }
            ],
            expect_withheld=True,
        )
    )
    rows.append(
        _case(
            case_id="mixed_with_fn",
            findings=[
                {
                    "finding_id": "find_tp",
                    "tool_id": "zap_passive_or_active",
                    "state": VS.HUMAN_CONFIRMED.value,
                    "review_id": "hr1",
                    "confirmed": True,
                    "prediction": "POSITIVE",
                },
                {
                    "finding_id": "find_fp",
                    "tool_id": "zap_passive_or_active",
                    "state": VS.HUMAN_REJECTED.value,
                    "review_id": "hr2",
                    "prediction": "POSITIVE",
                },
                {
                    "finding_id": "find_fn",
                    "tool_id": "nuclei_scan",
                    "state": VS.HUMAN_CONFIRMED.value,
                    "review_id": "hr3",
                    "confirmed": True,
                    "prediction": "NEGATIVE",
                },
            ],
            expect_withheld=False,
            expect_tp=1,
            expect_fp=1,
            expect_fn=1,
            expect_precision=0.5,
        )
    )

    n_pass = sum(1 for r in rows if r["all_pass"])
    bundle = {
        "schema_version": "websec_phase8_17_human_gt_integrity_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "live_scanners_executed": False,
        "gpu_inference": False,
        "sealed_datasets_modified": False,
        "n_cases": len(rows),
        "n_pass": n_pass,
        "all_pass": n_pass == len(rows),
        "cases": rows,
        "integrity_rules": [
            "finding_key == finding_id (stable unique)",
            "PRE_REVIEW_PREDICTIONS.jsonl separate from HUMAN_LABELS.jsonl",
            "P/R/F1 withheld when human labels < 2",
            "Wilson CI uses real precision denominator only",
            "precision_meaningful requires non-withheld + precision_denominator > 0",
        ],
    }
    (OUT / "HUMAN_GT_INTEGRITY_AUDIT.json").write_text(
        json.dumps(bundle, indent=2, default=str), encoding="utf-8"
    )
    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.17 — Human GT Integrity Audit

| Metric | Value |
|--------|-------|
| Cases | {len(rows)} |
| Pass | {n_pass} |
| All pass | `{n_pass == len(rows)}` |
| LIVE | false |
| GPU | false |
| Sealed modified | false |

## Rules verified

1. Stable `finding_id` keys (same-tool multi findings not collapsed)
2. Pre-review predictions stored separately from human labels
3. Insufficient human labels → P/R/F1 withheld
4. `precision_meaningful` + Wilson CI use real denominators
""",
        encoding="utf-8",
    )
    print(json.dumps({"all_pass": bundle["all_pass"], "n_pass": n_pass, "n_cases": len(rows)}, indent=2))
    return 0 if bundle["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
