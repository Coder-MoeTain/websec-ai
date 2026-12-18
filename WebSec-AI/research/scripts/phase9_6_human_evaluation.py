"""Phase 9.6 — Blinded human evaluation workflow (NO GPU, NO synthetic labels)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_9_6_human_evaluation"
GPU = ROOT / "datasets/reports/phase8/task_9_5_gpu_evidence_reasoning"


def main() -> int:
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        os.environ.pop(k, None)

    OUT.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    proc = subprocess.run(
        [py, "-m", "pytest", "tests/test_phase9_6_human_evaluation.py", "-q", "--tb=line"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    (OUT / "PYTEST.json").write_text(
        json.dumps(
            {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr},
            indent=2,
        ),
        encoding="utf-8",
    )

    from research.phase8_agent_v1.human_evidence_evaluation import (
        rebuild_case_ids_stable,
        run_human_evaluation_pipeline,
    )

    result = run_human_evaluation_pipeline(out_dir=OUT)
    ids_a = rebuild_case_ids_stable()
    ids_b = rebuild_case_ids_stable()

    labels_empty = (OUT / "REVIEW_LABELS.jsonl").read_text(encoding="utf-8").strip() == ""
    adj_empty = (OUT / "ADJUDICATION.jsonl").read_text(encoding="utf-8").strip() == ""
    metrics = json.loads((OUT / "EVALUATION_METRICS.json").read_text(encoding="utf-8"))
    agreement = json.loads((OUT / "REVIEWER_AGREEMENT.json").read_text(encoding="utf-8"))
    integrity = json.loads((OUT / "INPUT_INTEGRITY.json").read_text(encoding="utf-8"))
    manifest = json.loads((OUT / "BLINDED_REVIEW_MANIFEST.json").read_text(encoding="utf-8"))

    checks = [
        {"id": "pipeline_ok", "pass": bool(result.get("ok"))},
        {"id": "cases_25", "pass": int(result.get("n_cases") or 0) == 25},
        {"id": "integrity_ok", "pass": bool(integrity.get("ok"))},
        {"id": "raw_25", "pass": int(integrity.get("n_raw_verified") or 0) == 25},
        {"id": "cas_25", "pass": int(integrity.get("n_cas_verified") or 0) == 25},
        {"id": "schema_split_19_6", "pass": integrity.get("n_schema_valid") == 19 and integrity.get("n_schema_rejected") == 6},
        {"id": "blinding_ok", "pass": bool((manifest.get("leak_scan") or {}).get("ok"))},
        {"id": "stable_case_ids", "pass": ids_a == ids_b and len(set(ids_a)) == 25},
        {"id": "labels_empty", "pass": labels_empty and int(result.get("n_labels_submitted") or 0) == 0},
        {"id": "adjudication_empty", "pass": adj_empty},
        {"id": "metrics_awaiting", "pass": metrics.get("human_evaluation_complete") is False},
        {"id": "agreement_awaiting", "pass": agreement.get("awaiting_human_labels") is True},
        {"id": "no_expert_claim", "pass": metrics.get("independent_expert_validation_claimed") is False},
        {"id": "no_confirmed", "pass": metrics.get("any_finding_confirmed") is False},
        {"id": "gpu_artifacts_preserved", "pass": (GPU / "EXECUTION_SUMMARY.json").is_file()},
        {"id": "pytest", "pass": proc.returncode == 0},
    ]
    n_pass = sum(1 for c in checks if c["pass"])
    summary = {
        "schema_version": "websec_phase9_6_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "implementation_ready": n_pass == len(checks),
        "human_evaluation_complete": False,
        "n_cases": result.get("n_cases"),
        "n_labels_submitted": result.get("n_labels_submitted"),
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "changed_files": [
            "research/phase8_agent_v1/human_evidence_evaluation.py",
            "research/phase8_agent_v1/command_center_bridge.py",
            "tests/test_phase9_6_human_evaluation.py",
            "research/scripts/phase9_6_human_evaluation.py",
        ],
        "honesty": {
            "gpu_inference_rerun": False,
            "synthetic_labels": False,
            "scanners_or_http": False,
            "phase95_modified": False,
            "any_finding_confirmed": False,
            "expert_validation_claimed": False,
        },
        "distinction": {
            "implementation_ready": True,
            "completed_human_evaluation": False,
            "note": (
                "Workflow, blinded packages, assignments, empty label stores, "
                "and metrics scaffolding are ready. Human evaluation is incomplete "
                "until distinct reviewers submit labels."
            ),
        },
    }
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(
        json.dumps(
            {
                "all_checks_pass": summary["all_checks_pass"],
                "n_pass": n_pass,
                "n_checks": len(checks),
                "implementation_ready": summary["implementation_ready"],
                "human_evaluation_complete": False,
                "n_cases": result.get("n_cases"),
                "n_labels_submitted": 0,
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
