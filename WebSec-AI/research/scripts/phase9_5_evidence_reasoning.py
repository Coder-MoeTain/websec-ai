"""Phase 9.5 — FROZEN evidence reasoning prep (NO GPU unless separately approved)."""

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

OUT = ROOT / "datasets/reports/phase8/task_9_5_evidence_reasoning"
P94 = ROOT / "datasets/reports/phase8/task_9_4_evidence_pipeline"


def main() -> int:
    # Keep all infer/live gates closed for this preparation run
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        os.environ.pop(k, None)
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"

    OUT.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    proc = subprocess.run(
        [py, "-m", "pytest", "tests/test_phase9_5_evidence_reasoning.py", "-q", "--tb=line"],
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

    from research.phase8_agent_v1.evidence_reasoning import run_evidence_reasoning_pipeline

    # Preparation only — enable_inference=False (do not run GPU)
    pack = run_evidence_reasoning_pipeline(
        phase94_dir=P94,
        out_dir=OUT,
        enable_inference=False,
    )
    checks = [
        {"id": "pipeline_ok", "pass": bool(pack.get("ok"))},
        {"id": "packs_25", "pass": int(pack.get("n_context_packs") or 0) == 25},
        {"id": "analyses_25", "pass": int(pack.get("n_analyses") or 0) == 25},
        {"id": "cas_verified", "pass": int(pack.get("n_cas_verified") or 0) == 25},
        {"id": "gpu_not_run", "pass": pack.get("gpu_inference_executed") is False},
        {"id": "awaiting_gpu_approval", "pass": pack.get("awaiting_explicit_gpu_approval") is True},
        {"id": "no_confirmed", "pass": (pack.get("honesty") or {}).get("any_finding_confirmed") is False},
        {"id": "pytest", "pass": proc.returncode == 0},
    ]
    n_pass = sum(1 for c in checks if c["pass"])
    summary = {
        "schema_version": "websec_phase9_5_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "gpu_inference_executed": False,
        "awaiting_explicit_gpu_approval": True,
        "n_context_packs": pack.get("n_context_packs"),
        "n_analyses": pack.get("n_analyses"),
        "frozen_identity": pack.get("frozen_identity"),
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "changed_files": [
            "research/phase8_agent_v1/evidence_reasoning.py",
            "research/phase8_agent_v1/command_center_bridge.py",
            "tests/test_phase9_5_evidence_reasoning.py",
            "research/scripts/phase9_5_evidence_reasoning.py",
        ],
        "honesty": pack.get("honesty"),
        "approval_request": (
            "Explicit approval required before enabling WEBSEC_MILESTONE_B_INFER=1 "
            "and re-running with enable_inference=True for live FROZEN GPU analysis."
        ),
    }
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    (OUT / "APPROVAL_GATE.md").write_text(
        "# Phase 9.5 — GPU Inference Approval Gate\n\n"
        "Implementation, context packs, schema, offline analyses, and tests are ready.\n\n"
        "**GPU FROZEN inference was NOT executed.**\n\n"
        "To proceed with live FROZEN analysis, explicitly approve:\n"
        "1. Set `WEBSEC_MILESTONE_B_INFER=1`\n"
        "2. Re-run with `enable_inference=True`\n"
        "3. Keep `WEBSEC_CC_ALLOW_LIVE_INFER` disabled (Model Chat unchanged)\n"
        "4. Do not open LIVE scanner gates\n"
        "5. Do not mark findings CONFIRMED\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "all_checks_pass": summary["all_checks_pass"],
                "n_pass": n_pass,
                "n_checks": len(checks),
                "n_context_packs": pack.get("n_context_packs"),
                "n_analyses": pack.get("n_analyses"),
                "gpu_inference_executed": False,
                "awaiting_explicit_gpu_approval": True,
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
