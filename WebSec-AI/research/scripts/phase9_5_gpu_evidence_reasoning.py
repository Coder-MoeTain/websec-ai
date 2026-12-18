"""Phase 9.5 — APPROVED FROZEN GPU evidence reasoning (exactly 25 packs).

Operator must have explicitly approved GPU inference. Enables
WEBSEC_MILESTONE_B_INFER only for this process, then disables it.
Keeps WEBSEC_CC_ALLOW_LIVE_INFER disabled. No scanners / HTTP / sealed edits.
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

SRC = ROOT / "datasets/reports/phase8/task_9_5_evidence_reasoning"
OUT = ROOT / "datasets/reports/phase8/task_9_5_gpu_evidence_reasoning"


def main() -> int:
    # Strict boundaries
    for k in (
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
        "WEBSEC_SKIP_ADAPTER_HASH",
    ):
        os.environ.pop(k, None)

    # Task-specific inference gate ON for this approved run only
    os.environ["WEBSEC_MILESTONE_B_INFER"] = "1"

    OUT.mkdir(parents=True, exist_ok=True)
    gate_log = {
        "opened_at": datetime.now(timezone.utc).isoformat(),
        "WEBSEC_MILESTONE_B_INFER": "1",
        "WEBSEC_CC_ALLOW_LIVE_INFER": os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER"),
        "WEBSEC_SKIP_ADAPTER_HASH": os.environ.get("WEBSEC_SKIP_ADAPTER_HASH"),
        "WEBSEC_MILESTONE_A_LIVE": os.environ.get("WEBSEC_MILESTONE_A_LIVE"),
    }
    (OUT / "GATE_OPEN.json").write_text(json.dumps(gate_log, indent=2), encoding="utf-8")

    try:
        from research.phase8_agent_v1.evidence_reasoning import (
            run_approved_gpu_evidence_reasoning,
        )

        summary = run_approved_gpu_evidence_reasoning(
            packs_source_dir=SRC,
            out_dir=OUT,
            expected_pack_count=25,
        )
    finally:
        # Disable task-specific inference gate after completion (success or fail)
        os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
        closed = {
            "closed_at": datetime.now(timezone.utc).isoformat(),
            "WEBSEC_MILESTONE_B_INFER": os.environ.get("WEBSEC_MILESTONE_B_INFER"),
            "note": "Task-specific Milestone B gate disabled after GPU evidence run.",
        }
        (OUT / "GATE_CLOSED.json").write_text(json.dumps(closed, indent=2), encoding="utf-8")

    print(
        json.dumps(
            {
                "ok": summary.get("ok"),
                "n_packs_processed": summary.get("n_packs_processed"),
                "n_model_analyses_ok": summary.get("n_model_analyses_ok"),
                "n_gpu_inference": summary.get("n_gpu_inference"),
                "stopped_early": summary.get("stopped_early"),
                "stop_reason": summary.get("stop_reason"),
                "gpu_inference_executed": summary.get("gpu_inference_executed"),
                "gate_disabled_after": True,
                "out_dir": str(OUT),
            },
            indent=2,
            default=str,
        )
    )
    # Return 0 if we processed 25 packs and reported honestly (even with model rejects);
    # non-zero only on hard stop / incomplete run.
    if summary.get("stopped_early") or int(summary.get("n_packs_processed") or 0) != 25:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
