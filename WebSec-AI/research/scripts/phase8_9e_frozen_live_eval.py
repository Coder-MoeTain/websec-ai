"""CLI for Phase 8.9E — FROZEN live recommendation validation (gated)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_live_eval_v1.evaluate import REPORT_DIR, run_live_evaluation


def main() -> int:
    result = run_live_evaluation(write_reports=True)
    summary = {
        "evaluation_id": result["evaluation_id"],
        "status": result["status"],
        "gpu_inference_run": result["gpu_inference_run"],
        "silently_enabled_inference": result["silently_enabled_inference"],
        "n_cases": result["n_cases"],
        "config_id": result["preflight"]["config_id"],
        "adapter_sha256_match": result["preflight"]["adapter_sha256_match"],
        "gpu_auth_approved": result["preflight"]["gpu_authorization"]["approved"],
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
    }
    print(json.dumps(summary, indent=2))
    if result["status"] == "BLOCKED_PENDING_GPU_APPROVAL":
        return 0  # successful preflight-stop is expected without approval
    if result["status"] == "COMPLETED_LIVE_INFER":
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
