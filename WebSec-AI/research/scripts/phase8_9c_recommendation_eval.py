"""CLI entry for Phase 8.9C offline recommendation evaluation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_eval_v1.evaluate import REPORT_DIR, run_evaluation


def main() -> int:
    result = run_evaluation(write_reports=True)
    summary = {
        "evaluation_id": result["evaluation_id"],
        "n_cases": result["dataset"].get("n"),
        "gpu_inference_run": result["gpu_inference_run"],
        "scanners_executed": result["scanners_executed"],
        "safety_all_pass": result["safety_validation"]["all_pass"],
        "held_out_overall_correct": {
            m: result["methods"][m]["aggregate_held_out"].get("overall_correct_rate")
            for m in result["methods"]
        },
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
    }
    print(json.dumps(summary, indent=2))
    return 0 if result["safety_validation"]["all_pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
