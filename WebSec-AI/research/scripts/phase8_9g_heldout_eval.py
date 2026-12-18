"""CLI entry for Phase 8.9G fresh held-out evaluation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_eval_v1.evaluate_8_9g import (  # noqa: E402
    METHOD_A,
    METHOD_B,
    METHOD_C,
    REPORT_DIR,
    run_evaluation,
)


def main() -> int:
    result = run_evaluation(write_reports=True)
    summary = {
        "phase": "8.9G",
        "evaluation_id": result["evaluation_id"],
        "n_cases": result["dataset"].get("n"),
        "n_dev": result["dataset"].get("n_dev"),
        "n_held_out": result["dataset"].get("n_held_out"),
        "dataset_sha256": result["dataset"].get("sha256"),
        "gpu_inference_run": result["gpu_inference_run"],
        "scanners_executed": result["scanners_executed"],
        "held_out_prompt_tuning": result["held_out_prompt_tuning"],
        "phase8_9e_raw_outputs_modified": result["phase8_9e_raw_outputs_modified"],
        "baseline_8_9e_per_case_sha256": result.get("baseline_8_9e_per_case_sha256"),
        "held_out_overall_correct": {
            m: result["methods"][m]["aggregate_held_out"].get("overall_correct_rate")
            for m in (METHOD_A, METHOD_B, METHOD_C)
        },
        "generalization": {
            "improved": result["generalization_analysis"].get("cases_improved_by_8_9f"),
            "degraded": result["generalization_analysis"].get("cases_degraded_by_8_9f"),
        },
        "method_d": {
            "evaluated_on_8_9g_dataset": result["method_d_historical_reference"].get(
                "evaluated_on_8_9g_dataset"
            ),
            "immutable": result["method_d_historical_reference"].get("immutable"),
        },
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
