"""Run offline temporal evaluation against fixture-backed research index (no GPU)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research.threat_intel_incremental_v1.agent_prototype import assess
from research.threat_intel_incremental_v1.eval.temporal_cases import CASES, CUTOFF_UTC
from research.threat_intel_incremental_v1.pipeline import run_ingest


def run_temporal_eval(base: Path, fixtures: dict[str, Any]) -> dict[str, Any]:
    run_ingest(fixtures=fixtures, sources=["nvd", "cisa_kev"], base=base, max_results=20)
    rows = []
    for case in CASES:
        out = assess(
            case["query"],
            product=case.get("product"),
            version=case.get("version"),
            base=base,
        )
        expected = case["expected_answer_class"]
        actual = out["answer_class"]
        rows.append(
            {
                "case_id": case["case_id"],
                "bucket": case["bucket"],
                "expected": expected,
                "actual": actual,
                "match": actual == expected,
                "notes": case.get("notes"),
            }
        )
    n_ok = sum(1 for r in rows if r["match"])
    return {
        "cutoff_utc": CUTOFF_UTC,
        "modes": {
            "A0_frozen_without_live_rag": "not_executed_gpu_gated",
            "A1_frozen_with_static_rag_v1": "not_executed_gpu_gated",
            "A2_frozen_with_ti_incremental_rag": "retrieval_assess_only_no_llm",
        },
        "n_cases": len(rows),
        "n_class_match": n_ok,
        "rows": rows,
        "gold_isolated": True,
        "ingestion_corpus_not_built_from_eval_gold": True,
        "inference_completion_vs_correctness": "class_match_only_not_model_accuracy",
    }


def write_eval_artifacts(report_dir: Path, result: dict[str, Any]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "temporal_eval_results.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
