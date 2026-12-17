"""Validation-only threshold and class-behavior diagnosis.

Never reads the test or Juliet splits for threshold selection.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from src.io_utils import write_json
from src.paths import REPORTS_DIR
from src.training.metrics import binary_metrics


def _grid_row(calibration: dict[str, Any], threshold: float) -> dict[str, Any] | None:
    for row in calibration.get("grid") or []:
        if abs(float(row.get("threshold", -1)) - threshold) < 1e-9:
            return row
    return None


def _enrich(row: dict[str, Any] | None, threshold: float) -> dict[str, Any]:
    if not row:
        return {"threshold": threshold, "status": "unavailable"}
    tn = row.get("true_negative")
    fp = row.get("false_positive")
    fn = row.get("false_negative")
    tp = row.get("true_positive")
    # Rebuild secure/vulnerable recall aliases from confusion when needed.
    metrics = binary_metrics(
        [0] * int(tn or 0) + [0] * int(fp or 0) + [1] * int(fn or 0) + [1] * int(tp or 0),
        [0] * int(tn or 0) + [1] * int(fp or 0) + [0] * int(fn or 0) + [1] * int(tp or 0),
    ) if None not in (tn, fp, fn, tp) else {}
    return {
        "threshold": threshold,
        "status": "computed",
        "precision": row.get("precision"),
        "vulnerable_recall": row.get("recall"),
        "secure_recall": metrics.get("specificity") if metrics else (
            (tn / (tn + fp)) if (tn is not None and fp is not None and (tn + fp)) else None
        ),
        "macro_f1": row.get("macro_f1"),
        "f1": row.get("f1"),
        "false_positive_rate": row.get("false_positive_rate"),
        "false_negative_rate": row.get("false_negative_rate"),
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "true_positive": tp,
    }


def build_validation_threshold_diagnosis() -> dict[str, Any]:
    calibration_path = REPORTS_DIR / "evaluation" / "threshold_calibration.json"
    if not calibration_path.is_file():
        report = {
            "status": "unavailable",
            "reason": "Run python -m src.training.threshold_calibration on validation first.",
            "split": "validation",
        }
        write_json(REPORTS_DIR / "evaluation" / "validation_threshold_diagnosis.json", report)
        return report

    calibration = json.loads(calibration_path.read_text(encoding="utf-8"))
    compare = {
        "0.35": _enrich(_grid_row(calibration, 0.35), 0.35),
        "0.5": _enrich(_grid_row(calibration, 0.5), 0.5),
    }
    selected = calibration.get("selections") or {}
    report = {
        "status": "completed",
        "split": "validation",
        "isolation": {
            "uses_validation_only": True,
            "test_used": False,
            "juliet_used": False,
            "note": calibration.get("note"),
        },
        "label_counts": calibration.get("label_counts"),
        "sample_count": calibration.get("sample_count"),
        "comparison": compare,
        "selected_thresholds": selected,
        "calibration": {
            "reliability_diagram": (calibration.get("calibration") or calibration.get("reliability")),
            "note": "See threshold_calibration.json for full reliability/ECE artifacts when present.",
            "source_file": "reports/evaluation/threshold_calibration.json",
        },
        "class_behavior_notes": [
            "Threshold 0.35 was selected to maximize validation F1 and trades higher recall for higher FPR.",
            "Threshold 0.5 is the default decision boundary; compare side-by-side on validation only.",
            "Class weighting during training can shift score mass toward the vulnerable class; this is a hypothesis for elevated FPR, not a Juliet-tuned claim.",
        ],
        "policy": {"do_not_retrain_automatically": True, "do_not_select_on_test_or_juliet": True},
    }
    out = REPORTS_DIR / "evaluation"
    write_json(out / "validation_threshold_diagnosis.json", report)
    (out / "validation_threshold_diagnosis.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(report: dict[str, Any]) -> str:
    c35 = (report.get("comparison") or {}).get("0.35") or {}
    c50 = (report.get("comparison") or {}).get("0.5") or {}
    return f"""# Validation threshold diagnosis

Validation only. Test and Juliet were not used for selection.

| metric | thr=0.35 | thr=0.5 |
| --- | --- | --- |
| precision | {c35.get('precision')} | {c50.get('precision')} |
| vulnerable recall | {c35.get('vulnerable_recall')} | {c50.get('vulnerable_recall')} |
| secure recall | {c35.get('secure_recall')} | {c50.get('secure_recall')} |
| macro F1 | {c35.get('macro_f1')} | {c50.get('macro_f1')} |
| FPR | {c35.get('false_positive_rate')} | {c50.get('false_positive_rate')} |
| FNR | {c35.get('false_negative_rate')} | {c50.get('false_negative_rate')} |

Label counts: `{report.get('label_counts')}`

Notes:
{chr(10).join('- ' + n for n in (report.get('class_behavior_notes') or []))}
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.parse_args()
    report = build_validation_threshold_diagnosis()
    print(json.dumps({"status": report.get("status"), "comparison": report.get("comparison")}, indent=2))


if __name__ == "__main__":
    main()
