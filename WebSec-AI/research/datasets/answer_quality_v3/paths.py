from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
# parents: answer_quality_v3 -> datasets -> research -> repo root (WebSec-AI/WebSec-AI)
TRAIN_ROOT = ROOT / "datasets" / "training" / "websec_answer_quality_v3"
EVAL_ROOT = ROOT / "datasets" / "evaluation" / "websec_independent_v1"
REPORT_ROOT = ROOT / "datasets" / "reports" / "phase6" / "task_6_32"

TRAIN_RECORDS = TRAIN_ROOT / "records"
TRAIN_MANIFESTS = TRAIN_ROOT / "manifests"
TRAIN_REPORTS = TRAIN_ROOT / "reports"
TRAIN_SCHEMA = TRAIN_ROOT / "schemas" / "training_example.schema.json"

EVAL_DEV = EVAL_ROOT / "development"
EVAL_SEALED_CASES = EVAL_ROOT / "sealed" / "cases"
EVAL_SEALED_GOLD = EVAL_ROOT / "sealed" / "gold"
EVAL_MANIFESTS = EVAL_ROOT / "manifests"
EVAL_REPORTS = EVAL_ROOT / "reports"
EVAL_CASE_SCHEMA = EVAL_ROOT / "schemas" / "evaluation_case.schema.json"
EVAL_GOLD_SCHEMA = EVAL_ROOT / "schemas" / "gold_answer.schema.json"
