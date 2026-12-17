"""Project paths."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = ROOT / "config"
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
EXTERNAL_DIR = DATA_DIR / "external"
SPLITS_DIR = DATA_DIR / "splits"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
LOGS_DIR = ROOT / "logs"
DATASETS_DIR = ROOT / "datasets"
DATASETS_RAW_DIR = DATASETS_DIR / "raw"  # Original data — immutable
DATASETS_PROCESSED_DIR = DATASETS_DIR / "processed"  # Extracted and cleaned
DATASETS_NORMALIZED_DIR = DATASETS_DIR / "normalized"  # Common schema JSONL
DATASETS_ANNOTATIONS_DIR = DATASETS_DIR / "annotations"  # Human-verified labels
DATASETS_TRAINING_DIR = DATASETS_DIR / "training"
DATASETS_VALIDATION_DIR = DATASETS_DIR / "validation"
DATASETS_TESTING_DIR = DATASETS_DIR / "testing"
DATASETS_META_DIR = DATASETS_DIR / "metadata"
DATASETS_REPORTS_DIR = DATASETS_DIR / "reports"

RESEARCH_DIR = ROOT / "research"
RESEARCH_SCRIPTS_DIR = RESEARCH_DIR / "scripts"
RESEARCH_CONFIGS_DIR = RESEARCH_DIR / "configs"
RESEARCH_DOCS_DIR = RESEARCH_DIR / "documentation"


def ensure_dirs() -> None:
    for path in (
        DATA_DIR, RAW_DIR, EXTERNAL_DIR, SPLITS_DIR, MODELS_DIR, REPORTS_DIR, LOGS_DIR,
        DATASETS_DIR,
        DATASETS_RAW_DIR,
        DATASETS_PROCESSED_DIR,
        DATASETS_NORMALIZED_DIR,
        DATASETS_ANNOTATIONS_DIR,
        DATASETS_TRAINING_DIR,
        DATASETS_VALIDATION_DIR,
        DATASETS_TESTING_DIR,
        DATASETS_META_DIR,
        DATASETS_REPORTS_DIR,
        RESEARCH_DIR,
        RESEARCH_SCRIPTS_DIR,
        RESEARCH_CONFIGS_DIR,
        RESEARCH_DOCS_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)
