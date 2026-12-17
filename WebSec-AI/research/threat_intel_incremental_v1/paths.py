"""Research-only paths for Threat Intelligence Incremental RAG (Task 6.36).

Never points at production ``cyber_kb_v1`` for writes.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PKG = Path(__file__).resolve().parent

RESEARCH_INDEX = ROOT / "datasets" / "retrieval" / "threat_intel_incremental_v1"
RECORDS_DIR = RESEARCH_INDEX / "records"
VERSIONS_DIR = RESEARCH_INDEX / "versions"
MANIFESTS_DIR = RESEARCH_INDEX / "manifests"
AUDIT_DIR = RESEARCH_INDEX / "audit"
RAW_CACHE = RESEARCH_INDEX / "raw_cache"

# Isolated temporal eval (not training; not sealed Phase 5/6 gold)
EVAL_ROOT = ROOT / "datasets" / "evaluation" / "threat_intel_temporal_v1"
EVAL_CASES = EVAL_ROOT / "cases"
EVAL_GOLD = EVAL_ROOT / "gold"  # isolated; not used for ingestion corpus

REPORT_ROOT = ROOT / "datasets" / "reports" / "phase6" / "task_6_36"

# Production index — read-only reference; never write here
PRODUCTION_RAG_V1 = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"

SCHEMA_VERSION = "ti_vuln_record_v1.0.0"
INDEX_SCHEMA_VERSION = "ti_incremental_index_v1.0.0"
