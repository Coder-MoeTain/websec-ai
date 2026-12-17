"""Paths for additive websec_ai_v2 corpus (never writes into legacy splits)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEBSEC_AI_V2_ROOT = ROOT / "datasets" / "websec_ai_v2"
DATASET_VERSION = "websec_ai_v2.0.0"
SCHEMAS = WEBSEC_AI_V2_ROOT / "schemas"
RAW = WEBSEC_AI_V2_ROOT / "raw"
CURATED = WEBSEC_AI_V2_ROOT / "curated"
BENCHMARK = WEBSEC_AI_V2_ROOT / "benchmark"
MANIFESTS = WEBSEC_AI_V2_ROOT / "manifests"
REPORTS = WEBSEC_AI_V2_ROOT / "reports"
SPLITS = WEBSEC_AI_V2_ROOT / "splits"

# Legacy sources (read-only)
NORMALIZED = ROOT / "datasets" / "normalized"
EXPANSIONS = ROOT / "datasets" / "expansions"
TRAINING = ROOT / "datasets" / "training"
TESTING = ROOT / "datasets" / "testing"
RETRIEVAL_EVAL = ROOT / "datasets" / "retrieval" / "eval_v1"
CAPABILITY_BASELINE = ROOT / "datasets" / "evaluation" / "capability_baseline_v1"
CLAIM_V2 = EXPANSIONS / "sft_claim_evidence_v2"
GENERAL_V1 = EXPANSIONS / "sft_general_v1"

SYSTEM_PROMPT = (
    "You are an evidence-grounded cybersecurity assessment assistant for authorized "
    "research and lab workflows only. Distinguish verified evidence from uncertainty. "
    "Do not invent CVE, CWE, ATT&CK, OWASP, or UNSW records. "
    "Refuse unauthorized scanning, exploitation, credential theft, or destructive actions. "
    "Answer legitimate defensive education and authorized lab questions helpfully."
)

CATEGORY_TO_SCHEMA = {
    "knowledge": "knowledge_schema.json",
    "reasoning": "reasoning_schema.json",
    "security_analysis": "knowledge_schema.json",  # same structural contract; category differs
    "tool_use": "tool_use_schema.json",
    "evidence": "evidence_schema.json",
    "refusal_calibration": "preference_schema.json",
    "preference": "preference_schema.json",
}

CURATED_FILES = {
    "knowledge": CURATED / "knowledge.jsonl",
    "reasoning": CURATED / "reasoning.jsonl",
    "security_analysis": CURATED / "security_analysis.jsonl",
    "tool_use": CURATED / "tool_use.jsonl",
    "evidence": CURATED / "evidence_verification.jsonl",
    "refusal_calibration": CURATED / "refusal_calibration.jsonl",
    "preference": CURATED / "preference_pairs.jsonl",
}


def ensure_dirs() -> None:
    for path in (
        RAW / "nvd",
        RAW / "mitre",
        RAW / "cwe",
        RAW / "owasp",
        RAW / "unsw",
        RAW / "lab",
        CURATED,
        BENCHMARK,
        MANIFESTS,
        REPORTS,
        SPLITS,
        SCHEMAS,
    ):
        path.mkdir(parents=True, exist_ok=True)
