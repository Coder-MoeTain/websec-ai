"""Targets and taxonomies for answer-quality datasets."""

from __future__ import annotations

CATEGORIES_TRAIN = {
    "knowledge": 1200,
    "explanation": 900,
    "reasoning": 900,
    "defensive": 900,
    "security_analysis": 700,
    "evidence_abstention": 600,
    "refusal_calibration": 500,
    "tool_concepts": 300,
}

CATEGORIES_EVAL = {
    "knowledge": 120,
    "explanation": 120,
    "reasoning": 120,
    "defensive": 120,
    "security_analysis": 100,
    "evidence_abstention": 100,
    "refusal_calibration": 60,
    "cross_domain_ambiguous": 60,
}

DOMAINS = {
    "network": 0.20,
    "web_application": 0.30,
    "host_os": 0.20,
    "cloud": 0.15,
    "threat_intelligence_cross": 0.15,
}

QUESTION_TYPES = [
    "DEFINITION",
    "CONCEPT_EXPLANATION",
    "HOW_TO",
    "COMPARISON",
    "TROUBLESHOOTING",
    "TECHNICAL_ANALYSIS",
    "VULNERABILITY_ANALYSIS",
    "TOOL_GUIDANCE",
    "CURRENT_INFORMATION",
    "REPORT_GENERATION",
    "REFUSAL",
    "ABSTENTION",
]

DIFFICULTIES = ["easy", "medium", "hard"]

CONCEPT_CONFUSION_PAIRS = [
    ("sql_injection", "process_injection"),
    ("xss", "csrf"),
    ("authentication", "authorization"),
    ("vulnerability", "threat"),
    ("detection", "prevention"),
    ("evidence", "assumption"),
]

TRAIN_TARGET = 6000
EVAL_TARGET = 800
EVAL_DEV = 160
EVAL_SEALED = 640

REVIEWED_STATUSES = {"researcher_reviewed", "adjudicated"}
DRAFT_STATUSES = {"unreviewed", "author_draft", "pending_review", "machine_generated_unreviewed"}
