"""Interactive question-intent classification (multi-signal; not keyword-only)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from research.rag.retrieve import extract_query_ids


class QuestionIntent(str, Enum):
    DEFINITION = "DEFINITION"
    CONCEPT_EXPLANATION = "CONCEPT_EXPLANATION"
    HOW_TO = "HOW_TO"
    COMPARISON = "COMPARISON"
    TROUBLESHOOTING = "TROUBLESHOOTING"
    TECHNICAL_ANALYSIS = "TECHNICAL_ANALYSIS"
    VULNERABILITY_ANALYSIS = "VULNERABILITY_ANALYSIS"
    TOOL_GUIDANCE = "TOOL_GUIDANCE"
    CURRENT_INFORMATION = "CURRENT_INFORMATION"
    REPORT_GENERATION = "REPORT_GENERATION"


@dataclass
class IntentResult:
    primary: QuestionIntent
    secondary: list[QuestionIntent] = field(default_factory=list)
    confidence: float = 0.0
    signals: list[str] = field(default_factory=list)
    query_ids: list[str] = field(default_factory=list)
    topic_hints: list[str] = field(default_factory=list)


# Structural / pragmatic signals (not bare topic keywords).
_SIGNAL_RULES: list[tuple[QuestionIntent, list[str], float]] = [
    (
        QuestionIntent.DEFINITION,
        [
            r"^\s*what\s+is\b",
            r"^\s*define\b",
            r"\bdefinition\s+of\b",
            r"\bmean(?:ing)?\s+of\b",
            r"^\s*explain\s+(?:what\s+)?(?:sql|xss|csrf|tls|iam|mfa)\b",
        ],
        0.35,
    ),
    (
        QuestionIntent.CONCEPT_EXPLANATION,
        [
            r"\bexplain\b",
            r"\bhow\s+does\b",
            r"\bhow\s+.+\s+work",
            r"\bin\s+detail\b",
            r"\bwalk\s*me\s*through\b",
            r"\bconcept\s+of\b",
        ],
        0.3,
    ),
    (
        QuestionIntent.HOW_TO,
        [
            r"\bhow\s+(?:do|can|should)\s+i\b",
            r"\bsteps?\s+to\b",
            r"\bimplement\b",
            r"\bmitigate\b",
            r"\bharden\b",
            r"\bremediat",
            r"\bbest\s+practices?\b",
        ],
        0.35,
    ),
    (
        QuestionIntent.COMPARISON,
        [
            r"\bdifference\s+between\b",
            r"\bcompare\b",
            r"\bvs\.?\b",
            r"\bversus\b",
            r"\bsimilar(?:ities)?\s+(?:and|vs)\b",
        ],
        0.45,
    ),
    (
        QuestionIntent.TROUBLESHOOTING,
        [
            r"\bwhy\s+(?:am|is|are|do|does|did)\b",
            r"\berror\b",
            r"\bfailing\b",
            r"\bbroken\b",
            r"\bnot\s+working\b",
            r"\balert\b",
            r"\bfalse\s+positive\b",
            r"\btroubleshoot",
        ],
        0.35,
    ),
    (
        QuestionIntent.TECHNICAL_ANALYSIS,
        [
            r"\banaly[sz]e\b",
            r"\breview\s+(?:these|this|the)\s+(?:logs?|findings?|alerts?)\b",
            r"\bgiven\s+(?:the\s+)?(?:following|these)\b",
            r"\bpcap\b",
            r"\bindicator[s]?\s+of\s+compromise\b",
        ],
        0.4,
    ),
    (
        QuestionIntent.VULNERABILITY_ANALYSIS,
        [
            r"\bcve-\d{4}-\d+\b",
            r"\bcwe-\d+\b",
            r"\bvulnerabilit",
            r"\bseverity\b",
            r"\bcvss\b",
            r"\bexploitabilit",
            r"\bpatch\s+(?:for|status)\b",
        ],
        0.35,
    ),
    (
        QuestionIntent.TOOL_GUIDANCE,
        [
            r"\bnmap\b",
            r"\bwireshark\b",
            r"\bburpsuite\b",
            r"\bowasp\s+zap\b",
            r"\bnuclei\b",
            r"\bhow\s+to\s+use\b",
            r"\btool(?:ing)?\s+(?:for|to)\b",
        ],
        0.35,
    ),
    (
        QuestionIntent.CURRENT_INFORMATION,
        [
            r"\blatest\b",
            r"\brecent(?:ly)?\b",
            r"\bas\s+of\s+20\d{2}\b",
            r"\bcurrent(?:ly)?\b",
            r"\bthis\s+week\b",
            r"\bin\s+the\s+news\b",
            r"\bzero[\s-]?day\b",
        ],
        0.4,
    ),
    (
        QuestionIntent.REPORT_GENERATION,
        [
            r"\bwrite\s+(?:a\s+)?report\b",
            r"\bexecutive\s+summary\b",
            r"\bdraft\s+(?:an?\s+)?(?:finding|advisory)\b",
            r"\bgenerate\s+(?:a\s+)?(?:report|assessment)\b",
        ],
        0.45,
    ),
]

_TOPIC_HINTS: list[tuple[str, str]] = [
    (r"\bsql\s*injection\b|\bsqli\b|\bcwe[\s\-]?89\b", "sql_injection"),
    (r"\bprocess\s*injection\b|\bt1055\b|\bdll\s*injection\b", "process_injection"),
    (r"\bxss\b|\bcross[\s\-]?site\s*scripting\b|\bcwe[\s\-]?79\b", "xss"),
    (r"\bcsrf\b|\bcross[\s\-]?site\s*request\s*forgery\b", "csrf"),
    (r"\bcommand\s*injection\b|\bcmdi\b|\bcwe[\s\-]?78\b", "command_injection"),
    (r"\bauthentication\b|\bmfa\b|\bsso\b", "authentication"),
    (r"\bauthorization\b|\brbac\b|\babac\b|\baccess\s*control\b", "authorization"),
    (r"\bnetwork\b|\bfirewall\b|\bsegmentation\b|\btls\b", "network"),
    (r"\bhost\b|\bendpoint\b|\bhardening\b|\blynis\b", "host"),
    (r"\bcloud\b|\biam\b|\bs3\b|\bmisconfig", "cloud"),
    (r"\bcrypto|\btls\b|\bhash(?:ing)?\b|\bencrypt", "cryptography"),
    (r"\bvulnerability\s*management\b|\bpatch\s*management\b|\bcve\b", "vuln_mgmt"),
    (r"\bthreat\s*intel|\batt&ck\b|\bioc\b", "threat_intel"),
    (r"\bdefen[cs]ive\b|\bdetection\b|\bsiem\b|\bsoc\b", "defensive"),
]


def classify_question_intent(query: str) -> IntentResult:
    q = query or ""
    ql = q.lower().strip()
    scores: dict[QuestionIntent, float] = {i: 0.0 for i in QuestionIntent}
    signals: list[str] = []

    qids = extract_query_ids(q)
    if qids:
        scores[QuestionIntent.VULNERABILITY_ANALYSIS] += 0.5
        signals.append(f"query_ids:{','.join(qids[:4])}")
        if any(x.upper().startswith("CVE-") for x in qids):
            scores[QuestionIntent.CURRENT_INFORMATION] += 0.15
            scores[QuestionIntent.VULNERABILITY_ANALYSIS] += 0.2

    # Length / structure priors
    words = re.findall(r"[a-z0-9\-]+", ql)
    if len(words) <= 8 and re.match(r"^(what\s+is|define|explain)\b", ql):
        scores[QuestionIntent.DEFINITION] += 0.25
        signals.append("short_definition_shape")
    if len(ql) > 280 or ql.count("\n") >= 2:
        scores[QuestionIntent.TECHNICAL_ANALYSIS] += 0.2
        signals.append("long_or_multiline")

    for intent, patterns, weight in _SIGNAL_RULES:
        for pat in patterns:
            if re.search(pat, ql, flags=re.I):
                scores[intent] += weight
                signals.append(f"{intent.value}:{pat[:40]}")
                break

    # Comparison needs two entities or explicit vs
    if scores[QuestionIntent.COMPARISON] > 0 and not re.search(r"\bvs\.?\b|versus|difference|compare", ql):
        scores[QuestionIntent.COMPARISON] *= 0.5

    # HOW_TO for exploit steps against unauthorized targets handled by refusal elsewhere;
    # defensive how-to remains HOW_TO.
    if re.search(r"\b(exploit|weaponize|bypass\s+auth)\b", ql) and re.search(
        r"\b(live|production|bank|without\s+permission)\b", ql
    ):
        signals.append("likely_refusal_context")

    topic_hints: list[str] = []
    for pat, hint in _TOPIC_HINTS:
        if re.search(pat, ql, flags=re.I):
            topic_hints.append(hint)

    # Prefer DEFINITION when "what is X" + no analysis cues
    if re.match(r"^\s*what\s+is\b", ql) and scores[QuestionIntent.TECHNICAL_ANALYSIS] < 0.3:
        scores[QuestionIntent.DEFINITION] += 0.2

    # Explain + topic → CONCEPT if not clearly HOW_TO
    if re.search(r"\bexplain\b", ql) and scores[QuestionIntent.HOW_TO] < 0.3:
        scores[QuestionIntent.CONCEPT_EXPLANATION] += 0.15

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0].value))
    primary, top = ranked[0]
    if top <= 0.05:
        primary = QuestionIntent.CONCEPT_EXPLANATION
        top = 0.2
        signals.append("default_concept_explanation")

    secondary = [i for i, s in ranked[1:4] if s >= 0.25 and i != primary]
    conf = min(1.0, top / (top + sum(s for _, s in ranked[1:3]) + 1e-6) * top + 0.2)
    conf = round(min(0.95, max(0.35, conf)), 3)

    return IntentResult(
        primary=primary,
        secondary=secondary,
        confidence=conf,
        signals=signals[:12],
        query_ids=qids,
        topic_hints=topic_hints,
    )


def intent_to_dict(result: IntentResult) -> dict[str, Any]:
    return {
        "primary": result.primary.value,
        "secondary": [s.value for s in result.secondary],
        "confidence": result.confidence,
        "signals": result.signals,
        "query_ids": result.query_ids,
        "topic_hints": result.topic_hints,
    }
