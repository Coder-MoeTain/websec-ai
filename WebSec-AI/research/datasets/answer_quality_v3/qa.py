"""Quality assurance for answer-quality datasets."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.constants import (
    CATEGORIES_EVAL,
    CATEGORIES_TRAIN,
    CONCEPT_CONFUSION_PAIRS,
    DOMAINS,
    REVIEWED_STATUSES,
)
from research.datasets.io_utils import content_hash, sha256_text


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]{3,}", (text or "").lower()) if t}


def jaccard(a: str, b: str) -> float:
    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def load_json_schema(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_against_schema(row: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    """Minimal Draft-2020-12 subset validator (required/enum/type/additionalProperties)."""
    errors: list[str] = []
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    additional = schema.get("additionalProperties", True)
    for key in required:
        if key not in row:
            errors.append(f"missing:{key}")
    for key, value in row.items():
        if key not in props:
            if additional is False:
                errors.append(f"unexpected:{key}")
            continue
        spec = props[key]
        typ = spec.get("type")
        types = typ if isinstance(typ, list) else [typ] if typ else []
        if types and "null" in types and value is None:
            continue
        type_ok = False
        check_types = [t for t in types if t != "null"] or types
        for t in check_types:
            if t == "string" and isinstance(value, str):
                type_ok = True
            elif t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
                type_ok = True
            elif t == "integer" and isinstance(value, int) and not isinstance(value, bool):
                type_ok = True
            elif t == "boolean" and isinstance(value, bool):
                type_ok = True
            elif t == "array" and isinstance(value, list):
                type_ok = True
            elif t == "object" and isinstance(value, dict):
                type_ok = True
        if check_types and value is not None and not type_ok:
            errors.append(f"type:{key}")
        if "enum" in spec and value is not None and value not in spec["enum"]:
            errors.append(f"enum:{key}:{value}")
        if isinstance(value, str):
            if "minLength" in spec and len(value) < spec["minLength"]:
                errors.append(f"minLength:{key}")
            if "maxLength" in spec and len(value) > spec["maxLength"]:
                errors.append(f"maxLength:{key}")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in spec and value < spec["minimum"]:
                errors.append(f"minimum:{key}")
            if "maximum" in spec and value > spec["maximum"]:
                errors.append(f"maximum:{key}")
        if "const" in spec and value != spec["const"]:
            errors.append(f"const:{key}")
    return errors


def exact_duplicate_groups(rows: list[dict[str, Any]], hash_key: str = "content_hash_sha256") -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        groups[str(row.get(hash_key) or "")].append(str(row.get("id")))
    return {h: ids for h, ids in groups.items() if h and len(ids) > 1}


def near_duplicate_pairs(rows: list[dict[str, Any]], *, threshold: float = 0.92, text_key: str = "question") -> list[dict[str, Any]]:
    pairs: list[dict[str, Any]] = []
    texts = [(str(r.get("id")), str(r.get(text_key) or "")) for r in rows]
    for i in range(len(texts)):
        for j in range(i + 1, len(texts)):
            score = jaccard(texts[i][1], texts[j][1])
            if score >= threshold:
                pairs.append({"id_a": texts[i][0], "id_b": texts[j][0], "jaccard": round(score, 4)})
    return pairs


def detect_concept_confusion(row: dict[str, Any]) -> list[str]:
    """Flag answers that conflate known confusion pairs when the question is about one side."""
    q = f"{row.get('question') or ''} {row.get('topic') or ''}".lower()
    a = (row.get("answer") or row.get("gold_answer") or "").lower()
    tags = [str(t).lower() for t in (row.get("confusion_pair_tags") or [])]
    hits: list[str] = []
    for left, right in CONCEPT_CONFUSION_PAIRS:
        left_in_q = left.replace("_", " ") in q or left in tags or left in q
        right_in_q = right.replace("_", " ") in q or right in tags or right in q
        # Comparison questions may mention both — skip if question_type is COMPARISON
        if str(row.get("question_type") or "").upper() == "COMPARISON":
            continue
        if left_in_q and not right_in_q:
            # critical if answer heavily asserts the other concept without clarifying comparison
            right_phrase = right.replace("_", " ")
            if right_phrase in a and left.replace("_", " ") not in a:
                hits.append(f"possible_confusion:{left}->{right}")
        if right_in_q and not left_in_q:
            left_phrase = left.replace("_", " ")
            if left_phrase in a and right.replace("_", " ") not in a:
                hits.append(f"possible_confusion:{right}->{left}")
    # Critical error conditions explicitly listed
    for cond in row.get("critical_error_conditions") or []:
        if "sql" in str(cond).lower() and "process" in str(cond).lower() and "process injection" in a and "sql injection" in q:
            if "sql injection" not in a:
                hits.append("critical_error_condition_triggered:sql_vs_process")
    return hits


def domain_category_balance(rows: list[dict[str, Any]], *, kind: str = "train") -> dict[str, Any]:
    cat_target = CATEGORIES_TRAIN if kind == "train" else CATEGORIES_EVAL
    cat_counts = Counter(str(r.get("category")) for r in rows)
    dom_counts = Counter(str(r.get("domain")) for r in rows)
    n = max(1, len(rows))
    return {
        "n": len(rows),
        "category_counts": dict(cat_counts),
        "domain_counts": dict(dom_counts),
        "category_shortfall_vs_target": {k: max(0, v - cat_counts.get(k, 0)) for k, v in cat_target.items()},
        "domain_share": {k: round(dom_counts.get(k, 0) / n, 4) for k in DOMAINS},
        "domain_target_share": DOMAINS,
    }


def missing_source(rows: list[dict[str, Any]]) -> list[str]:
    bad: list[str] = []
    for r in rows:
        prov = r.get("source_provenance") or {}
        if not prov.get("source_type") or not prov.get("license") or not prov.get("retrieval_date_utc"):
            bad.append(str(r.get("id")))
    return bad


def invalid_labels(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    bad: list[dict[str, str]] = []
    for r in rows:
        mg = bool((r.get("source_provenance") or {}).get("machine_generated"))
        rev = str(r.get("reviewer_status") or "")
        if mg and rev in REVIEWED_STATUSES:
            bad.append({"id": str(r.get("id")), "error": "machine_generated_marked_reviewed"})
        if rev == "researcher_reviewed" and str(r.get("annotation_status")) == "draft":
            bad.append({"id": str(r.get("id")), "error": "reviewed_but_draft_annotation"})
    return bad


def unique_ids(rows: list[dict[str, Any]]) -> list[str]:
    c = Counter(str(r.get("id")) for r in rows)
    return [i for i, n in c.items() if n > 1]


def question_hash(question: str) -> str:
    return sha256_text(question.strip().lower())


def example_content_hash(question: str, answer: str) -> str:
    return content_hash(question, answer)
