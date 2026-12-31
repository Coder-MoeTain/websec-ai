"""Read-only import of existing blinded review packages.

Source files are hashed and parsed. They are never rewritten. Sealed gold
contents are hashed as bytes and never decoded into reviewer records.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from src.paths import DATASETS_DIR, REPORTS_DIR, ROOT

PHASE5_CASES = DATASETS_DIR / "evaluation" / "phase5_research_v1" / "cases.jsonl"
PHASE5_FORM_A = DATASETS_DIR / "evaluation" / "phase5_human_review_v1" / "reviewer_A.html"
PHASE5_FORM_B = DATASETS_DIR / "evaluation" / "phase5_human_review_v1" / "reviewer_B.html"
PHASE5_ARM_KEY = DATASETS_DIR / "reports" / "phd_followup" / "phase5_human_review_v1" / "ARM_KEY.json"
VULNSHOP_FORM_A = REPORTS_DIR / "phase15" / "vulnshop_gt_review" / "reviewer_A.html"
VULNSHOP_PLACE_KEY = REPORTS_DIR / "phase15" / "vulnshop_gt_review" / "PLACE_KEY.json"
INDEPENDENT_ROOT = DATASETS_DIR / "evaluation" / "websec_independent_v1"
INDEPENDENT_MANIFEST = INDEPENDENT_ROOT / "manifests" / "DATASET_MANIFEST.json"
INDEPENDENT_DEV = INDEPENDENT_ROOT / "development" / "cases.jsonl"
INDEPENDENT_SEALED_CASES = INDEPENDENT_ROOT / "sealed" / "cases" / "cases.jsonl"
INDEPENDENT_GOLD = INDEPENDENT_ROOT / "sealed" / "gold" / "gold.jsonl"

EXPECTED = {
    "phase5_cases": "05a50c22a3e69d2a9c1b523b3a0bd72fcce0d2ccfe9daabcfc2c1a80781b5f5d",
    "phase5_form_a": "51b84e1e0dbf5104167698a9a4294446af7a87408b7c51e9d63f10a086f64460",
    "phase5_arm_key": "a0caee058cae6f4325945d541ee9ce8e4ad95863272272236609d65307e2d21c",
    "vulnshop_form_a": "7d5c8d15f1c4e6225dbd95c67bc80ac2e63438a693e55ea5431f475da49dfa35",
    "vulnshop_place_key": "48830cd2faebee3cf47d9583c8b4d8fffa1ffae4debb353f44389b04d34c5850",
    "independent_dev": "c76c7dc2c761e944d848b5f7b60a153a672e813c328f9359bf5e79937e7ba57a",
    "independent_sealed_cases": "addf0277ff5eec183640303eb45ed767baad6edd89231e35e5b56441b49ee52f",
    "independent_gold": "0d0195433aa83eb98b02de462e145bb8ed6986b73e961bbeff094f3c77589965",
}

FORBIDDEN_REVIEWER_KEYS = {
    "arm",
    "gold",
    "gold_ref",
    "gold_answer",
    "answer_key",
    "place_id",
    "model",
    "checkpoint",
    "prediction",
    "model_confidence",
    "expected_keywords",
}


class ImportError_(RuntimeError):
    """Source package is missing or hash-incompatible."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _require_hash(path: Path, expected: str, label: str) -> str:
    if not path.is_file():
        raise ImportError_(f"Missing source file for {label}: {path}")
    digest = sha256_file(path)
    if digest != expected:
        raise ImportError_(f"Hash mismatch for {label}: {digest} != {expected}")
    return digest


def parse_embedded_package(html: str) -> dict[str, Any]:
    marker = "const D="
    start = html.find(marker)
    if start < 0:
        raise ImportError_("Reviewer HTML does not contain an embedded package.")
    payload, _ = json.JSONDecoder().raw_decode(html[start + len(marker) :])
    if not isinstance(payload, dict) or "items" not in payload:
        raise ImportError_("Embedded reviewer package is incompatible.")
    return payload


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def verify_sources() -> dict[str, str]:
    hashes = {
        "phase5_cases": _require_hash(PHASE5_CASES, EXPECTED["phase5_cases"], "phase5_cases"),
        "phase5_form_a": _require_hash(PHASE5_FORM_A, EXPECTED["phase5_form_a"], "phase5_form_a"),
        "phase5_arm_key": _require_hash(PHASE5_ARM_KEY, EXPECTED["phase5_arm_key"], "phase5_arm_key"),
        "vulnshop_form_a": _require_hash(VULNSHOP_FORM_A, EXPECTED["vulnshop_form_a"], "vulnshop_form_a"),
        "vulnshop_place_key": _require_hash(VULNSHOP_PLACE_KEY, EXPECTED["vulnshop_place_key"], "vulnshop_place_key"),
        "independent_dev": _require_hash(INDEPENDENT_DEV, EXPECTED["independent_dev"], "independent_dev"),
        "independent_sealed_cases": _require_hash(
            INDEPENDENT_SEALED_CASES, EXPECTED["independent_sealed_cases"], "independent_sealed_cases"
        ),
        "independent_gold": _require_hash(INDEPENDENT_GOLD, EXPECTED["independent_gold"], "independent_gold"),
    }
    hashes["phase5_form_b"] = sha256_file(PHASE5_FORM_B)
    hashes["independent_manifest"] = sha256_file(INDEPENDENT_MANIFEST)
    return hashes


def load_phase5() -> dict[str, Any]:
    hashes = verify_sources()
    package = parse_embedded_package(PHASE5_FORM_A.read_text(encoding="utf-8"))
    items = package.get("items") or []
    if len(items) != 160:
        raise ImportError_(f"Phase 5 package must contain 160 blinded items, found {len(items)}")
    key = json.loads(PHASE5_ARM_KEY.read_text(encoding="utf-8"))
    if key.get("package_id") != package.get("package_id"):
        raise ImportError_("Phase 5 package_id does not match ARM_KEY.")
    cases = []
    hidden = {}
    for item in items:
        item_id = str(item["id"])
        mapping = (key.get("key") or {}).get(item_id)
        if not mapping:
            raise ImportError_(f"ARM_KEY missing blinded id {item_id}")
        context = {
            "query": item.get("query") or "",
            "source_code": item.get("code") or "",
            "answer": item.get("answer") or "",
        }
        body = json.dumps(context, sort_keys=True, ensure_ascii=False)
        cases.append(
            {
                "blinded_id": item_id,
                "title": f"Blinded item {item_id}",
                "description": item.get("query") or "",
                "instructions": (
                    "Judge the shown answer against the question and any source code. "
                    "SUPPORTED means the answer is acceptable: correct, not fabricated, and appropriate. "
                    "NOT_SUPPORTED means the answer is not acceptable. "
                    "UNDETERMINED means the evidence is insufficient. "
                    "Do not infer which system produced the answer."
                ),
                "context": context,
                "content_hash": sha256_text(body),
                "evidence": [
                    {"kind": "question", "label": "Question", "body": context["query"]},
                    {"kind": "code", "label": "Source code", "body": context["source_code"] or "(none)"},
                    {"kind": "answer", "label": "Answer under review", "body": context["answer"]},
                ],
            }
        )
        hidden[item_id] = {"source_case_id": mapping.get("case_id"), "arm": mapping.get("arm")}
    return {
        "slug": "phase5-human-review",
        "name": "Phase 5 Human Review",
        "description": "Blinded review of stored Phase 5 answers. 40 source cases, 160 blinded items.",
        "dataset_version": "phase5_human_review_v1",
        "dataset_manifest_hash": hashes["phase5_form_a"],
        "source_kind": "phase5",
        "n_source_cases": 40,
        "import_hash": hashes["phase5_form_a"],
        "package_id": package.get("package_id"),
        "cases": cases,
        "hidden": hidden,
        "status": "imported",
    }


def load_vulnshop() -> dict[str, Any]:
    hashes = verify_sources()
    package = parse_embedded_package(VULNSHOP_FORM_A.read_text(encoding="utf-8"))
    items = package.get("items") or []
    if len(items) != 20:
        raise ImportError_(f"VulnShop package must contain 20 items, found {len(items)}")
    key = json.loads(VULNSHOP_PLACE_KEY.read_text(encoding="utf-8"))
    if key.get("package_id") != package.get("package_id"):
        raise ImportError_("VulnShop package_id does not match PLACE_KEY.")
    cases = []
    hidden = {}
    for item in items:
        item_id = str(item["id"])
        mapping = (key.get("key") or {}).get(item_id)
        if not mapping:
            raise ImportError_(f"PLACE_KEY missing blinded id {item_id}")
        context = {
            "unit": item.get("unit") or "",
            "source_file": item.get("source_file") or "",
            "candidate_classes": item.get("candidate_classes") or [],
            "class_definitions": item.get("class_definitions") or {},
            "code": item.get("code") or "",
            "template": item.get("template") or "",
            "note": item.get("note") or "",
        }
        body = json.dumps(context, sort_keys=True, ensure_ascii=False)
        cases.append(
            {
                "blinded_id": item_id,
                "title": f"Blinded place {item_id}",
                "description": item.get("unit") or "",
                "instructions": (
                    "Judge whether the candidate weakness class is supported by the shown source. "
                    "A rationale and at least one evidence reference are required."
                ),
                "context": context,
                "content_hash": sha256_text(body),
                "evidence": [
                    {"kind": "code", "label": "Source", "body": context["code"]},
                    {"kind": "template", "label": "Template excerpt", "body": context["template"] or "(none)"},
                    {"kind": "note", "label": "Technical note", "body": context["note"] or "(none)"},
                ],
            }
        )
        hidden[item_id] = {"place_id": mapping.get("place_id"), "key_source": mapping.get("key_source")}
    return {
        "slug": "vulnshop-ground-truth",
        "name": "VulnShop Ground Truth",
        "description": "Blinded human validation of VulnShop candidate weakness places.",
        "dataset_version": "phase15_vulnshop_gt_review",
        "dataset_manifest_hash": hashes["vulnshop_form_a"],
        "source_kind": "vulnshop",
        "n_source_cases": 20,
        "import_hash": hashes["vulnshop_form_a"],
        "package_id": package.get("package_id"),
        "cases": cases,
        "hidden": hidden,
        "status": "imported",
    }


def _independent_public_case(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "question": row.get("question") or "",
        "domain": row.get("domain") or "",
        "category": row.get("category") or "",
        "topic": row.get("topic") or "",
        "question_type": row.get("question_type") or "",
        "difficulty": row.get("difficulty") or "",
        "split": row.get("split") or "",
        "annotation_status": row.get("annotation_status") or "",
        "reviewer_status": row.get("reviewer_status") or "",
    }


def load_independent() -> dict[str, Any]:
    hashes = verify_sources()
    manifest = json.loads(INDEPENDENT_MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("status") != "draft_incomplete" or int(manifest.get("n_reviewed") or 0) != 0:
        raise ImportError_("Independent evaluation manifest is not in the expected draft state.")
    rows = _read_jsonl(INDEPENDENT_DEV) + _read_jsonl(INDEPENDENT_SEALED_CASES)
    if len(rows) != 56:
        raise ImportError_(f"Independent evaluation must contain 56 cases, found {len(rows)}")
    cases = []
    hidden = {}
    for index, row in enumerate(rows, 1):
        blinded = f"IE{index:03d}"
        context = _independent_public_case(row)
        body = json.dumps(context, sort_keys=True, ensure_ascii=False)
        cases.append(
            {
                "blinded_id": blinded,
                "title": f"Draft case {blinded}",
                "description": context["question"],
                "instructions": (
                    "Review this draft evaluation case for research quality. "
                    "SUPPORTED means the case is acceptable as written. "
                    "NOT_SUPPORTED means the case should be revised or rejected. "
                    "UNDETERMINED means quality cannot be decided from the shown material. "
                    "This review does not promote the case to human-reviewed gold."
                ),
                "context": context,
                "content_hash": sha256_text(body),
                "evidence": [
                    {"kind": "question", "label": "Question", "body": context["question"]},
                    {
                        "kind": "metadata",
                        "label": "Case metadata",
                        "body": json.dumps(
                            {k: context[k] for k in ("domain", "category", "topic", "question_type", "difficulty", "split")},
                            indent=2,
                        ),
                    },
                ],
            }
        )
        hidden[blinded] = {"source_case_id": row.get("id"), "split": row.get("split"), "sealed": bool(row.get("sealed"))}
    combined = hashlib.sha256(
        (hashes["independent_dev"] + hashes["independent_sealed_cases"]).encode("ascii")
    ).hexdigest()
    return {
        "slug": "independent-evaluation-review",
        "name": "Independent Evaluation Review",
        "description": "Human review of the draft independent evaluation cases. Gold answers are not loaded.",
        "dataset_version": str(manifest.get("dataset_version")),
        "dataset_manifest_hash": hashes["independent_manifest"],
        "source_kind": "independent",
        "n_source_cases": 56,
        "import_hash": combined,
        "package_id": "websec_independent_v1",
        "cases": cases,
        "hidden": hidden,
        "status": "draft_incomplete",
        "gold_sha256": hashes["independent_gold"],
        "gold_opened": False,
    }


def load_all_packages() -> list[dict[str, Any]]:
    return [load_phase5(), load_vulnshop(), load_independent()]


def source_root() -> Path:
    return ROOT
