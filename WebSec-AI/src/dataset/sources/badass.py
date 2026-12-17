"""Collect labeled vulnerable/fixed pairs from the BADASS security benchmark.

BADASS (MIT) ships executable labs with catalog metadata that names the CWE and
points at vulnerable and corrected source files. Labels come from that catalog
pairing, not from invented findings. Cases outside the ten-CWE taxonomy are skipped.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.constants import CWE_NAMES, REMEDIATION
from src.dataset.records import make_record

SOURCE_NAME = "badass"
CATALOG_NAME = "catalog/cases.json"
LANGUAGE_MAP = {
    "python": "python",
    "cgi": "python",
    "rest-api": "python",
    "node": "javascript",
    "php": "php",
}


def collect_badass(root: Path, commit: str | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    catalog_path = root / CATALOG_NAME
    if not catalog_path.is_file():
        raise FileNotFoundError(f"BADASS catalog was not found at {catalog_path}")
    cases = json.loads(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(cases, list):
        raise ValueError("BADASS catalog/cases.json must be a JSON array")

    records: list[dict[str, Any]] = []
    skipped_language = 0
    skipped_cwe = 0
    missing_files = 0
    used_case_ids: list[str] = []

    for case in cases:
        if not isinstance(case, dict):
            continue
        mapped_language = LANGUAGE_MAP.get(str(case.get("language") or ""))
        if mapped_language is None:
            skipped_language += 1
            continue
        cwe_id = _primary_cwe(case.get("cwe") or [])
        if cwe_id is None:
            skipped_cwe += 1
            continue
        case_id = str(case.get("id") or "").strip()
        vulnerable_rel = str(case.get("vulnerable") or "").strip()
        fixed_rel = str(case.get("fixed") or "").strip()
        if not case_id or not vulnerable_rel or not fixed_rel:
            skipped_cwe += 1
            continue
        vulnerable_path = root / vulnerable_rel
        fixed_path = root / fixed_rel
        if not vulnerable_path.is_file() or not fixed_path.is_file():
            missing_files += 1
            continue
        vulnerable_code = vulnerable_path.read_text(encoding="utf-8", errors="replace")
        fixed_code = fixed_path.read_text(encoding="utf-8", errors="replace")
        if not vulnerable_code.strip() or not fixed_code.strip():
            missing_files += 1
            continue
        description = str(case.get("description") or "").strip() or f"BADASS case {case_id}"
        remediation = str(case.get("remediation") or "").strip() or REMEDIATION[cwe_id]
        family_id = f"badass:{case_id}"
        used_case_ids.append(case_id)
        records.append(
            _pair_record(
                case_id=case_id,
                variant="vulnerable",
                label=1,
                language=mapped_language,
                cwe_id=cwe_id,
                source_code=vulnerable_code,
                relative_path=vulnerable_rel,
                description=description,
                remediation=remediation,
                commit=commit,
                family_id=family_id,
            )
        )
        records.append(
            _pair_record(
                case_id=case_id,
                variant="fixed",
                label=0,
                language=mapped_language,
                cwe_id=cwe_id,
                source_code=fixed_code,
                relative_path=fixed_rel,
                description=description,
                remediation=remediation,
                commit=commit,
                family_id=family_id,
            )
        )

    summary = {
        "name": SOURCE_NAME,
        "records": len(records),
        "cases_used": len(used_case_ids),
        "skipped_language": skipped_language,
        "skipped_cwe": skipped_cwe,
        "missing_files": missing_files,
        "languages": sorted({record["language"] for record in records}),
        "cwes": sorted({record["cwe_id"] for record in records}),
        "commit": commit,
        "note": (
            "Labels come from BADASS catalog vulnerable/fixed pairing. "
            "This is a benchmark suite, not real-world production code. "
            "Authored WebSec synthetic pairs remain separately marked synthetic."
        ),
    }
    return records, summary


def _primary_cwe(values: Any) -> str | None:
    if not isinstance(values, list):
        return None
    for value in values:
        text = str(value).strip().upper()
        if not text.startswith("CWE-"):
            if text.isdigit():
                text = f"CWE-{int(text)}"
            else:
                continue
        if text in CWE_NAMES:
            return text
    return None


def _pair_record(
    *,
    case_id: str,
    variant: str,
    label: int,
    language: str,
    cwe_id: str,
    source_code: str,
    relative_path: str,
    description: str,
    remediation: str,
    commit: str | None,
    family_id: str,
) -> dict[str, Any]:
    slug = case_id.replace("/", "-")
    explanation = (
        f"BADASS catalog case '{case_id}' lists {cwe_id}. "
        f"This record is the catalog '{variant}' variant. "
        f"Catalog description: {description[:400]}. "
        "The binary label is the vulnerable/fixed pairing from the catalog, not a new audit."
    )
    ref = (
        f"https://github.com/omnia-projetcs/BADASS/blob/{commit or 'main'}/{relative_path}"
        if relative_path
        else "https://github.com/omnia-projetcs/BADASS"
    )
    return make_record(
        sample_id=f"badass-{slug}-{variant}",
        language=language,
        cwe_id=cwe_id,
        label=label,
        source_code=source_code,
        explanation=explanation,
        remediation=remediation,
        provenance_source=SOURCE_NAME,
        source_reference=ref,
        validation_status="benchmark_label",
        validation_method="badass_catalog_vulnerable_fixed_pair",
        project_id=f"badass:{case_id.split('/')[0]}",
        group_id=family_id,
        supervision_eligible=True,
        pair_id=family_id,
        synthetic=False,
        extra_provenance={
            "license": "MIT",
            "commit": commit,
            "benchmark_suite": "BADASS",
            "badass_case_id": case_id,
            "badass_variant": variant,
            "file": relative_path,
            "real_world": False,
            "family_id": family_id,
            "label_scope": "file",
        },
    )
