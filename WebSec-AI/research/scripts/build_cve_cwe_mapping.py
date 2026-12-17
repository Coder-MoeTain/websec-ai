#!/usr/bin/env python3
"""Extract CVE→CWE mappings directly from normalized NVD records (no guessing)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from _common import (
    CWE_RE,
    NORMALIZED,
    PROCESSED,
    iter_jsonl,
    rel,
    setup_logging,
    utc_now,
    write_json,
    write_jsonl,
)

LOGGER = setup_logging("websec.cve_cwe")


def extract_cwes(finding: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for weakness in finding.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for cwe in weakness.get("cwe_ids") or []:
            if not isinstance(cwe, str):
                continue
            value = cwe.strip()
            if value.upper().startswith("CWE-") and not CWE_RE.match(value.upper().replace("cwe", "CWE")):
                # allow CWE-79 style; normalize
                pass
            out.append(
                {
                    "cwe_id": value,
                    "weakness_source": weakness.get("source"),
                    "weakness_type": weakness.get("type"),
                    "raw_weakness": weakness,
                }
            )
    return out


def main() -> int:
    src = NORMALIZED / "nvd_cve" / "nvd_cve.jsonl"
    if not src.is_file():
        raise SystemExit(f"Missing {src}")

    out_dir = PROCESSED / "cve_cwe_attack"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "cve_cwe_mapping.jsonl"

    records: list[dict[str, Any]] = []
    cve_with = 0
    cve_without = 0
    cwe_counts: Counter[str] = Counter()
    invalid_cwe = 0

    for line_no, row, err in iter_jsonl(src):
        if err or row is None:
            continue
        cve_id = row.get("source", {}).get("source_record_id") or row.get("input", {}).get("cve_id")
        if not cve_id:
            continue
        extracted = extract_cwes(row.get("finding") or {})
        if not extracted:
            cve_without += 1
            continue
        cve_with += 1
        for item in extracted:
            cwe_id = item["cwe_id"]
            ok = bool(CWE_RE.match(cwe_id)) or cwe_id.upper() in {"NVD-CWE-NOINFO", "NVD-CWE-OTHER"}
            if not ok and not cwe_id.upper().startswith("CWE-"):
                invalid_cwe += 1
            cwe_counts[cwe_id] += 1
            records.append(
                {
                    "mapping_id": f"cve-cwe-{cve_id.lower()}-{cwe_id.lower()}-{len(records)+1}",
                    "schema_version": "1.0.0",
                    "cve_id": cve_id,
                    "cwe_id": cwe_id,
                    "relationship_type": "nvd_weakness",
                    "mapping_method": "direct_source_extraction",
                    "confidence": None,
                    "confidence_note": "Direct NVD field; not a model confidence score",
                    "review_status": "source_authoritative",
                    "evidence": {
                        "weakness_source": item.get("weakness_source"),
                        "weakness_type": item.get("weakness_type"),
                        "raw_weakness": item.get("raw_weakness"),
                    },
                    "provenance": {
                        "dataset": "nvd_cve",
                        "raw_path": (row.get("provenance") or {}).get("raw_path"),
                        "content_hash": (row.get("provenance") or {}).get("content_hash"),
                        "source_record_id": cve_id,
                        "nvd_record_id": row.get("record_id"),
                    },
                    "generated_at_utc": utc_now(),
                }
            )

    write_jsonl(out_path, records)
    summary = {
        "generated_at_utc": utc_now(),
        "source": rel(src),
        "mapping_records": len(records),
        "cves_with_cwe": cve_with,
        "cves_without_cwe": cve_without,
        "invalid_or_nonstandard_cwe_tokens": invalid_cwe,
        "top_cwes": cwe_counts.most_common(30),
        "output": rel(out_path),
        "policy": "No CWE IDs invented from descriptions.",
    }
    write_json(out_dir / "cve_cwe_mapping_summary.json", summary)
    (out_dir / "cve_cwe_mapping_report.md").write_text(
        "# CVE–CWE Mapping Report\n\n"
        f"- Source: `{rel(src)}`\n"
        f"- Mapping records: **{len(records):,}**\n"
        f"- CVEs with ≥1 CWE: **{cve_with:,}**\n"
        f"- CVEs without CWE: **{cve_without:,}**\n"
        f"- Method: `direct_source_extraction` from NVD weakness fields\n"
        "- Confidence: **null** (provenance, not model score)\n",
        encoding="utf-8",
    )
    LOGGER.info("CVE-CWE mappings: %s", len(records))
    print(len(records), out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
