#!/usr/bin/env python3
"""Normalize OWASP BenchmarkJava expectedresults into canonical JSONL."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from _common import (
    NORMALIZED,
    PROJECT_ROOT,
    RAW,
    SCHEMA_VERSION,
    base_record,
    rel,
    setup_logging,
    sha256_file,
    utc_now,
    write_json,
    write_jsonl,
)

LOGGER = setup_logging("websec.owasp")


def find_java_for_test(src_root: Path, test_name: str) -> Path | None:
    matches = list(src_root.rglob(f"{test_name}.java"))
    return matches[0] if matches else None


def main() -> int:
    raw_root = RAW / "owasp_benchmark"
    expected = raw_root / "expectedresults-1.2.csv"
    if not expected.is_file():
        raise SystemExit(f"Missing expected results: {expected}")

    src_root = raw_root / "src" / "main" / "java"
    file_hash = sha256_file(expected)
    raw_rel = rel(expected)
    records: list[dict[str, Any]] = []

    with expected.open("r", encoding="utf-8-sig", newline="") as handle:
        first = handle.readline()
        if not first.startswith("#"):
            handle.seek(0)
        reader = csv.reader(handle)
        # header may be absent; columns: test name, category, real vulnerability, cwe
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            if len(row) < 4:
                continue
            test_name, category, real_vuln, cwe = row[0].strip(), row[1].strip(), row[2].strip(), row[3].strip()
            if test_name.lower() in {"test name", "testname"}:
                continue
            java_path = find_java_for_test(src_root, test_name) if src_root.is_dir() else None
            is_vuln = real_vuln.lower() == "true"
            cwe_id = f"CWE-{cwe}" if cwe.isdigit() else cwe
            records.append(
                base_record(
                    record_id=f"owasp-benchmark-{test_name.lower()}",
                    dataset="owasp_benchmark",
                    source_record_id=test_name,
                    task_type="web_vuln_label_lookup",
                    domain=["web_application_security", "security_assessment"],
                    input_obj={
                        "test_name": test_name,
                        "category": category,
                        "source_path": rel(java_path) if java_path else None,
                        "description": (
                            f"OWASP Benchmark test {test_name} in category {category}. "
                            f"Authoritative expected vulnerability label: {is_vuln}."
                        ),
                    },
                    finding={
                        "cwe_ids": [cwe_id] if cwe_id else [],
                        "category": category,
                        "is_vulnerable": is_vuln,
                    },
                    evidence=[
                        {
                            "evidence_type": "owasp_expectedresults",
                            "field": "expectedresults-1.2.csv",
                            "value": {
                                "test_name": test_name,
                                "category": category,
                                "real_vulnerability": is_vuln,
                                "cwe": cwe_id,
                            },
                        }
                    ],
                    labels={
                        "category": category,
                        "real_vulnerability": is_vuln,
                        "cwe": cwe_id,
                        "benchmark_version": "1.2",
                    },
                    provenance={
                        "raw_path": raw_rel,
                        "content_hash": file_hash,
                        "hash_algorithm": "sha256",
                        "license": "GPL-2.0",
                        "annotation_method": "source_extracted",
                        "review_status": "source_authoritative",
                        "source_code_path": rel(java_path) if java_path else None,
                    },
                    split="evaluation",
                )
            )

    out_dir = NORMALIZED / "owasp_benchmark"
    out_path = out_dir / "owasp_benchmark.jsonl"
    n = write_jsonl(out_path, records)
    summary = {
        "generated_at_utc": utc_now(),
        "schema_version": SCHEMA_VERSION,
        "source": raw_rel,
        "sha256": file_hash,
        "records": n,
        "with_source_path": sum(1 for r in records if r["input"].get("source_path")),
        "output": rel(out_path),
    }
    write_json(out_dir / "normalization_summary.json", summary)
    LOGGER.info("OWASP Benchmark: %s records", n)
    print(n, out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
