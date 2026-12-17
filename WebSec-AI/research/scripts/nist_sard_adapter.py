#!/usr/bin/env python3
"""Index NIST SARD Juliet Java testcases into JSONL (metadata + provenance paths).

Does not treat antbuild/generated duplicates as independent training examples.
Full source bodies are referenced by path; short excerpts included for small files.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from _common import (
    NORMALIZED,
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

LOGGER = setup_logging("websec.sard")
CWE_DIR_RE = re.compile(r"^(CWE\d+)_")


def cwe_from_path(path: Path) -> str | None:
    for part in path.parts:
        m = CWE_DIR_RE.match(part)
        if m:
            return f"CWE-{m.group(1).replace('CWE', '')}"
    return None


def is_generated_asset(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    name = path.name.lower()
    if "antbuild" in parts:
        return True
    if name in {"web.xml", "build.xml", "main.java", "servletmain.java"}:
        return True
    if name.endswith((".class", ".jar")):
        return True
    return False


def main() -> int:
    root = RAW / "nist_sard" / "juliet-java-v1-3"
    if not root.is_dir():
        candidates = list((RAW / "nist_sard").glob("juliet*"))
        if not candidates:
            raise SystemExit("Juliet Java tree not found under datasets/raw/nist_sard")
        root = candidates[0]

    java_root = root / "Java" / "src" / "testcases"
    if not java_root.is_dir():
        java_root = root

    records: list[dict[str, Any]] = []
    skipped_generated = 0
    family_counts: Counter[str] = Counter()

    for path in sorted(java_root.rglob("*.java")):
        if is_generated_asset(path):
            skipped_generated += 1
            continue
        cwe = cwe_from_path(path) or "unknown"
        family = next((part for part in path.parts if part.startswith("CWE")), path.parent.name)
        family_counts[family] += 1
        try:
            size = path.stat().st_size
            file_hash = sha256_file(path)
        except OSError:
            size = 0
            file_hash = "unavailable"
        excerpt = None
        if 0 < size <= 32_000:
            try:
                excerpt = path.read_text(encoding="utf-8", errors="replace")[:2000]
            except OSError:
                excerpt = None

        records.append(
            base_record(
                record_id=f"sard-juliet-{file_hash[:20]}",
                dataset="nist_sard",
                source_record_id=rel(path),
                task_type="sast_testcase_index",
                domain=["web_application_security", "security_assessment"],
                input_obj={
                    "language": "java",
                    "path": rel(path),
                    "family": family,
                    "excerpt": excerpt,
                    "description": f"Juliet Java testcase file under {family} ({cwe}).",
                },
                finding={"cwe_ids": [cwe] if cwe != "unknown" else [], "family": family},
                labels={"cwe": cwe, "family": family, "generated_asset": False},
                evidence=[{"evidence_type": "source_path", "path": rel(path)}],
                provenance={
                    "raw_path": rel(path),
                    "content_hash": file_hash,
                    "hash_algorithm": "sha256",
                    "annotation_method": "source_extracted",
                    "review_status": "unreviewed",
                    "group_key": family,
                    "license": "Check NIST SARD / Juliet terms",
                },
                split="unassigned",
            )
        )

    out_dir = NORMALIZED / "nist_sard"
    out_path = out_dir / "nist_sard_juliet_java.jsonl"
    n = write_jsonl(out_path, records)
    summary = {
        "generated_at_utc": utc_now(),
        "schema_version": SCHEMA_VERSION,
        "source_root": rel(root),
        "java_records": n,
        "skipped_generated_assets": skipped_generated,
        "families": len(family_counts),
        "top_families": family_counts.most_common(20),
        "policy": "antbuild/generated assets excluded from independent examples",
        "output": rel(out_path),
    }
    write_json(out_dir / "normalization_summary.json", summary)
    LOGGER.info("SARD Juliet Java indexed: %s (skipped generated %s)", n, skipped_generated)
    print(n, skipped_generated, out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
