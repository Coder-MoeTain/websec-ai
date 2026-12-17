#!/usr/bin/env python3
"""Evidence-grounded CVE↔ATT&CK mapping.

Only emits mappings when ATT&CK technique IDs appear in authoritative NVD
reference URLs / tags / description text as explicit identifiers, or when
MITRE ATT&CK external references explicitly cite a CVE.

Does NOT keyword-match free text into techniques.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

from _common import (
    ATTACK_RE,
    CVE_RE,
    NORMALIZED,
    PROCESSED,
    iter_jsonl,
    rel,
    setup_logging,
    utc_now,
    write_json,
    write_jsonl,
)

LOGGER = setup_logging("websec.cve_attack")


def techniques_in_text(text: str) -> set[str]:
    return set(ATTACK_RE.findall(text or ""))


def main() -> int:
    nvd_path = NORMALIZED / "nvd_cve" / "nvd_cve.jsonl"
    mitre_files = [
        NORMALIZED / "mitre_attack" / "enterprise.jsonl",
        NORMALIZED / "mitre_attack" / "ics.jsonl",
        NORMALIZED / "mitre_attack" / "mobile.jsonl",
    ]
    if not nvd_path.is_file():
        raise SystemExit(f"Missing {nvd_path}")

    # Index MITRE objects that explicitly reference CVE IDs via external_references
    mitre_cve_links: list[dict[str, Any]] = []
    for path in mitre_files:
        if not path.is_file():
            continue
        collection = path.stem
        for _, row, err in iter_jsonl(path):
            if err or row is None:
                continue
            obj = (row.get("input") or {}).get("object") or {}
            technique_ids = []
            for ref in obj.get("external_references") or []:
                if not isinstance(ref, dict):
                    continue
                ext = ref.get("external_id")
                if isinstance(ext, str) and ATTACK_RE.fullmatch(ext):
                    technique_ids.append(ext)
                url = ref.get("url") or ""
                src_name = (ref.get("source_name") or "").lower()
                # Explicit CVE citation in external references
                for token in re.findall(r"CVE-\d{4}-\d{4,}", f"{ext or ''} {url}", flags=re.I):
                    token = token.upper()
                    if CVE_RE.match(token):
                        for tid in technique_ids or [
                            e
                            for e in (row.get("finding") or {}).get("external_ids") or []
                            if isinstance(e, str) and ATTACK_RE.fullmatch(e)
                        ]:
                            mitre_cve_links.append(
                                {
                                    "cve_id": token,
                                    "attack_id": tid,
                                    "collection": collection,
                                    "evidence_source": "mitre_external_reference",
                                    "evidence_ref": ref,
                                    "mitre_record_id": row.get("record_id"),
                                    "mapping_category": "directly_documented_relationship",
                                }
                            )

    # Scan NVD for explicit ATT&CK IDs in references/description (not fuzzy keywords)
    nvd_links: list[dict[str, Any]] = []
    scanned = 0
    for _, row, err in iter_jsonl(nvd_path):
        if err or row is None:
            continue
        scanned += 1
        cve_id = row.get("source", {}).get("source_record_id")
        if not cve_id:
            continue
        blobs: list[tuple[str, str]] = []
        desc = (row.get("input") or {}).get("description") or ""
        # Only accept technique IDs that appear near ATT&CK mention or in URL paths
        for ev in row.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            if ev.get("evidence_type") == "nvd_reference":
                url = str(ev.get("url") or "")
                tags = " ".join(ev.get("tags") or [])
                if "attack.mitre.org" in url.lower() or "att&ck" in tags.lower() or "attack" in tags.lower():
                    for tid in techniques_in_text(url):
                        blobs.append((tid, url))
        # Description: require explicit 'ATT&CK' or 'attack.mitre.org' nearby
        if "ATT&CK" in desc or "attack.mitre.org" in desc.lower() or "MITRE ATT&CK" in desc:
            for tid in techniques_in_text(desc):
                blobs.append((tid, "description"))
        for tid, src in blobs:
            nvd_links.append(
                {
                    "cve_id": cve_id,
                    "attack_id": tid,
                    "collection": "unspecified_from_nvd",
                    "evidence_source": "nvd_explicit_attack_reference",
                    "evidence_ref": src,
                    "nvd_record_id": row.get("record_id"),
                    "mapping_category": "directly_documented_relationship",
                    "provenance": row.get("provenance"),
                }
            )

    # Deduplicate mappings
    seen: set[tuple[str, str, str]] = set()
    records: list[dict[str, Any]] = []
    for item in mitre_cve_links + nvd_links:
        key = (item["cve_id"], item["attack_id"], item.get("mapping_category", ""))
        if key in seen:
            continue
        seen.add(key)
        records.append(
            {
                "mapping_id": f"cve-attack-{item['cve_id'].lower()}-{item['attack_id'].lower()}-{len(records)+1}",
                "schema_version": "1.0.0",
                "cve_id": item["cve_id"],
                "attack_id": item["attack_id"],
                "attack_collection": item.get("collection"),
                "relationship_type": "explicit_reference",
                "mapping_method": item.get("evidence_source"),
                "mapping_category": item.get("mapping_category"),
                "confidence": None,
                "confidence_note": "Explicit reference only; not a predictive confidence",
                "review_status": "source_authoritative"
                if item.get("mapping_category") == "directly_documented_relationship"
                else "needs_review",
                "evidence": {
                    "evidence_source": item.get("evidence_source"),
                    "evidence_ref": item.get("evidence_ref"),
                    "mitre_record_id": item.get("mitre_record_id"),
                    "nvd_record_id": item.get("nvd_record_id"),
                },
                "generated_at_utc": utc_now(),
            }
        )

    out_dir = PROCESSED / "cve_cwe_attack"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "cve_attack_mapping.jsonl"
    write_jsonl(out_path, records)

    by_cat = Counter(r["mapping_category"] for r in records)
    summary = {
        "generated_at_utc": utc_now(),
        "nvd_records_scanned": scanned,
        "mitre_explicit_cve_links": len(mitre_cve_links),
        "nvd_explicit_attack_links": len(nvd_links),
        "unique_mappings": len(records),
        "by_category": dict(by_cat),
        "categories_defined": [
            "directly_documented_relationship",
            "evidence_supported_analytical_relationship",
            "candidate_relationship_requiring_review",
            "no_verified_relationship",
        ],
        "policy": (
            "No keyword-only mappings. Absence of mappings is an acceptable research result."
        ),
        "output": rel(out_path),
    }
    write_json(out_dir / "cve_attack_mapping_summary.json", summary)
    (out_dir / "cve_attack_mapping_report.md").write_text(
        "# CVE–ATT&CK Mapping Report\n\n"
        f"- Unique explicit mappings: **{len(records):,}**\n"
        f"- From MITRE external CVE refs: **{len(mitre_cve_links):,}** (pre-dedup)\n"
        f"- From NVD explicit ATT&CK refs: **{len(nvd_links):,}** (pre-dedup)\n"
        "- No fuzzy/keyword mappings were created.\n"
        "- Unmapped CVEs remain **no_verified_relationship** (default).\n",
        encoding="utf-8",
    )
    LOGGER.info("CVE-ATT&CK explicit mappings: %s", len(records))
    print(len(records), out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
