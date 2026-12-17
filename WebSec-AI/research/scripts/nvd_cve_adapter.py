#!/usr/bin/env python3
"""
WebSec-AI NVD CVE 2.0 feed adapter.

Uses ijson for streaming decompression/parsing so large annual feeds do not
need to be loaded entirely into memory. Raw .json.gz and .meta files are read
only. Records with the same CVE ID are consolidated; the version with the
latest lastModified date is retained and all contributing feed names are
recorded.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any


def json_default(obj: Any) -> Any:
    """ijson yields Decimal for numbers; coerce for JSON output."""
    if isinstance(obj, Decimal):
        # Prefer int when exact; otherwise float.
        if obj == obj.to_integral_value():
            return int(obj)
        return float(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")

try:
    import ijson
except ImportError:
    raise SystemExit(
        "Missing dependency 'ijson'. Install it with:\n"
        "  python -m pip install ijson"
    )

SCHEMA_VERSION = "1.0.0"
DEFAULT_ROOT = Path(r"E:\Projects\WebSec-AI")

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def text_values(items: Any, key: str = "value") -> list[str]:
    result = []
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and item.get(key) is not None:
                result.append(str(item[key]))
    return result

def extract_cvss(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    output = []
    metric_keys = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
    for key in metric_keys:
        entries = metrics.get(key, [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cvss = entry.get("cvssData", {})
            if not isinstance(cvss, dict):
                cvss = {}
            output.append({
                "metric_source": key,
                "type": entry.get("type"),
                "source": entry.get("source"),
                "base_score": cvss.get("baseScore"),
                "base_severity": cvss.get("baseSeverity") or entry.get("baseSeverity"),
                "vector_string": cvss.get("vectorString"),
                "version": cvss.get("version"),
                "exploitability_score": entry.get("exploitabilityScore"),
                "impact_score": entry.get("impactScore"),
                "raw": entry,
            })
    return output

def extract_weaknesses(cve: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for weakness in cve.get("weaknesses", []) or []:
        if not isinstance(weakness, dict):
            continue
        descriptions = weakness.get("description", [])
        result.append({
            "source": weakness.get("source"),
            "type": weakness.get("type"),
            "cwe_ids": [
                d.get("value") for d in descriptions
                if isinstance(d, dict) and isinstance(d.get("value"), str)
            ],
            "raw": weakness,
        })
    return result

def extract_descriptions(cve: dict[str, Any]) -> list[dict[str, str]]:
    result = []
    for item in cve.get("descriptions", []) or []:
        if isinstance(item, dict) and item.get("value") is not None:
            result.append({
                "lang": str(item.get("lang", "")),
                "value": str(item["value"]),
            })
    return result

def extract_references(cve: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for ref in cve.get("references", []) or []:
        if isinstance(ref, dict):
            result.append({
                "url": ref.get("url"),
                "source": ref.get("source"),
                "tags": ref.get("tags", []),
            })
    return result

def normalize(cve: dict[str, Any], feed_name: str, raw_rel: str,
              file_hash: str) -> dict[str, Any]:
    cve_id = cve.get("id")
    if not cve_id:
        raise ValueError(f"CVE object without id in {feed_name}")

    metrics = cve.get("metrics", {})
    if not isinstance(metrics, dict):
        metrics = {}

    descriptions = extract_descriptions(cve)
    en_description = next((d["value"] for d in descriptions if d["lang"] == "en"),
                          descriptions[0]["value"] if descriptions else None)

    configurations = cve.get("configurations", [])
    affected = []
    # Preserve the full configuration tree; do not flatten Boolean/CPE logic.
    for config in configurations if isinstance(configurations, list) else []:
        if isinstance(config, dict):
            affected.append(config)

    return {
        "record_id": f"nvd-{cve_id.lower()}",
        "schema_version": SCHEMA_VERSION,
        "source": {
            "dataset": "nvd_cve",
            "source_record_id": cve_id,
            "source_version": "NVD CVE API 2.0 feed",
        },
        "domain": ["general"],
        "task_type": "vulnerability_intelligence_lookup",
        "input": {
            "cve_id": cve_id,
            "description": en_description,
            "descriptions": descriptions,
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "vuln_status": cve.get("vulnStatus"),
        },
        "evidence": [
            {"evidence_type": "nvd_cvss_metric", **metric}
            for metric in extract_cvss(metrics)
        ] + [
            {"evidence_type": "nvd_reference", **ref}
            for ref in extract_references(cve)
        ],
        "finding": {
            "cve_id": cve_id,
            "weaknesses": extract_weaknesses(cve),
            "cvss": extract_cvss(metrics),
            "affected_configurations": affected,
            "vendor_comments": cve.get("vendorComments", []),
        },
        "recommendation": [],
        "labels": {
            "vuln_status": cve.get("vulnStatus"),
            "source_tags": sorted({
                tag for ref in cve.get("references", []) if isinstance(ref, dict)
                for tag in ref.get("tags", []) if isinstance(tag, str)
            }),
        },
        "provenance": {
            "raw_path": raw_rel,
            "content_hash": file_hash,
            "hash_algorithm": "sha256",
            "collection_date": datetime.now(timezone.utc).date().isoformat(),
            "feed_name": feed_name,
        },
        "split": "unassigned",
        "safety": {"authorized_lab_only": True, "execution_performed": False},
    }

def cve_timestamp(record: dict[str, Any]) -> str:
    return str(record.get("input", {}).get("last_modified") or
               record.get("input", {}).get("published") or "")

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--include-recent-modified", action="store_true",
                        help="Include recent and modified feeds in addition to yearly feeds.")
    args = parser.parse_args()

    project_root = args.project_root.resolve()
    raw_dir = project_root / "datasets/raw/nvd_cve"
    output_dir = (args.output_dir or project_root / "datasets/normalized/nvd_cve").resolve()
    if not raw_dir.is_dir():
        raise SystemExit(f"NVD raw directory not found: {raw_dir}")

    gz_files = sorted(raw_dir.glob("nvdcve-2.0-*.json.gz"))
    if not args.include_recent_modified:
        gz_files = [p for p in gz_files if p.name not in {
            "nvdcve-2.0-recent.json.gz", "nvdcve-2.0-modified.json.gz"
        }]
    if not gz_files:
        raise SystemExit(f"No NVD .json.gz feeds found in {raw_dir}")

    # Keep the newest CVE representation. Process yearly feeds first, then
    # modified/recent feeds (when opted in); timestamps decide final precedence.
    selected: dict[str, dict[str, Any]] = {}
    contributing: dict[str, set[str]] = {}
    feed_stats = {}

    for feed_path in gz_files:
        feed_name = feed_path.name
        raw_rel = feed_path.relative_to(project_root).as_posix()
        digest = sha256_file(feed_path)
        count = 0
        print(f"Reading {feed_name} ...", flush=True)

        with gzip.open(feed_path, "rb") as handle:
            # use_float=True avoids Decimal values that break json.dumps
            for item in ijson.items(handle, "vulnerabilities.item", use_float=True):
                cve = item.get("cve") if isinstance(item, dict) else None
                if not isinstance(cve, dict) or not cve.get("id"):
                    continue
                count += 1
                cve_id = cve["id"]
                record = normalize(cve, feed_name, raw_rel, digest)
                contributing.setdefault(cve_id, set()).add(feed_name)
                old = selected.get(cve_id)
                if old is None or cve_timestamp(record) >= cve_timestamp(old):
                    selected[cve_id] = record

        feed_stats[feed_name] = {
            "records_read": count,
            "sha256": digest,
            "raw_path": raw_rel,
        }
        print(f"  CVE entries read: {count:,}", flush=True)

    output_dir.mkdir(parents=True, exist_ok=True)
    ordered = [selected[key] for key in sorted(selected)]
    combined_path = output_dir / "nvd_cve.jsonl"
    with combined_path.open("w", encoding="utf-8", newline="\n") as out:
        for record in ordered:
            cve_id = record["source"]["source_record_id"]
            record["provenance"]["contributing_feeds"] = sorted(contributing[cve_id])
            out.write(
                json.dumps(
                    record,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=json_default,
                )
                + "\n"
            )

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": SCHEMA_VERSION,
        "feed_selection": "yearly_only" if not args.include_recent_modified else "yearly_plus_recent_modified",
        "feeds": feed_stats,
        "total_feed_entries": sum(x["records_read"] for x in feed_stats.values()),
        "unique_cve_records": len(ordered),
        "duplicate_cve_entries_collapsed": sum(x["records_read"] for x in feed_stats.values()) - len(ordered),
        "output": combined_path.name,
    }
    summary_path = output_dir / "normalization_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"\nUnique CVEs: {len(ordered):,}")
    print(f"Feed entries: {summary['total_feed_entries']:,}")
    print(f"Duplicate entries collapsed: {summary['duplicate_cve_entries_collapsed']:,}")
    print(f"Output: {combined_path}")
    print(f"Summary: {summary_path}")
    print("Raw gzip feeds were read only.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
