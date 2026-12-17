"""Quality checks for WebSec-Dataset v2.

The audit reads records and writes reports. It does not delete rows and it
does not invent labels.
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from src.constants import CWE_NAMES, LANGUAGES
from src.dataset.code_norm import normalize_code
from src.dataset.schema_v2 import VERIFICATION_STATES, supervised_v2, validate_v2
from src.io_utils import iter_jsonl, sha256_text, write_json, write_jsonl
from src.paths import DATA_DIR, REPORTS_DIR

REPORT_DIR = REPORTS_DIR / "dataset"


def audit(records_path: Path | None = None, report_dir: Path | None = None) -> dict[str, Any]:
    records_path = records_path or (DATA_DIR / "v2" / "records.jsonl")
    report_dir = report_dir or REPORT_DIR
    records = [record for _, record, error in iter_jsonl(records_path) if record and not error]
    findings = [_findings(record) for record in records]
    conflicts = [record for record in records if record["verification_status"] == "conflicting"]
    duplicate_rows = _duplicate_rows(records)
    summary = _summary(records, findings, duplicate_rows)
    report_dir.mkdir(parents=True, exist_ok=True)
    write_json(report_dir / "dataset_quality_report.json", summary)
    _write_statistics(report_dir / "dataset_statistics.csv", records)
    write_json(report_dir / "language_coverage_report.json", _language_report(records))
    write_json(report_dir / "cwe_coverage_report.json", _cwe_report(records))
    write_json(report_dir / "provenance_report.json", _provenance_report(records))
    _write_duplicates(report_dir / "duplicate_report.csv", duplicate_rows)
    write_jsonl(
        report_dir / "conflicting_labels.jsonl",
        [
            {
                "sample_id": record["sample_id"],
                "original_sample_id": record["original_sample_id"],
                "language": record["language"],
                "cwe_labels": record["cwe_labels"],
                "vulnerability_label": record["vulnerability_label"],
            }
            for record in conflicts
        ],
    )
    (report_dir / "verification_report.md").write_text(_verification_markdown(summary), encoding="utf-8")
    summary["report_dir"] = str(report_dir)
    return summary


def _findings(record: dict[str, Any]) -> list[str]:
    reasons = validate_v2(record)
    if record["language"] not in LANGUAGES:
        reasons.append("invalid language")
    for cwe_id in record["cwe_labels"]:
        if cwe_id not in CWE_NAMES:
            reasons.append("invalid cwe")
    if record["vulnerability_label"] not in (0, 1, None):
        reasons.append("invalid label")
    if record["provenance_type"] not in {"public_benchmark", "public_repository", "synthetic", "manually_reviewed"}:
        reasons.append("incorrect provenance")
    if record["verification_status"] not in VERIFICATION_STATES:
        reasons.append("invalid verification")
    if record["license"] in {None, ""} and record["provenance_type"] != "synthetic":
        reasons.append("license not recorded on the record")
    location = record.get("code_location")
    if record["vulnerability_label"] == 1 and not location:
        reasons.append("missing source location for a vulnerable record")
    if record["cwe_labels"] and record["cwe_labels"][0] in {"CWE-287", "CWE-862"} and record["verification_status"] == "verified":
        reasons.append("authentication or authorization marked verified from a single snippet")
    return reasons


def _duplicate_rows(records: list[dict[str, Any]]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    seen: dict[tuple[str, str], list[str]] = defaultdict(list)
    splits = {record["sample_id"]: str(record.get("split") or "unassigned") for record in records}
    for record in records:
        code = record["source_code"]
        normalized = normalize_code(code, record["language"])
        keys = {
            "exact": sha256_text(code),
            "normalized": sha256_text(normalized["normalized"]),
            "structural": sha256_text(normalized["skeleton"]),
        }
        near = (record.get("legacy") or {}).get("near_duplicate_cluster_id")
        if near:
            keys["near"] = str(near)
        for kind, key in keys.items():
            seen[(kind, key)].append(record["sample_id"])
    for (kind, key), sample_ids in seen.items():
        if len(sample_ids) < 2:
            continue
        places = sorted({splits.get(sample_id, "unassigned") for sample_id in sample_ids})
        rows.append(
            {
                "kind": kind,
                "cluster_key": key,
                "size": str(len(sample_ids)),
                "sample_ids": " ".join(sample_ids[:12]),
                "splits": " ".join(places),
            }
        )
    return rows


def _summary(records: list[dict[str, Any]], findings: list[list[str]], duplicate_rows: list[dict[str, str]]) -> dict[str, Any]:
    finding_counts = Counter(reason for reasons in findings for reason in reasons)
    supervised = [record for record in records if supervised_v2(record)]
    return {
        "records": len(records),
        "schema_failures": sum(1 for reasons in findings if any(reason.startswith("missing") or reason.startswith("unsupported") for reason in reasons)),
        "finding_counts": dict(finding_counts),
        "supervised_records": len(supervised),
        "synthetic_records": sum(1 for record in records if record.get("synthetic")),
        "verification": dict(Counter(record["verification_status"] for record in records)),
        "duplicate_clusters": dict(Counter(row["kind"] for row in duplicate_rows)),
        "records_removed": 0,
    }


def _language_report(records: list[dict[str, Any]]) -> dict[str, Any]:
    report: dict[str, Any] = {}
    for language in LANGUAGES:
        rows = [record for record in records if record["language"] == language]
        supervised = [record for record in rows if supervised_v2(record)]
        report[language] = {
            "records": len(rows),
            "supervised": len(supervised),
            "synthetic": sum(1 for record in rows if record.get("synthetic")),
            "by_split": dict(Counter(record.get("split") or "unassigned" for record in supervised)),
            "independent_non_synthetic": sum(1 for record in supervised if not record.get("synthetic")),
        }
    return report


def _cwe_report(records: list[dict[str, Any]]) -> dict[str, Any]:
    report: dict[str, Any] = {}
    supervised = [record for record in records if supervised_v2(record)]
    for cwe_id, name in CWE_NAMES.items():
        rows = [record for record in supervised if cwe_id in record["cwe_labels"]]
        by_split = Counter(record.get("split") or "unassigned" for record in rows)
        report[cwe_id] = {
            "name": name,
            "supervised": len(rows),
            "by_split": dict(by_split),
            "test_records": by_split.get("test", 0),
            "multi_label_records": sum(1 for record in rows if len(record["cwe_labels"]) > 1),
        }
    return report


def _provenance_report(records: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        grouped[str(record["source_repository"])].append(record)
    sources = []
    for name, rows in sorted(grouped.items()):
        licenses = sorted({str(record.get("license")) for record in rows})
        sources.append(
            {
                "source_repository": name,
                "records": len(rows),
                "provenance_type": sorted({record["provenance_type"] for record in rows}),
                "licenses": licenses,
                "revisions": sorted({str(record.get("source_revision")) for record in rows if record.get("source_revision")}),
            }
        )
    return {"sources": sources, "synthetic": sum(1 for record in records if record.get("synthetic"))}


def _write_statistics(path: Path, records: list[dict[str, Any]]) -> None:
    rows = [{"dimension": "records", "key": "all", "count": str(len(records))}]
    for language, count in sorted(Counter(record["language"] for record in records).items()):
        rows.append({"dimension": "language", "key": language, "count": str(count)})
    for record in records:
        for cwe_id in record["cwe_labels"] or ["unknown"]:
            rows.append({"dimension": "cwe_row", "key": cwe_id, "count": "1"})
    collapsed: dict[tuple[str, str], int] = defaultdict(int)
    for row in rows:
        if row["dimension"] == "cwe_row":
            collapsed[("cwe", row["key"])] += 1
        else:
            collapsed[(row["dimension"], row["key"])] += int(row["count"]) if row["dimension"] != "records" else 0
    output = [{"dimension": "records", "key": "all", "count": str(len(records))}]
    output.extend({"dimension": key[0], "key": key[1], "count": str(value)} for key, value in sorted(collapsed.items()) if key[0] != "records")
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["dimension", "key", "count"])
        writer.writeheader()
        writer.writerows(output)


def _write_duplicates(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["kind", "cluster_key", "size", "sample_ids", "splits"])
        writer.writeheader()
        writer.writerows(rows)


def _verification_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# Verification report",
        "",
        f"Records audited: {summary['records']}.",
        f"Records eligible for supervised training: {summary['supervised_records']}.",
        f"Synthetic records: {summary['synthetic_records']}.",
        f"Records removed by this audit: {summary['records_removed']}.",
        "",
        "Verification states:",
        "",
    ]
    for status, count in sorted(summary["verification"].items()):
        lines.append(f"- {status}: {count}")
    lines.extend(["", "Findings are recorded and were not used to delete samples.", ""])
    for reason, count in sorted(summary["finding_counts"].items()):
        lines.append(f"- {reason}: {count}")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit WebSec-Dataset v2 and write quality reports.")
    parser.add_argument("--records", default=None)
    args = parser.parse_args()
    summary = audit(Path(args.records) if args.records else None)
    print(f"audited {summary['records']} records")


if __name__ == "__main__":
    main()
