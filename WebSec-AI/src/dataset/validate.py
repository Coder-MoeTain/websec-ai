"""Validate the normalized dataset and write quality reports.

Records are not deleted. Schema failures stay in the excluded audit file.
Unverified records remain in the validated file and are also copied to a
separate unverified file so they can be kept out of supervised splits.
"""

from __future__ import annotations

import argparse
from collections import Counter
from typing import Any

import pandas as pd

from src.constants import CWE_NAMES, LANGUAGES
from src.io_utils import iter_jsonl, write_json, write_jsonl
from src.logging_utils import get_logger
from src.paths import DATA_DIR, REPORTS_DIR, ensure_dirs
from src.schema import validate_record

LOGGER = get_logger("websec.validate")


def validate() -> dict[str, Any]:
    ensure_dirs()
    source = DATA_DIR / "normalized_dataset.jsonl"
    if not source.is_file():
        raise FileNotFoundError("normalized_dataset.jsonl is missing. Run python -m src.dataset.normalize first.")
    kept: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for line_number, record, error in iter_jsonl(source):
        if error or record is None:
            failed.append({"line": line_number, "reasons": [error]})
            continue
        reasons = validate_record(record)
        if reasons:
            failed.append({"line": line_number, "sample_id": record.get("sample_id"), "reasons": reasons})
            continue
        kept.append(record)
    unverified = [record for record in kept if _is_unverified(record)]
    partially_verified = [
        record
        for record in kept
        if (record.get("validation") or {}).get("status") == "partially_verified"
        or (record.get("validation") or {}).get("verification_status") == "partially_verified"
    ]
    write_jsonl(DATA_DIR / "validated_dataset.jsonl", kept)
    write_jsonl(DATA_DIR / "unverified.jsonl", unverified)
    write_jsonl(DATA_DIR / "partially_verified.jsonl", partially_verified)
    write_jsonl(DATA_DIR / "validation_failures.jsonl", failed)
    _write_csv(kept)
    statistics = _statistics(kept, unverified)
    statistics_path = REPORTS_DIR / "dataset_statistics.csv"
    pd.DataFrame(statistics).to_csv(statistics_path, index=False)
    report = {
        "validated_records": len(kept),
        "unverified_records": len(unverified),
        "partially_verified_records": len(partially_verified),
        "validation_failures": len(failed),
        "class_counts": _label_counts(kept),
        "language_counts": dict(Counter(record["language"] for record in kept)),
        "cwe_counts": dict(Counter(record["cwe_id"] for record in kept)),
        "source_counts": dict(Counter(record["provenance"]["source"] for record in kept)),
        "supervised_candidates": sum(1 for record in kept if record.get("supervision_eligible") and record.get("label") in (0, 1)),
        "real_world_records": sum(1 for record in kept if record.get("provenance", {}).get("real_world")),
        "imbalance": _imbalance(kept),
    }
    write_json(REPORTS_DIR / "dataset_quality_report.json", report)
    _write_markdown(report, unverified, failed)
    LOGGER.info(
        "Validated %s records; unverified %s; partially_verified %s",
        len(kept),
        len(unverified),
        len(partially_verified),
    )
    return report


def _is_unverified(record: dict[str, Any]) -> bool:
    status = record.get("validation", {}).get("status")
    return (
        status in {"pending", "unverified", "partially_verified"}
        or record.get("label") is None
        or record.get("supervision_eligible") is not True
    )

def _label_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(record["label"] for record in records)
    return {"vulnerable": counts.get(1, 0), "secure": counts.get(0, 0), "unlabeled": counts.get(None, 0)}


def _imbalance(records: list[dict[str, Any]]) -> dict[str, Any]:
    labeled = [record for record in records if record.get("label") in (0, 1)]
    total = len(labeled) or 1
    labels = Counter(record["label"] for record in labeled)
    languages = Counter(record["language"] for record in labeled)
    cwes = Counter(record["cwe_id"] for record in labeled)
    return {
        "label_ratio_vulnerable": labels.get(1, 0) / total,
        "language_min_share": min((languages[lang] / total) for lang in LANGUAGES) if labeled else 0,
        "language_max_share": max((languages[lang] / total) for lang in LANGUAGES) if labeled else 0,
        "cwe_min_count": min((cwes[cwe] for cwe in CWE_NAMES), default=0),
        "cwe_max_count": max((cwes[cwe] for cwe in CWE_NAMES), default=0),
        "missing_languages": [lang for lang in LANGUAGES if languages[lang] == 0],
        "missing_cwes": [cwe for cwe in CWE_NAMES if cwes[cwe] == 0],
    }


def _statistics(records: list[dict[str, Any]], unverified: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    rows.append({"dimension": "total", "key": "validated", "count": len(records)})
    rows.append({"dimension": "total", "key": "unverified", "count": len(unverified)})
    for key, count in _label_counts(records).items():
        rows.append({"dimension": "label", "key": key, "count": count})
    for language in LANGUAGES:
        rows.append({"dimension": "language", "key": language, "count": sum(record["language"] == language for record in records)})
    for cwe_id in CWE_NAMES:
        rows.append({"dimension": "cwe", "key": cwe_id, "count": sum(record["cwe_id"] == cwe_id for record in records)})
    for source, count in Counter(record["provenance"]["source"] for record in records).items():
        rows.append({"dimension": "source", "key": source, "count": count})
    return rows


def _write_csv(records: list[dict[str, Any]]) -> None:
    rows = []
    index_rows = []
    for record in records:
        rows.append(
            {
                "sample_id": record["sample_id"],
                "language": record["language"],
                "cwe_id": record["cwe_id"],
                "vulnerability_type": record["vulnerability_type"],
                "label": record["label"],
                "source": record["provenance"]["source"],
                "project_id": record["provenance"].get("project_id"),
                "validation_status": record["validation"]["status"],
                "supervision_eligible": record.get("supervision_eligible"),
                "synthetic": record.get("synthetic"),
                "label_conflict": record.get("label_conflict"),
                "source_code": record["source_code"],
            }
        )
        index_rows.append(
            {
                "sample_id": record["sample_id"],
                "language": record["language"],
                "cwe_id": record["cwe_id"],
                "label": record["label"],
                "source": record["provenance"]["source"],
                "project_id": record["provenance"].get("project_id"),
                "validation_status": record["validation"]["status"],
                "supervision_eligible": record.get("supervision_eligible"),
                "synthetic": record.get("synthetic"),
                "label_conflict": record.get("label_conflict"),
                "source_code_chars": len(record["source_code"]),
            }
        )
    frame = pd.DataFrame(rows)
    for column in frame.columns:
        frame[column] = frame[column].map(_spreadsheet_safe)
    frame.to_csv(DATA_DIR / "dataset.csv", index=False)
    pd.DataFrame(index_rows).to_csv(DATA_DIR / "dataset_index.csv", index=False)


def _spreadsheet_safe(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@"}:
        return "'" + value
    return value


def _write_markdown(report: dict[str, Any], unverified: list[dict[str, Any]], failed: list[dict[str, Any]]) -> None:
    unverified_sources = Counter(record["provenance"]["source"] for record in unverified)
    lines = [
        "# Validation report",
        "",
        "This report describes schema and label checks. It does not delete records.",
        "",
        f"- Validated records: {report['validated_records']}",
        f"- Unverified records, also listed in `data/unverified.jsonl`: {report['unverified_records']}",
        f"- Records that failed a second schema pass: {report['validation_failures']}",
        f"- Supervised candidates (eligible labels before conflict withholding is applied by deduplicate/split): {report['supervised_candidates']}",
        "",
        "Note: `data/dataset.csv` embeds source code, so the physical newline count of the file is larger than the record count. Use `data/dataset_index.csv` or a CSV DictReader for the row count.",
        "",
        "## Class counts",
        "",
        f"- Vulnerable (1): {report['class_counts']['vulnerable']}",
        f"- Secure (0): {report['class_counts']['secure']}",
        f"- Unlabeled: {report['class_counts']['unlabeled']}",
        "",
        "## Imbalance",
        "",
        f"- Vulnerable ratio among labeled records: {report['imbalance']['label_ratio_vulnerable']:.4f}",
        f"- Languages with no validated records: {report['imbalance']['missing_languages'] or 'none'}",
        f"- CWE identifiers with no validated records: {report['imbalance']['missing_cwes'] or 'none'}",
        "",
        "## Unverified sources",
        "",
    ]
    if unverified_sources:
        for source, count in sorted(unverified_sources.items()):
            lines.append(f"- {source}: {count}")
    else:
        lines.append("- None")
    lines.extend(["", "## Schema failures on the normalized file", ""])
    if failed:
        for item in failed[:30]:
            lines.append(f"- line {item.get('line')}: {item.get('reasons')}")
    else:
        lines.append("- None")
    lines.append("")
    (REPORTS_DIR / "validation_report.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    argparse.ArgumentParser(description="Validate the normalized WebSec dataset.").parse_args()
    report = validate()
    print(
        f"Validated {report['validated_records']}; unverified {report['unverified_records']}; "
        f"failures {report['validation_failures']}"
    )


if __name__ == "__main__":
    main()
