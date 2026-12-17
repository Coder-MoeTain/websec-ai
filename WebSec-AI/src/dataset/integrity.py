"""JSONL integrity audit, quarantine, and recovery.

A file that currently has zero parse failures is still audited. Records are
never invented. Unrecoverable rows stay in quarantine with their original
bytes.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, sha256_file, sha256_text, write_json, write_jsonl
from src.paths import DATA_DIR, RAW_DIR, REPORTS_DIR, ensure_dirs
from src.schema import validate_record

CANONICAL = (
    "raw_dataset.jsonl",
    "normalized_dataset.jsonl",
    "validated_dataset.jsonl",
    "excluded.jsonl",
    "unverified.jsonl",
    "malformed.jsonl",
    "validation_failures.jsonl",
    "splits/train.jsonl",
    "splits/validation.jsonl",
    "splits/test.jsonl",
    "splits/external_juliet.jsonl",
    "splits/cross_project_test.jsonl",
    "v2/records.jsonl",
)


def audit_and_repair(*, repair: bool = True) -> dict[str, Any]:
    ensure_dirs()
    report_dir = REPORTS_DIR / "dataset"
    quarantine_dir = DATA_DIR / "quarantine"
    report_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    file_reports: list[dict[str, Any]] = []
    malformed_rows: list[dict[str, Any]] = []
    recovery_actions: list[dict[str, Any]] = []
    source_index = _build_source_index()

    for relative in CANONICAL:
        path = DATA_DIR / relative
        file_reports.append(_audit_file(path, relative, malformed_rows, source_index, quarantine_dir, repair, recovery_actions))

    for path in sorted((DATA_DIR / "raw").rglob("*.jsonl")) if (DATA_DIR / "raw").is_dir() else []:
        relative = path.relative_to(DATA_DIR).as_posix()
        if relative in CANONICAL:
            continue
        file_reports.append(_audit_file(path, relative, malformed_rows, source_index, quarantine_dir, repair, recovery_actions))

    write_jsonl(report_dir / "malformed_records.jsonl", malformed_rows)
    blocking = {"malformed", "utf8_error"}
    integrity = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "canonical_pass": all(
            item.get("status") not in blocking
            for item in file_reports
            if item.get("canonical") and item.get("status") != "missing"
        ),
        "files": file_reports,
        "malformed_total": len(malformed_rows),
        "recovered_total": sum(1 for row in recovery_actions if row.get("status") == "recovered"),
        "quarantined_total": sum(1 for row in recovery_actions if row.get("status") == "quarantined"),
        "invented_records": 0,
    }
    write_json(report_dir / "jsonl_integrity_report.json", integrity)
    (report_dir / "recovery_report.md").write_text(_recovery_markdown(integrity, recovery_actions, source_index), encoding="utf-8")
    write_json(report_dir / "recovery_actions.json", {"actions": recovery_actions, "source_index_size": len(source_index)})
    return integrity


def _audit_file(
    path: Path,
    relative: str,
    malformed_rows: list[dict[str, Any]],
    source_index: dict[str, dict[str, Any]],
    quarantine_dir: Path,
    repair: bool,
    recovery_actions: list[dict[str, Any]],
) -> dict[str, Any]:
    if not path.is_file():
        return {
            "path": relative,
            "canonical": relative in CANONICAL,
            "status": "missing",
            "records": 0,
            "malformed": 0,
            "sha256": None,
        }
    raw = path.read_bytes()
    utf8_error = _utf8_error(raw)
    physical_lines = raw.count(b"\n") + (0 if raw.endswith(b"\n") or raw == b"" else 1)
    good = 0
    bad = 0
    schema_failures = 0
    repaired_records: list[dict[str, Any]] = []
    kept_intact = True
    for line_number, record, error in iter_jsonl(path):
        if error or record is None:
            bad += 1
            kept_intact = False
            original = _physical_line(path, line_number)
            row = {
                "file": relative,
                "line": line_number,
                "error": error,
                "sha256": sha256_text(original),
                "preview": original[:240],
                "sample_id": None,
                "source": None,
                "recoverable": False,
                "recovery_status": "quarantined",
            }
            recovered = _try_recover(original, source_index) if repair else None
            if recovered is not None:
                row.update(
                    {
                        "sample_id": recovered.get("sample_id"),
                        "source": (recovered.get("provenance") or {}).get("source"),
                        "recoverable": True,
                        "recovery_status": "recovered",
                    }
                )
                repaired_records.append(recovered)
                recovery_actions.append({"file": relative, "line": line_number, "status": "recovered", "sample_id": recovered.get("sample_id")})
            else:
                quarantine_path = quarantine_dir / f"{path.stem}_line_{line_number}.txt"
                quarantine_path.write_text(original, encoding="utf-8", errors="replace")
                recovery_actions.append(
                    {
                        "file": relative,
                        "line": line_number,
                        "status": "quarantined",
                        "quarantine": str(quarantine_path.relative_to(DATA_DIR)),
                        "error": error,
                    }
                )
            malformed_rows.append(row)
            continue
        good += 1
        if relative in {"normalized_dataset.jsonl", "validated_dataset.jsonl", "v2/records.jsonl"} or relative.startswith("splits/"):
            # v2 schema is checked separately; v1 schema applies to normalized/validated/splits.
            if relative != "v2/records.jsonl":
                reasons = validate_record(record)
                if reasons:
                    schema_failures += 1
        repaired_records.append(record)

    if repair and bad and relative in {"raw_dataset.jsonl", "normalized_dataset.jsonl", "validated_dataset.jsonl"}:
        backup = path.with_suffix(path.suffix + ".pre_repair.bak")
        if not backup.is_file():
            backup.write_bytes(raw)
        write_jsonl(path, repaired_records)
        recovery_actions.append({"file": relative, "status": "rewritten", "records": len(repaired_records), "backup": str(backup.name)})

    status = "ok"
    if utf8_error:
        status = "utf8_error"
    elif bad:
        status = "repaired" if repair and relative in {"raw_dataset.jsonl", "normalized_dataset.jsonl", "validated_dataset.jsonl"} else "malformed"
    return {
        "path": relative,
        "canonical": relative in CANONICAL or relative.startswith("raw/"),
        "status": status,
        "bytes": len(raw),
        "sha256": sha256_file(path),
        "physical_newline_count": physical_lines,
        "object_records": good,
        "malformed": bad,
        "schema_failures": schema_failures,
        "utf8_error": utf8_error,
        "null_bytes": raw.count(b"\x00"),
        "starts_with_bom": raw.startswith(b"\xef\xbb\xbf"),
        "intact_after_audit": kept_intact and bad == 0 and utf8_error is None,
    }


def _utf8_error(raw: bytes) -> str | None:
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return str(exc)
    return None


def _physical_line(path: Path, line_number: int) -> str:
    with path.open(encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle, start=1):
            if index == line_number:
                return line.rstrip("\n")
    return ""


def _build_source_index() -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    roots = [RAW_DIR]
    for root in roots:
        if not root.is_dir():
            continue
        for path in root.rglob("samples.jsonl"):
            for _, record, error in iter_jsonl(path):
                if error or not record:
                    continue
                sample_id = record.get("sample_id")
                if isinstance(sample_id, str) and sample_id:
                    index[sample_id] = record
                reference = (record.get("provenance") or {}).get("source_reference")
                if isinstance(reference, str) and reference:
                    index.setdefault(f"ref:{reference}", record)
    return index


def _try_recover(original_line: str, source_index: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    sample_id = _guess_sample_id(original_line)
    if sample_id and sample_id in source_index:
        return json.loads(json.dumps(source_index[sample_id]))
    return None


def _guess_sample_id(text: str) -> str | None:
    match = re.search(r'"sample_id"\s*:\s*"([^"\\]+)"', text)
    return match.group(1) if match else None


def _recovery_markdown(integrity: dict[str, Any], actions: list[dict[str, Any]], source_index: dict[str, Any]) -> str:
    lines = [
        "# JSONL recovery report",
        "",
        f"Generated at {integrity['generated_at']}.",
        "",
        f"Malformed records found: {integrity['malformed_total']}.",
        f"Recovered from original source JSONL: {integrity['recovered_total']}.",
        f"Quarantined unrecoverable records: {integrity['quarantined_total']}.",
        f"Invented records: {integrity['invented_records']}.",
        f"Source index size (raw sample ids and references): {len(source_index)}.",
        "",
        "Canonical integrity gate: "
        + ("PASS" if integrity["canonical_pass"] else "FAIL")
        + ".",
        "",
        "## Per-file summary",
        "",
    ]
    for item in integrity["files"]:
        if not item.get("canonical") and item.get("malformed", 0) == 0 and item.get("status") != "missing":
            continue
        lines.append(
            f"- `{item['path']}`: status={item['status']}, records={item.get('object_records', 0)}, "
            f"malformed={item.get('malformed', 0)}, sha256={item.get('sha256')}"
        )
    lines.extend(["", "## Actions", ""])
    if not actions:
        lines.append("No repair or quarantine actions were required. The audited JSONL files parsed as objects.")
    else:
        for action in actions:
            lines.append(f"- {json.dumps(action, ensure_ascii=False)}")
    lines.extend(
        [
            "",
            "## Notes",
            "",
            "Source code fields contain escaped newlines. A byte count of the two-character sequence `\\\\n` is not a physical line break and is not a malformed record.",
            "Original malformed payloads, when present, are copied under `data/quarantine/` and also listed in `reports/dataset/malformed_records.jsonl`.",
            "Recovery only reloads a record that already exists in `data/raw/**/samples.jsonl`. Missing source code is never synthesized.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit and optionally repair WebSec-AI JSONL files.")
    parser.add_argument("--no-repair", action="store_true")
    args = parser.parse_args()
    summary = audit_and_repair(repair=not args.no_repair)
    print(
        json.dumps(
            {
                "canonical_pass": summary["canonical_pass"],
                "malformed_total": summary["malformed_total"],
                "recovered_total": summary["recovered_total"],
                "quarantined_total": summary["quarantined_total"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
