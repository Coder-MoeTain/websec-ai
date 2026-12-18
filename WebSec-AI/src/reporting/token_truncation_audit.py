"""Analyze training truncation reports and emit research-facing summaries.

Numbers such as 2119/2116 come from train+validation prepare rows in
`reports/truncation_report.jsonl`, not from the test split.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, write_json
from src.paths import DATA_DIR, REPORTS_DIR


def _cwe_lookup() -> dict[str, str]:
    """Join trustworthy dataset CWE metadata by sample_id when truncation rows omit it."""
    mapping: dict[str, str] = {}
    for split_name in ("train", "validation"):
        path = DATA_DIR / "splits" / f"{split_name}.jsonl"
        if not path.is_file():
            continue
        for _, record, error in iter_jsonl(path):
            if not record or error:
                continue
            sample_id = str(record.get("sample_id") or "")
            cwe = record.get("cwe_id") or record.get("cwe")
            if sample_id and cwe:
                mapping[sample_id] = str(cwe)
    return mapping


def audit_truncation(
    truncation_jsonl: Path | None = None,
    summary_json: Path | None = None,
) -> dict[str, Any]:
    truncation_jsonl = truncation_jsonl or (REPORTS_DIR / "truncation_report.jsonl")
    summary_json = summary_json or (REPORTS_DIR / "truncation_summary.json")
    rows = [row for _, row, err in iter_jsonl(truncation_jsonl) if row and not err] if truncation_jsonl.is_file() else []
    prior = {}
    if summary_json.is_file():
        try:
            prior = json.loads(summary_json.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            prior = {}

    cwe_by_id = _cwe_lookup()
    by_language: dict[str, Counter] = defaultdict(Counter)
    by_cwe: dict[str, Counter] = defaultdict(Counter)
    by_split: Counter = Counter()
    token_lengths: list[int] = []
    region_flags = Counter()
    cwe_source_counts = Counter()

    for row in rows:
        lang = str(row.get("language") or "unknown")
        raw_cwe = row.get("cwe_id") or row.get("cwe")
        if raw_cwe:
            cwe = str(raw_cwe)
            cwe_source_counts["from_truncation_row"] += 1
        else:
            joined = cwe_by_id.get(str(row.get("sample_id") or ""))
            if joined:
                cwe = joined
                cwe_source_counts["joined_from_split_metadata"] += 1
            else:
                cwe = "unknown"
                cwe_source_counts["unknown"] += 1
        split = str(row.get("split") or "unknown")
        by_split[split] += 1
        if row.get("truncated_before_focus"):
            by_language[lang]["truncated_before_focus"] += 1
            by_cwe[cwe]["truncated_before_focus"] += 1
        if row.get("truncated_after_focus"):
            by_language[lang]["truncated_after_focus"] += 1
            by_cwe[cwe]["truncated_after_focus"] += 1
        focus = row.get("focus") or {}
        if focus.get("region_exceeds_window"):
            by_language[lang]["region_exceeds_window"] += 1
            by_cwe[cwe]["region_exceeds_window"] += 1
            region_flags["region_exceeds_window"] += 1
        if focus.get("focused"):
            region_flags["focused"] += 1
        tok = row.get("tokens_untruncated")
        if isinstance(tok, int):
            token_lengths.append(tok)

    token_lengths_sorted = sorted(token_lengths)
    def _pct(p: float) -> int | None:
        if not token_lengths_sorted:
            return None
        idx = min(len(token_lengths_sorted) - 1, max(0, int(round((p / 100.0) * (len(token_lengths_sorted) - 1)))))
        return token_lengths_sorted[idx]

    report = {
        "status": "completed" if rows or prior else "missing_source",
        "source_jsonl": str(truncation_jsonl.as_posix()) if truncation_jsonl else None,
        "prior_summary": prior,
        "interpretation": {
            "reported_records": prior.get("reported_records") or len(rows),
            "meaning": (
                "Counts are train+validation records that required truncation measurement during "
                "prepare (max_length usually 256). truncated_before_focus: full source exceeds window. "
                "region_exceeds_window / truncated_after_focus: after vulnerability-region-aware focus "
                "cropping, the vulnerable span or sequence still does not fit. "
                "These are not test-split metrics and do not imply label leakage by themselves."
            ),
            "label_leakage_note": (
                "Region-aware cropping uses annotated code_location available for supervised training "
                "samples. At inference without locations, cropping must not rely on unavailable GT spans."
            ),
        },
        "row_count": len(rows),
        "by_split": dict(by_split),
        "region_flags": dict(region_flags),
        "token_length_untruncated": {
            "n": len(token_lengths_sorted),
            "min": token_lengths_sorted[0] if token_lengths_sorted else None,
            "p50": _pct(50),
            "p90": _pct(90),
            "p95": _pct(95),
            "max": token_lengths_sorted[-1] if token_lengths_sorted else None,
        },
        "by_language": {k: dict(v) for k, v in sorted(by_language.items())},
        "by_cwe": {k: dict(v) for k, v in sorted(by_cwe.items())},
        "cwe_metadata": {
            "note": (
                "Historical truncation_report.jsonl rows omitted cwe_id, which made audits show "
                "all CWEs as unknown. This audit joins trustworthy split metadata by sample_id. "
                "Future training writes cwe_id into truncation rows. CWE is never inferred from source code here."
            ),
            "source_counts": dict(cwe_source_counts),
        },
        "mitigation_options": [
            {
                "name": "keep_256_with_region_focus",
                "status": "current_default",
                "description": "Preserve annotated vulnerable region inside 256 tokens when trustworthy locations exist.",
            },
            {
                "name": "dynamic_max_sequence_length",
                "status": "proposed",
                "description": "Raise max length (e.g. 384/512) for long files; requires retrain and VRAM budget.",
            },
            {
                "name": "overlapping_windows_at_inference",
                "status": "partially_implemented",
                "description": "Evaluation already scores overlapping windows for localization; training still uses focused single window.",
            },
            {
                "name": "drop_region_truncated",
                "status": "config_flag",
                "description": "Optional training drop of samples whose vulnerable region still exceeds the window.",
            },
        ],
        "benchmark_requirement": (
            "Any preprocessing change that alters inputs must be benchmarked with a controlled retrain "
            "before adoption. Do not change architecture solely to absorb truncation."
        ),
    }

    out_dir = REPORTS_DIR / "data_quality"
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "token_truncation_report.json", report)
    (out_dir / "token_truncation_report.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(report: dict[str, Any]) -> str:
    prior = report.get("prior_summary") or {}
    lines = [
        "# Token truncation investigation",
        "",
        report["interpretation"]["meaning"],
        "",
        "## Headline counts (from training summary)",
        "",
        f"- reported_records: {prior.get('reported_records')}",
        f"- truncated_before_focus: {prior.get('truncated_before_focus')}",
        f"- truncated_after_focus: {prior.get('truncated_after_focus')}",
        f"- region_exceeds_window: {prior.get('region_exceeds_window')}",
        f"- focused_records: {prior.get('focused_records')}",
        f"- max_length: {prior.get('max_length')}",
        "",
        "## Leakage caution",
        "",
        report["interpretation"]["label_leakage_note"],
        "",
        "## Mitigation options",
        "",
    ]
    for opt in report.get("mitigation_options") or []:
        lines.append(f"- **{opt['name']}** ({opt['status']}): {opt['description']}")
    lines.extend(["", report["benchmark_requirement"], ""])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit retired binary classifier truncation statistics.")
    parser.parse_args()
    report = audit_truncation()
    print(json.dumps({"status": report["status"], "row_count": report["row_count"]}, indent=2))


if __name__ == "__main__":
    main()
