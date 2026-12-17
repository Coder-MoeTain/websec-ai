"""Measure truncation and aggregate overlapping windows.

Lengths are whatever the supplied tokenizer reports. A missing tokenizer does
not produce a percentage.
"""

from __future__ import annotations

from typing import Any

from src.model.windows import token_length


def truncation_report(records: list[dict[str, Any]], tokenizer: Any, lengths: list[int]) -> dict[str, Any]:
    if tokenizer is None:
        return {"status": "not_run", "reason": "No tokenizer was supplied, so truncation was not measured."}
    measured = []
    for record in records:
        code = record["source_code"]
        location = record.get("code_location") or {}
        region = _region_text(code, location) if location else ""
        measured.append(
            {
                "tokens": token_length(tokenizer, code),
                "region_tokens": token_length(tokenizer, region) if region else None,
                "vulnerable": record.get("vulnerability_label") == 1 and bool(location),
            }
        )
    rows = []
    for length in lengths:
        truncated = sum(1 for item in measured if item["tokens"] > length)
        vulnerable = [item for item in measured if item["vulnerable"]]
        region_truncated = sum(1 for item in vulnerable if item["region_tokens"] is not None and item["region_tokens"] > length)
        rows.append(
            {
                "max_length": length,
                "samples": len(records),
                "truncated_samples": truncated,
                "truncated_fraction": (truncated / len(records)) if records else None,
                "vulnerable_regions_longer_than_window": region_truncated,
                "vulnerable_records_with_a_location": len(vulnerable),
                "method": "one_tokenization_of_the_file_and_of_the_labeled_lines",
            }
        )
    return {"status": "measured", "lengths": rows}


def _region_text(source: str, location: dict[str, Any]) -> str:
    lines = source.splitlines(keepends=True) or [source]
    start = min(max(1, int(location.get("start_line", 1))), len(lines))
    end = min(max(start, int(location.get("end_line", start))), len(lines))
    return "".join(lines[start - 1 : end])


def aggregate_window_scores(window_scores: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine window probabilities. Scores are not invented when the list is empty."""
    if not window_scores:
        return {"status": "not_run", "reason": "No window scores were supplied."}
    binary = max(float(item["vulnerable_probability"]) for item in window_scores)
    cwe: dict[str, float] = {}
    for item in window_scores:
        for label, score in (item.get("cwe_probabilities") or {}).items():
            cwe[label] = max(cwe.get(label, 0.0), float(score))
    positive = [item for item in window_scores if item.get("positive")]
    return {
        "status": "aggregated",
        "vulnerable_probability": binary,
        "cwe_probabilities": cwe,
        "positive_windows": [
            {"start_line": item["start_line"], "end_line": item["end_line"]}
            for item in positive
            if "start_line" in item and "end_line" in item
        ],
    }
