"""Decide when a slice is large enough to score.

A slice that is too small, missing a class, or made only of authored examples
is reported as insufficient. Callers must not fill the gap with moved records
or with a score that looks like an independent measurement.
"""

from __future__ import annotations

from collections import Counter
from typing import Any


def is_synthetic(record: dict[str, Any]) -> bool:
    if record.get("synthetic") is True:
        return True
    provenance = record.get("provenance") or {}
    return provenance.get("synthetic") is True or provenance.get("source") == "synthetic"


def is_juliet(record: dict[str, Any]) -> bool:
    provenance = record.get("provenance") or {}
    source = str(provenance.get("source") or "")
    if source == "nist-sard-juliet":
        return True
    return provenance.get("synthetic_test_suite") is True and "juliet" in source


def is_independent_project(record: dict[str, Any]) -> bool:
    """NIST SARD cases are separate downloaded test cases.

    OWASP Benchmark is one suite. Synthetic pairs are authored scenarios.
    Neither is an independent project that can be held out of itself.
    """
    return str((record.get("provenance") or {}).get("source") or "") == "nist-sard"


def slice_assessment(
    records: list[dict[str, Any]],
    *,
    min_records: int = 20,
    require_independent: bool = True,
) -> dict[str, Any]:
    labels = Counter(int(record["label"]) for record in records if record.get("label") in (0, 1))
    independent = [record for record in records if not is_synthetic(record)]
    reasons: list[str] = []
    if len(records) < min_records:
        reasons.append(f"{len(records)} records is below the minimum of {min_records}.")
    if labels.get(0, 0) == 0 or labels.get(1, 0) == 0:
        reasons.append("Both classes are not present, so precision and recall would be misleading.")
    if require_independent and len(independent) < min_records:
        reasons.append(
            f"{len(independent)} independently labeled records is below the minimum of {min_records}. "
            "Authored synthetic examples are not treated as that measurement."
        )
    return {
        "records": len(records),
        "independent_records": len(independent),
        "synthetic_records": len(records) - len(independent),
        "labels": {"0": int(labels.get(0, 0)), "1": int(labels.get(1, 0))},
        "scoreable": not reasons,
        "status": "scoreable" if not reasons else "insufficient_data",
        "reasons": reasons,
    }
