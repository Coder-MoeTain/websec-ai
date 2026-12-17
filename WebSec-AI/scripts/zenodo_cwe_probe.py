"""Probe Zenodo CSVs for taxonomy CWE coverage."""
from __future__ import annotations

import csv
from collections import Counter, defaultdict
from pathlib import Path

from src.constants import CWE_NAMES, LANGUAGES

ROOT = Path("data/external/zenodo-mlvd")
FILES = {
    "java": "data_Java.csv",
    "python": "data_Python.csv",
    "php": "data_PHP.csv",
    "javascript": "data_JavaScript.csv",
}


def main() -> None:
    matrix: dict[str, Counter] = {lang: Counter() for lang in LANGUAGES}
    totals = {}
    for lang, name in FILES.items():
        path = ROOT / name
        with path.open(encoding="utf-8", newline="", errors="replace") as handle:
            rows = list(csv.DictReader(handle))
        totals[lang] = len(rows)
        for row in rows:
            cwe = (row.get("cwe_id") or "").strip()
            if cwe in CWE_NAMES:
                matrix[lang][cwe] += 1
        print(lang, "rows", len(rows), "taxonomy", dict(matrix[lang]))
    print("totals", totals)


if __name__ == "__main__":
    main()
