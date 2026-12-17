#!/usr/bin/env python3
"""Exact + near-duplicate detection for websec_ai_v2 curated files."""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from typing import Any

from research.datasets.io_utils import content_hash, load_jsonl, utc_now, write_json
from research.datasets.paths import CURATED_FILES, REPORTS, ensure_dirs

TOKEN_RE = re.compile(r"[a-z0-9]+", re.I)


def _shingles(text: str, n: int = 3) -> set[str]:
    toks = TOKEN_RE.findall((text or "").lower())
    if len(toks) < n:
        return {" ".join(toks)} if toks else set()
    return {" ".join(toks[i : i + n]) for i in range(len(toks) - n + 1)}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def run_dedupe(*, near_threshold: float = 0.92) -> dict[str, Any]:
    ensure_dirs()
    exact: dict[str, list[str]] = defaultdict(list)
    records: list[dict[str, Any]] = []
    for path in CURATED_FILES.values():
        for row in load_jsonl(path):
            user = row.get("user") or ""
            assistant = row.get("assistant") or row.get("chosen") or ""
            h = (row.get("provenance") or {}).get("content_hash_sha256") or content_hash(user, assistant)
            exact[h].append(str(row.get("id")))
            records.append({"id": row.get("id"), "path": str(path), "hash": h, "text": f"{user}\n{assistant}"})

    exact_dups = {h: ids for h, ids in exact.items() if len(ids) > 1}

    # Near-dup: compare within same first-8 hash prefix buckets to keep O(n) practical
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        buckets[rec["hash"][:8]].append(rec)

    near_pairs = []
    for group in buckets.values():
        if len(group) > 80:
            group = group[:80]
        sh = [(g, _shingles(g["text"])) for g in group]
        for i in range(len(sh)):
            for j in range(i + 1, len(sh)):
                score = jaccard(sh[i][1], sh[j][1])
                if score >= near_threshold and sh[i][0]["hash"] != sh[j][0]["hash"]:
                    near_pairs.append(
                        {
                            "id_a": sh[i][0]["id"],
                            "id_b": sh[j][0]["id"],
                            "jaccard": round(score, 4),
                        }
                    )

    report = {
        "generated_at_utc": utc_now(),
        "n_records": len(records),
        "n_exact_duplicate_groups": len(exact_dups),
        "exact_duplicate_groups": [
            {"hash": h, "ids": ids} for h, ids in list(exact_dups.items())[:200]
        ],
        "near_threshold": near_threshold,
        "n_near_duplicate_pairs": len(near_pairs),
        "near_duplicate_pairs": near_pairs[:500],
    }
    write_json(REPORTS / "deduplication_report.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--near-threshold", type=float, default=0.92)
    args = parser.parse_args()
    report = run_dedupe(near_threshold=args.near_threshold)
    print(
        json.dumps(
            {
                "n_records": report["n_records"],
                "n_exact_duplicate_groups": report["n_exact_duplicate_groups"],
                "n_near_duplicate_pairs": report["n_near_duplicate_pairs"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
