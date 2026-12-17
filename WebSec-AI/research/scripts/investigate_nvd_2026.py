#!/usr/bin/env python3
"""Investigate large published-year=2026 distribution in normalized NVD JSONL."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from _common import NORMALIZED, REPORTS, iter_jsonl, setup_logging, utc_now, write_json

LOGGER = setup_logging("websec.nvd2026")


def main() -> int:
    path = NORMALIZED / "nvd_cve" / "nvd_cve.jsonl"
    if not path.is_file():
        raise SystemExit(f"Missing {path}")

    pub_year = Counter()
    id_year = Counter()
    feed_year = Counter()
    futureish = 0
    sample_2026 = []
    mismatch_id_vs_published = 0

    for _, row, err in iter_jsonl(path):
        if err or row is None:
            continue
        cve_id = (row.get("source") or {}).get("source_record_id") or ""
        published = (row.get("input") or {}).get("published") or ""
        py = published[:4] if len(published) >= 4 else "unknown"
        pub_year[py] += 1
        if cve_id.upper().startswith("CVE-") and len(cve_id) >= 8:
            iy = cve_id.split("-")[1]
            id_year[iy] += 1
            if py.isdigit() and iy.isdigit() and py != iy:
                mismatch_id_vs_published += 1
        feeds = (row.get("provenance") or {}).get("contributing_feeds") or []
        for f in feeds:
            # nvdcve-2.0-2026.json.gz
            if "2026" in f:
                feed_year["2026_feed"] += 1
            elif "2025" in f:
                feed_year["2025_feed"] += 1
        if py == "2026":
            if len(sample_2026) < 15:
                sample_2026.append(
                    {
                        "cve_id": cve_id,
                        "published": published,
                        "last_modified": (row.get("input") or {}).get("last_modified"),
                        "feeds": feeds,
                    }
                )
            if published.startswith("2026-1") or published.startswith("2027"):
                futureish += 1

    report = {
        "generated_at_utc": utc_now(),
        "published_year_counts": dict(sorted(pub_year.items())),
        "cve_id_year_counts": dict(sorted(id_year.items())),
        "feed_mentions": dict(feed_year),
        "id_year_ne_published_year": mismatch_id_vs_published,
        "sample_published_2026": sample_2026,
        "interpretation": [
            "Feed file year (nvdcve-2.0-YYYY) is the NVD annual feed partition, not necessarily the CVE ID year.",
            "Published timestamp year can differ from CVE ID year (late publications / reserved IDs).",
            "Large 2026 published count should be compared against CVE-ID year histogram and feed membership.",
            "This script does not alter records; it only explains the observed distribution.",
        ],
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    write_json(REPORTS / "nvd_2026_publication_investigation.json", report)
    md = [
        "# NVD 2026 Publication Distribution Investigation",
        "",
        f"Generated: `{utc_now()}`",
        "",
        "## Published-year counts",
        "",
    ]
    for y, c in sorted(pub_year.items()):
        md.append(f"- {y}: {c:,}")
    md.extend(["", "## CVE-ID year counts", ""])
    for y, c in sorted(id_year.items()):
        md.append(f"- CVE-{y}-*: {c:,}")
    md.extend(
        [
            "",
            f"- Rows where CVE-ID year ≠ published year: **{mismatch_id_vs_published:,}**",
            "",
            "## Conclusion",
            "",
            "Report what the source demonstrates; do not assume the distribution is erroneous "
            "without contradictory evidence. Annual feed membership and publication timestamps "
            "are distinct concepts.",
            "",
        ]
    )
    (REPORTS / "nvd_2026_publication_investigation.md").write_text("\n".join(md), encoding="utf-8")
    LOGGER.info("Wrote NVD 2026 investigation")
    print(dict(pub_year))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
