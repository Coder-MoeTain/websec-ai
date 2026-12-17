#!/usr/bin/env python3
"""Source / license / provenance / sealed-isolation audit."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from research.datasets.io_utils import load_jsonl, utc_now, write_json
from research.datasets.paths import CURATED_FILES, REPORTS, ensure_dirs
from research.datasets.sealed import load_sealed_blocklist


def run_audit() -> dict[str, Any]:
    ensure_dirs()
    sealed = load_sealed_blocklist()
    sources = Counter()
    licenses = Counter()
    annotation = Counter()
    provenance = Counter()
    missing_provenance = 0
    missing_license = 0
    sealed_hits = []
    categories = Counter()

    for path in CURATED_FILES.values():
        for row in load_jsonl(path):
            categories[str(row.get("category"))] += 1
            src = row.get("source") or {}
            sources[str(src.get("dataset"))] += 1
            lic = row.get("license") or {}
            if not lic:
                missing_license += 1
            else:
                licenses[str(lic.get("spdx_or_name"))] += 1
            ann = str(row.get("annotation_status") or "missing")
            annotation[ann] += 1
            prov = row.get("provenance") or {}
            provenance[str(prov.get("method") or "missing")] += 1
            if not prov.get("method"):
                missing_provenance += 1
            sid = str(src.get("source_record_id") or "")
            if sid in sealed["id_set"] and row.get("split") in {"train", "development", "unassigned"}:
                sealed_hits.append({"id": row.get("id"), "source_record_id": sid, "split": row.get("split")})

    report = {
        "generated_at_utc": utc_now(),
        "category_counts": dict(categories),
        "source_counts": dict(sources),
        "license_counts": dict(licenses),
        "annotation_status_counts": dict(annotation),
        "provenance_method_counts": dict(provenance),
        "missing_license": missing_license,
        "missing_provenance_method": missing_provenance,
        "sealed_blocklist_n": sealed["n_total"],
        "sealed_by_source": sealed["by_source"],
        "sealed_hits_in_train_dev_unassigned": sealed_hits[:200],
        "n_sealed_hits": len(sealed_hits),
        "ok": missing_license == 0 and missing_provenance == 0 and not sealed_hits,
        "limitations": [
            "CWE standalone catalog is not available; CWE content is mapping-derived where used.",
            "Machine-curated lab templates are not expert-validated.",
            "OWASP Benchmark derivatives remain GPL-2.0-only restricted.",
        ],
    }
    write_json(REPORTS / "source_audit_report.json", report)
    md = [
        "# Source Audit Report",
        "",
        f"- Generated: `{report['generated_at_utc']}`",
        f"- OK: **{report['ok']}**",
        f"- Sealed blocklist size: **{report['sealed_blocklist_n']}**",
        f"- Sealed hits in train/dev/unassigned: **{report['n_sealed_hits']}**",
        "",
        "## Categories",
        "",
        "```json",
        json.dumps(report["category_counts"], indent=2),
        "```",
        "",
        "## Sources",
        "",
        "```json",
        json.dumps(report["source_counts"], indent=2),
        "```",
        "",
        "## Limitations",
        "",
    ]
    for item in report["limitations"]:
        md.append(f"- {item}")
    md.append("")
    (REPORTS / "source_audit_report.md").write_text("\n".join(md), encoding="utf-8")
    return report


def main() -> None:
    report = run_audit()
    print(json.dumps({"ok": report["ok"], "category_counts": report["category_counts"], "n_sealed_hits": report["n_sealed_hits"]}, indent=2))
    if not report["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
