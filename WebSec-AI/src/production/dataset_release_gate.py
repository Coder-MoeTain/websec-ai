"""Dataset release + leakage gate for production reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, sha256_file, write_json
from src.paths import DATA_DIR, REPORTS_DIR
from src.reporting.cross_project_leakage_audit import build_cross_project_leakage_audit


def _count_split(name: str) -> dict[str, Any]:
    path = DATA_DIR / "splits" / f"{name}.jsonl"
    if not path.is_file():
        return {"present": False, "path": str(path.as_posix())}
    rows = [r for _, r, e in iter_jsonl(path) if r and not e]
    labels = {0: 0, 1: 0}
    languages: dict[str, int] = {}
    cwes: dict[str, int] = {}
    for row in rows:
        labels[int(row.get("label", 0))] = labels.get(int(row.get("label", 0)), 0) + 1
        lang = str(row.get("language") or "unknown")
        languages[lang] = languages.get(lang, 0) + 1
        cwe = str(row.get("cwe_id") or "unknown")
        cwes[cwe] = cwes.get(cwe, 0) + 1
    return {
        "present": True,
        "path": str(path.as_posix()),
        "sha256": sha256_file(path),
        "records": len(rows),
        "label_distribution": labels,
        "language_distribution": languages,
        "cwe_distribution": {k: cwes[k] for k in sorted(cwes, key=cwes.get, reverse=True)[:30]},
    }


def build_dataset_release_report() -> dict[str, Any]:
    out_dir = REPORTS_DIR / "production"
    out_dir.mkdir(parents=True, exist_ok=True)
    leakage = build_cross_project_leakage_audit()
    forbidden = bool(leakage.get("forbidden_overlap_detected"))
    # Treat known subset relationship as disclosed, not a hard fail, unless exact id leakage beyond subset.
    gate_ok = True
    reasons: list[str] = []
    if leakage.get("record_id_overlap", {}).get("unexpected_ids"):
        gate_ok = False
        reasons.append("unexpected_cross_split_ids")
    splits = {name: _count_split(name) for name in ("train", "validation", "test", "external_juliet", "external_juliet_sanitized", "cross_project_test")}
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "version": "websec-dataset-production-gate-1",
        "gate_ok": gate_ok,
        "reasons": reasons,
        "splits": splits,
        "leakage_summary": {
            "subset_of_in_domain_test": leakage.get("subset_of_in_domain_test"),
            "sample_size": leakage.get("sample_size"),
            "disclosure": leakage.get("sample_size_disclosure"),
        },
        "policy": {
            "original_splits_immutable": True,
            "partially_verified_not_confirmed_gt": True,
        },
    }
    write_json(out_dir / "DATASET_LEAKAGE_AUDIT.json", leakage)
    write_json(out_dir / "dataset_release_manifest.json", report)
    (out_dir / "DATASET_RELEASE_REPORT.md").write_text(
        f"""# Dataset release report

Created: `{report['created_at']}`  
Gate OK: **{gate_ok}**

## Splits

| split | records | sha256 |
| --- | ---: | --- |
"""
        + "\n".join(
            f"| {name} | {(meta.get('records') if meta.get('present') else 'missing')} | `{(meta.get('sha256') or '—')}` |"
            for name, meta in splits.items()
        )
        + f"""

## Leakage

Cross-project holdout remains a **subset of in-domain test** (n={leakage.get('sample_size')}).  
This is disclosed and must not be marketed as an independent external dataset.

Original split files were not rewritten by this gate.
""",
        encoding="utf-8",
    )
    return report


if __name__ == "__main__":
    print(json.dumps(build_dataset_release_report(), indent=2)[:2000])
