"""Emit consolidated dataset quality reports for research review."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, sha256_file, write_json
from src.paths import DATA_DIR, REPORTS_DIR
from src.reporting.cross_project_leakage_audit import build_cross_project_leakage_audit
from src.reporting.dataset_provenance_report import build_dataset_provenance_report


def build_dataset_quality_report() -> dict[str, Any]:
    existing = _read_json(REPORTS_DIR / "dataset_quality_report.json") or {}
    completion = _read_json(REPORTS_DIR / "dataset_completion_report.json") or {}
    leakage = _read_json(REPORTS_DIR / "data_leakage_report.json") or {}
    license_report = _read_json(REPORTS_DIR / "license_report.json") or {}
    verification = _read_json(REPORTS_DIR / "verification_report.json") or {}
    manifest_path = DATA_DIR / "splits" / "split_manifest.json"
    provenance = build_dataset_provenance_report()
    cross_project = build_cross_project_leakage_audit()

    split_stats = {}
    for name in ("train", "validation", "test", "cross_project_test", "external_juliet"):
        split_stats[name] = _split_stats(DATA_DIR / "splits" / f"{name}.jsonl")
    cross_language = {}
    cl_dir = DATA_DIR / "splits" / "cross_language"
    if cl_dir.is_dir():
        for path in sorted(cl_dir.glob("*.jsonl")):
            cross_language[path.stem] = _split_stats(path)

    # Keep legacy key but annotate as deprecated alias of partially verified CVE-related.
    legacy_real_world = existing.get("real_world_records") or (provenance.get("counts") or {}).get(
        "partially_verified_cve_related_records"
    )

    report = {
        "status": "completed",
        "dataset_manifest_sha256": sha256_file(manifest_path) if manifest_path.is_file() else None,
        "totals": {
            "validated_records": existing.get("validated_records")
            or completion.get("validated_records")
            or (provenance.get("counts") or {}).get("validated_records"),
            "unverified_records": (provenance.get("counts") or {}).get("unverified_records"),
            "partially_verified_records": (provenance.get("counts") or {}).get(
                "partially_verified_cve_related_records"
            ),
            "partially_verified_cve_related_records": (provenance.get("counts") or {}).get(
                "partially_verified_cve_related_records"
            ),
            "confirmed_benchmark_label_records": (provenance.get("counts") or {}).get(
                "confirmed_benchmark_label_records"
            ),
            "sard_metadata_records": (provenance.get("counts") or {}).get("sard_metadata_records"),
            "synthetic_controlled_records": (provenance.get("counts") or {}).get("synthetic_controlled_records"),
            "supervised_candidates": existing.get("supervised_candidates"),
            "supervised_candidates_post_conflict_filter": existing.get(
                "supervised_candidates_post_conflict_filter"
            ),
            # Deprecated alias — do not interpret as confirmed real-world GT.
            "real_world_records_deprecated_alias": legacy_real_world,
            "real_world_records_deprecated_note": (
                "Deprecated. Historically equal to partially_verified_cve_related_records (2230). "
                "Not independently confirmed incident ground truth."
            ),
            "validation_failures": existing.get("validation_failures"),
        },
        "provenance": provenance,
        "class_counts": existing.get("class_counts"),
        "language_counts": existing.get("language_counts"),
        "cwe_counts": existing.get("cwe_counts"),
        "source_counts": existing.get("source_counts"),
        "duplicates": existing.get("duplicates"),
        "imbalance": existing.get("imbalance"),
        "leakage": leakage,
        "license": license_report,
        "verification": {
            "note": "Partially verified CVE-related records are not confirmed supervised ground truth.",
            "summary": verification if verification else None,
        },
        "official_splits": split_stats,
        "cross_project": {
            "sample_size": cross_project.get("sample_size"),
            "subset_of_in_domain_test": True,
            "not_an_independent_external_dataset": True,
            "repository_project_count": (cross_project.get("repository_level_separation") or {}).get(
                "cross_project_count"
            ),
            "leakage_audit_pass": cross_project.get("pass"),
            "disclosure": cross_project.get("sample_size_disclosure"),
            "note": (
                "Cross-project rows are a project-level holdout subset of the in-domain test split. "
                "Keep metrics separate from in-domain; do not treat the two as statistically independent "
                "when combining analyses."
            ),
        },
        "cross_language_slices": cross_language,
        "policy": {
            "preserve_official_splits": True,
            "do_not_promote_partially_verified": True,
            "separate_synthetic_and_nonsynthetic": True,
            "no_real_world_claim_from_synthetic_only": True,
            "cross_project_is_not_external": True,
            "language_slices_are_not_lolo": True,
        },
    }

    out_dir = REPORTS_DIR / "data_quality"
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "dataset_quality_report.json", report)
    (out_dir / "dataset_quality_report.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _split_stats(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"present": False, "samples": 0}
    rows = [r for _, r, e in iter_jsonl(path) if r and not e]
    labels = Counter(int(r["label"]) for r in rows)
    languages = Counter(str(r.get("language")) for r in rows)
    sources = Counter(
        str((r.get("provenance") or {}).get("source") or r.get("source") or r.get("provenance_type") or "unknown")
        for r in rows
    )
    synthetic = sum(
        1
        for r in rows
        if str((r.get("provenance") or {}).get("source", "")).startswith("synthetic")
        or str(r.get("source", "")).startswith("synthetic")
        or r.get("synthetic") is True
        or str(r.get("provenance_type")) == "synthetic"
    )
    return {
        "present": True,
        "samples": len(rows),
        "vulnerable": labels.get(1, 0),
        "secure": labels.get(0, 0),
        "synthetic": synthetic,
        "non_synthetic": len(rows) - synthetic,
        "languages": dict(languages),
        "sources_top": dict(sources.most_common(12)),
    }


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _markdown(report: dict[str, Any]) -> str:
    totals = report.get("totals") or {}
    cross = report.get("cross_project") or {}
    lines = [
        "# Dataset quality report",
        "",
        f"- Validated records: {totals.get('validated_records')}",
        f"- Partially verified CVE-related: {totals.get('partially_verified_cve_related_records')} (not confirmed GT)",
        f"- Confirmed benchmark labels: {totals.get('confirmed_benchmark_label_records')}",
        f"- SARD metadata labels: {totals.get('sard_metadata_records')}",
        f"- Synthetic controlled: {totals.get('synthetic_controlled_records')}",
        f"- Unverified: {totals.get('unverified_records')}",
        f"- Deprecated alias `real_world_records`: {totals.get('real_world_records_deprecated_alias')} — {totals.get('real_world_records_deprecated_note')}",
        f"- Manifest SHA-256: `{report.get('dataset_manifest_sha256')}`",
        "",
        "## Cross-project holdout",
        "",
        f"- Samples: {cross.get('sample_size')} across {cross.get('repository_project_count')} projects",
        f"- Subset of in-domain test: **{cross.get('subset_of_in_domain_test')}** (not an independent external dataset)",
        f"- Leakage audit pass: {cross.get('leakage_audit_pass')}",
        f"- {cross.get('note')}",
        "",
        "## Policy",
        "",
    ]
    for key, value in (report.get("policy") or {}).items():
        lines.append(f"- {key}: {value}")
    lines.extend(["", "## Official splits", ""])
    for name, block in (report.get("official_splits") or {}).items():
        lines.append(
            f"- **{name}**: n={block.get('samples')} vuln={block.get('vulnerable')} "
            f"secure={block.get('secure')} synthetic={block.get('synthetic')}"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build consolidated dataset quality reports.")
    parser.parse_args()
    report = build_dataset_quality_report()
    print(
        json.dumps(
            {
                "status": report["status"],
                "validated": (report.get("totals") or {}).get("validated_records"),
                "partially_verified": (report.get("totals") or {}).get("partially_verified_cve_related_records"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
