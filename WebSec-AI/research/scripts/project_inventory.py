#!/usr/bin/env python3
"""Phase 1 — project and dataset inventory (excludes .git content)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from _common import (
    DATASETS,
    METADATA,
    NORMALIZED,
    PROJECT_ROOT,
    RAW,
    REPORTS,
    RESEARCH,
    content_files,
    dir_stats,
    git_info,
    rel,
    setup_logging,
    utc_now,
    write_json,
)

LOGGER = setup_logging("websec.inventory")

KNOWN = {
    "mitre_attack": {
        "name": "MITRE ATT&CK",
        "license": "Check MITRE ATT&CK / STIX terms",
        "source_url": "https://github.com/mitre-attack/attack-stix-data",
    },
    "nvd_cve": {
        "name": "NVD CVE",
        "license": "NVD data terms",
        "source_url": "https://nvd.nist.gov/vuln/data-feeds",
    },
    "nist_sard": {
        "name": "NIST SARD / Juliet",
        "license": "Check NIST SARD / Juliet terms",
        "source_url": "https://samate.nist.gov/SARD/",
    },
    "owasp_benchmark": {
        "name": "OWASP Benchmark",
        "license": "GPL-2.0",
        "source_url": "https://github.com/OWASP-Benchmark/BenchmarkJava",
    },
    "unsw_nb15": {
        "name": "UNSW-NB15",
        "license": "Check UNSW research terms",
        "source_url": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
    },
    "cybench": {
        "name": "Cybench",
        "license": "Check Cybench / challenge licenses",
        "source_url": "https://github.com/andyzorigin/cybench",
    },
}


def _norm_status(key: str) -> dict[str, Any]:
    out = NORMALIZED / key
    files = list(out.glob("*.jsonl")) if out.is_dir() else []
    summary = out / "normalization_summary.json"
    return {
        "normalized_dir_exists": out.is_dir(),
        "jsonl_files": [rel(p) for p in files],
        "has_summary": summary.is_file(),
        "summary_path": rel(summary) if summary.is_file() else None,
    }


def inventory_dataset(dirname: str) -> dict[str, Any]:
    root = RAW / dirname
    meta = KNOWN.get(dirname, {"name": dirname, "license": "unknown", "source_url": None})
    stats = dir_stats(root)
    g = git_info(root)
    acquisition = "missing"
    if stats["exists"] and stats["file_count"] > 0:
        acquisition = "partial" if dirname == "cybench" else "present"
        if dirname == "cybench":
            task_list = root / "task_list.txt"
            if task_list.is_file():
                listed = [ln.strip() for ln in task_list.read_text(encoding="utf-8").splitlines() if ln.strip()]
                present = sum(1 for t in listed if (root / t).exists())
                acquisition = f"partial_{present}_of_{len(listed)}"
    item = {
        "dataset_key": dirname,
        "dataset_name": meta["name"],
        "source_location": rel(root) if root.exists() else None,
        "source_url": meta.get("source_url"),
        "license": meta.get("license"),
        "file_count_excl_git": stats["file_count"],
        "size_mb_excl_git": stats["size_mb"],
        "extensions": stats["extensions"],
        "git": g,
        "acquisition_status": acquisition,
        "normalization": _norm_status(dirname if dirname != "nist_sard" else "nist_sard"),
        "known_limitations": [],
        "provenance_available": True if stats["exists"] else False,
    }
    if dirname == "cybench":
        item["known_limitations"].append("9 LosFuzzys GlacierCTF tasks listed but absent from current HEAD")
        item["known_limitations"].append("GIT_LFS_SKIP_SMUDGE may leave pointer files for some binaries")
    if dirname == "unsw_nb15":
        item["known_limitations"].append("Official CSV train/test only; full PCAP not acquired")
        item["known_limitations"].append("Prior audit: 940 identical feature rows across official splits")
    if dirname == "mitre_attack":
        item["known_limitations"].append("Combined JSONL has cross-domain STIX ID overlaps (expected)")
    if dirname == "nvd_cve":
        item["known_limitations"].append("2026 published-year count is large; investigate feed vs published timestamps")
    return item


def scan_project() -> dict[str, Any]:
    adapters = []
    for pattern in ("*adapter*.py", "*manifest*.py", "research_audit.py", "research_profile.py"):
        for path in PROJECT_ROOT.rglob(pattern):
            if any(p in path.parts for p in (".venv", "datasets", ".git")):
                continue
            adapters.append(rel(path))
    reports = [rel(p) for p in REPORTS.glob("*") if p.is_file()] if REPORTS.exists() else []
    return {
        "generated_at_utc": utc_now(),
        "project_root": str(PROJECT_ROOT),
        "adapters_and_related_scripts": sorted(set(adapters)),
        "existing_reports": reports,
        "normalized_tree": [rel(p) for p in NORMALIZED.rglob("*") if p.is_file()],
        "research_tree": [rel(p) for p in RESEARCH.rglob("*") if p.is_file()],
        "registry_csv": rel(METADATA / "dataset_registry.csv")
        if (METADATA / "dataset_registry.csv").is_file()
        else None,
        "dependency_files": [
            rel(p)
            for name in ("requirements.txt", "pyproject.toml", "environment.yml")
            if (p := PROJECT_ROOT / name).is_file()
        ],
    }


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    project = scan_project()
    write_json(REPORTS / "project_inventory.json", project)

    datasets = []
    for d in sorted(p.name for p in RAW.iterdir() if p.is_dir()) if RAW.exists() else []:
        datasets.append(inventory_dataset(d))

    inv = {
        "generated_at_utc": utc_now(),
        "datasets": datasets,
        "source_manifest": {
            ds["dataset_key"]: {
                "raw_path": ds["source_location"],
                "git_commit": (ds.get("git") or {}).get("commit"),
                "acquisition_status": ds["acquisition_status"],
            }
            for ds in datasets
        },
    }
    write_json(REPORTS / "dataset_inventory.json", inv)
    write_json(REPORTS / "source_manifest.json", inv["source_manifest"])

    csv_path = REPORTS / "dataset_inventory.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "dataset_key",
                "dataset_name",
                "source_location",
                "file_count_excl_git",
                "size_mb_excl_git",
                "acquisition_status",
                "normalized_dir_exists",
                "license",
                "git_commit",
            ],
        )
        writer.writeheader()
        for ds in datasets:
            writer.writerow(
                {
                    "dataset_key": ds["dataset_key"],
                    "dataset_name": ds["dataset_name"],
                    "source_location": ds["source_location"],
                    "file_count_excl_git": ds["file_count_excl_git"],
                    "size_mb_excl_git": ds["size_mb_excl_git"],
                    "acquisition_status": ds["acquisition_status"],
                    "normalized_dir_exists": ds["normalization"]["normalized_dir_exists"],
                    "license": ds["license"],
                    "git_commit": (ds.get("git") or {}).get("short_commit"),
                }
            )

    # Baseline quality from existing summaries + quick JSONL probes
    baseline: dict[str, Any] = {"generated_at_utc": utc_now(), "components": {}}
    for key, summary_name in (
        ("mitre_attack", NORMALIZED / "mitre_attack" / "normalization_summary.json"),
        ("nvd_cve", NORMALIZED / "nvd_cve" / "normalization_summary.json"),
    ):
        if summary_name.is_file():
            baseline["components"][key] = json.loads(summary_name.read_text(encoding="utf-8"))
        else:
            baseline["components"][key] = {"status": "missing_summary"}

    write_json(REPORTS / "baseline_quality_report.json", baseline)
    md = [
        "# Baseline Quality Report",
        "",
        f"Generated: `{utc_now()}`",
        "",
        "## Dataset inventory (excl. .git)",
        "",
        "| Dataset | Files | Size MB | Acquisition | Normalized |",
        "|---|---:|---:|---|---|",
    ]
    for ds in datasets:
        md.append(
            f"| {ds['dataset_name']} | {ds['file_count_excl_git']} | {ds['size_mb_excl_git']} | "
            f"{ds['acquisition_status']} | {ds['normalization']['normalized_dir_exists']} |"
        )
    md.extend(
        [
            "",
            "## Existing normalized summaries",
            "",
            f"- MITRE: `{baseline['components'].get('mitre_attack', {})}`",
            f"- NVD: unique CVEs / total from summary if present",
            "",
            "## Notes",
            "",
            "- Raw trees are immutable; inventory never writes under `datasets/raw/`.",
            "- Cybench acquisition remains partial if LosFuzzys tasks are missing.",
            "",
        ]
    )
    (REPORTS / "baseline_quality_report.md").write_text("\n".join(md), encoding="utf-8")
    LOGGER.info("Wrote inventory reports under %s", REPORTS)
    print(json.dumps({"datasets": len(datasets), "reports": rel(REPORTS)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
