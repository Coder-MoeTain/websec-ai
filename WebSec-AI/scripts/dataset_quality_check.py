#!/usr/bin/env python3
"""Inventory, basic quality signals, and cross-dataset path duplicate checks."""

from __future__ import annotations

import csv
import hashlib
import json
import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "datasets" / "raw"
META = ROOT / "datasets" / "metadata"
REPORTS = ROOT / "datasets" / "reports"
REGISTRY = META / "dataset_registry.csv"

DATASETS = {
    "MITRE_ATT&CK": RAW / "mitre_attack",
    "NVD_CVE": RAW / "nvd_cve",
    "NIST_SARD": RAW / "nist_sard",
    "OWASP_Benchmark": RAW / "owasp_benchmark",
    "UNSW_NB15": RAW / "unsw_nb15",
    "Cybench": RAW / "cybench",
}

SKIP_DIR_NAMES = {".git", "__pycache__", ".venv", "node_modules"}
HASH_SAMPLE_LIMIT = 5000
HASH_MAX_BYTES = 32 * 1024 * 1024


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iter_files(root: Path):
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for name in filenames:
            yield Path(dirpath) / name


def file_sha256(path: Path, max_bytes: int = HASH_MAX_BYTES) -> str | None:
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return None
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def summarize_dataset(name: str, path: Path) -> dict:
    info: dict = {
        "dataset": name,
        "path": str(path.relative_to(ROOT)) if path.exists() else str(path),
        "present": path.exists(),
        "file_count": 0,
        "total_bytes": 0,
        "extensions": {},
        "empty_files": 0,
        "largest_files": [],
        "notes": [],
    }
    if not path.exists():
        info["notes"].append("missing")
        return info

    sizes: list[tuple[int, str]] = []
    ext_counts: dict[str, int] = defaultdict(int)
    for fp in iter_files(path):
        try:
            size = fp.stat().st_size
        except OSError:
            continue
        info["file_count"] += 1
        info["total_bytes"] += size
        if size == 0:
            info["empty_files"] += 1
        ext = fp.suffix.lower() or "<none>"
        ext_counts[ext] += 1
        sizes.append((size, str(fp.relative_to(path))))

    info["extensions"] = dict(sorted(ext_counts.items(), key=lambda x: (-x[1], x[0]))[:20])
    sizes.sort(reverse=True)
    info["largest_files"] = [
        {"relpath": rel, "bytes": sz} for sz, rel in sizes[:10]
    ]

    # Dataset-specific light checks
    if name == "NVD_CVE":
        metas = list(path.glob("*.meta"))
        gz = list(path.glob("*.json.gz"))
        info["notes"].append(f"meta_files={len(metas)} gz_files={len(gz)}")
    elif name == "NIST_SARD":
        zips = list(path.glob("*.zip"))
        java = path / "juliet-java-v1-3"
        info["notes"].append(f"zip_files={len(zips)} juliet_extracted={java.exists()}")
    elif name == "UNSW_NB15":
        csvs = list(path.glob("*.csv"))
        info["notes"].append(f"top_level_csv={len(csvs)}")
        for csv_path in csvs:
            try:
                with csv_path.open("r", encoding="utf-8", errors="replace") as f:
                    rows = sum(1 for _ in f)
                info["notes"].append(f"{csv_path.name}_rows={rows}")
            except OSError:
                pass
    elif name == "MITRE_ATT&CK":
        ent = path / "enterprise-attack" / "enterprise-attack.json"
        info["notes"].append(f"enterprise_attack_json={ent.exists()}")
    elif name == "OWASP_Benchmark":
        info["notes"].append(f"git={ (path / '.git').exists() }")
    elif name == "Cybench":
        info["notes"].append(f"git={ (path / '.git').exists() }")

    return info


def duplicate_scan(datasets: dict[str, Path]) -> dict:
    hash_map: dict[str, list[dict]] = defaultdict(list)
    hashed = skipped_large = 0
    for name, root in datasets.items():
        if not root.exists():
            continue
        count = 0
        for fp in iter_files(root):
            if count >= HASH_SAMPLE_LIMIT:
                break
            digest = file_sha256(fp)
            if digest is None:
                skipped_large += 1
                continue
            hashed += 1
            count += 1
            hash_map[digest].append(
                {
                    "dataset": name,
                    "path": str(fp.relative_to(ROOT)),
                    "bytes": fp.stat().st_size,
                }
            )

    dup_groups = []
    for digest, items in hash_map.items():
        if len(items) < 2:
            continue
        # Ignore exact same relative basename collisions that are intentional mirrors? keep all
        paths = {i["path"] for i in items}
        if len(paths) < 2:
            continue
        dup_groups.append({"sha256": digest, "count": len(items), "files": items})

    dup_groups.sort(key=lambda g: (-g["count"], g["sha256"]))
    return {
        "files_hashed": hashed,
        "files_skipped_large_or_unreadable": skipped_large,
        "hash_sample_limit_per_dataset": HASH_SAMPLE_LIMIT,
        "duplicate_groups": len(dup_groups),
        "groups": dup_groups[:200],
    }


def update_registry(summaries: list[dict]) -> None:
    present = {s["dataset"]: s["present"] and s["file_count"] > 0 for s in summaries}
    rows = []
    with REGISTRY.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames or []
        for row in reader:
            name = row["dataset_name"]
            if present.get(name):
                row["status"] = "Acquired"
            rows.append(row)
    with REGISTRY.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    summaries = [summarize_dataset(n, p) for n, p in DATASETS.items()]
    dups = duplicate_scan(DATASETS)
    report = {
        "generated_at": utc_now(),
        "root": str(ROOT),
        "datasets": summaries,
        "duplicates": dups,
        "totals": {
            "datasets_present": sum(1 for s in summaries if s["present"]),
            "files": sum(s["file_count"] for s in summaries),
            "bytes": sum(s["total_bytes"] for s in summaries),
            "empty_files": sum(s["empty_files"] for s in summaries),
        },
    }
    out_json = REPORTS / "dataset_quality_report.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Markdown summary
    lines = [
        f"# Dataset quality report",
        f"",
        f"Generated: `{report['generated_at']}`",
        f"",
        f"| Dataset | Present | Files | Size (MB) | Empty | Notes |",
        f"|---|---|---:|---:|---:|---|",
    ]
    for s in summaries:
        mb = round(s["total_bytes"] / (1024 * 1024), 2)
        notes = "; ".join(s["notes"]) if s["notes"] else "-"
        lines.append(
            f"| {s['dataset']} | {s['present']} | {s['file_count']} | {mb} | {s['empty_files']} | {notes} |"
        )
    lines.extend(
        [
            "",
            "## Duplicate scan",
            f"- Files hashed: {dups['files_hashed']}",
            f"- Skipped (large/unreadable): {dups['files_skipped_large_or_unreadable']}",
            f"- Duplicate groups: {dups['duplicate_groups']}",
            "",
            "See `dataset_quality_report.json` for group details.",
        ]
    )
    out_md = REPORTS / "dataset_quality_report.md"
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")

    update_registry(summaries)
    print(json.dumps(report["totals"], indent=2))
    print(f"Wrote {out_json}")
    print(f"Wrote {out_md}")
    print("Updated registry statuses for acquired datasets")


if __name__ == "__main__":
    main()
