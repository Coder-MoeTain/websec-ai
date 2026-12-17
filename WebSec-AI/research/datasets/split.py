#!/usr/bin/env python3
"""Deterministic group-aware splits for websec_ai_v2 (70/15/15)."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import defaultdict
from pathlib import Path
from typing import Any

from research.datasets.io_utils import load_jsonl, utc_now, write_json, write_jsonl
from research.datasets.paths import BENCHMARK, CURATED_FILES, MANIFESTS, REPORTS, SPLITS, ensure_dirs
from research.datasets.sealed import load_sealed_blocklist

SEED = "websec-ai-v2-split-seed-42"


def _stable_bucket(group: str) -> float:
    digest = hashlib.sha256(f"{SEED}:{group}".encode("utf-8")).hexdigest()
    return int(digest[:12], 16) / float(16**12)


def assign_split(group: str) -> str:
    x = _stable_bucket(group)
    if x < 0.70:
        return "train"
    if x < 0.85:
        return "development"
    return "sealed_test"


def run_split() -> dict[str, Any]:
    ensure_dirs()
    sealed = load_sealed_blocklist()
    all_rows: list[dict[str, Any]] = []
    for path in CURATED_FILES.values():
        all_rows.extend(load_jsonl(path))

    # Group by leakage_group
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in all_rows:
        groups[str(row.get("leakage_group") or row.get("id"))].append(row)

    split_counts = {"train": 0, "development": 0, "sealed_test": 0}
    rewritten: dict[str, list[dict[str, Any]]] = defaultdict(list)
    leakage_events = []

    for group, rows in groups.items():
        # If any source id is sealed, force sealed_test only if we keep them; else drop from train/dev
        force_test = False
        for row in rows:
            src = str((row.get("source") or {}).get("source_record_id") or "")
            if src in sealed["id_set"]:
                force_test = True
                leakage_events.append({"group": group, "id": row.get("id"), "action": "force_sealed_test"})
                break
        split = "sealed_test" if force_test else assign_split(group)
        for row in rows:
            row = dict(row)
            row["split"] = split
            split_counts[split] = split_counts.get(split, 0) + 1
            cat = str(row.get("category"))
            rewritten[cat].append(row)

    # Write curated files back with split labels (still under websec_ai_v2 only)
    for cat, path in CURATED_FILES.items():
        write_jsonl(path, rewritten.get(cat, []))

    train_rows, dev_rows, test_rows = [], [], []
    for rows in rewritten.values():
        for row in rows:
            if row["split"] == "train":
                train_rows.append(row)
            elif row["split"] == "development":
                dev_rows.append(row)
            else:
                test_rows.append(row)

    write_jsonl(SPLITS / "train.jsonl", train_rows)
    write_jsonl(SPLITS / "development.jsonl", dev_rows)
    write_jsonl(SPLITS / "sealed_test.jsonl", test_rows)
    write_jsonl(BENCHMARK / "dev.jsonl", dev_rows)
    write_jsonl(BENCHMARK / "sealed_test.jsonl", test_rows)

    # Integrity: no group appears in multiple splits
    group_splits: dict[str, set[str]] = defaultdict(set)
    for row in train_rows + dev_rows + test_rows:
        group_splits[str(row.get("leakage_group"))].add(row["split"])
    multi = {g: sorted(s) for g, s in group_splits.items() if len(s) > 1}

    # Sealed IDs must not appear in train/dev
    sealed_leak = []
    for row in train_rows + dev_rows:
        src = str((row.get("source") or {}).get("source_record_id") or "")
        if src in sealed["id_set"]:
            sealed_leak.append(row.get("id"))

    report = {
        "generated_at_utc": utc_now(),
        "seed": SEED,
        "ratios": {"train": 0.70, "development": 0.15, "sealed_test": 0.15},
        "split_counts": {
            "train": len(train_rows),
            "development": len(dev_rows),
            "sealed_test": len(test_rows),
        },
        "n_groups": len(groups),
        "groups_in_multiple_splits": multi,
        "sealed_ids_in_train_or_dev": sealed_leak,
        "ok": not multi and not sealed_leak,
        "force_test_events_n": len(leakage_events),
    }
    write_json(REPORTS / "split_integrity_report.json", report)
    write_json(MANIFESTS / "split_manifest.json", report)

    md = [
        "# Split Integrity Report",
        "",
        f"- Seed: `{SEED}`",
        f"- Train/Dev/Sealed: **{len(train_rows)} / {len(dev_rows)} / {len(test_rows)}**",
        f"- OK: **{report['ok']}**",
        f"- Groups spanning multiple splits: **{len(multi)}**",
        f"- Sealed IDs in train/dev: **{len(sealed_leak)}**",
        "",
    ]
    (REPORTS / "split_integrity_report.md").write_text("\n".join(md), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.parse_args()
    report = run_split()
    print(json.dumps({"ok": report["ok"], "split_counts": report["split_counts"]}, indent=2))
    if not report["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
