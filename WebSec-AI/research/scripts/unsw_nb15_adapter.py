#!/usr/bin/env python3
"""Normalize UNSW-NB15 official CSV train/test into JSONL; preserve official splits."""

from __future__ import annotations

import csv
import hashlib
from collections import Counter
from pathlib import Path
from typing import Any

from _common import (
    NORMALIZED,
    RAW,
    REPORTS,
    SCHEMA_VERSION,
    base_record,
    rel,
    setup_logging,
    sha256_file,
    utc_now,
    write_json,
    write_jsonl,
)

LOGGER = setup_logging("websec.unsw")


def feature_fingerprint(row: dict[str, str], id_key: str = "id") -> str:
    parts = []
    for key in sorted(row.keys()):
        if key == id_key:
            continue
        parts.append(f"{key}={row[key]}")
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def load_split(path: Path, split: str, file_hash: str) -> tuple[list[dict[str, Any]], dict[str, str]]:
    records: list[dict[str, Any]] = []
    fps: dict[str, str] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            rid = row.get("id") or ""
            fp = feature_fingerprint(row)
            fps[rid] = fp
            attack = row.get("attack_cat") or row.get("attack_cat ".strip()) or ""
            label = row.get("label")
            records.append(
                base_record(
                    record_id=f"unsw-{split}-{rid}",
                    dataset="unsw_nb15",
                    source_record_id=str(rid),
                    task_type="network_flow_classification",
                    domain=["network_security"],
                    input_obj={
                        "features": {k: v for k, v in row.items() if k not in {"attack_cat", "label"}},
                        "description": (
                            f"UNSW-NB15 {split} flow id={rid}. Official partition preserved."
                        ),
                    },
                    finding={
                        "attack_cat": attack,
                        "label": label,
                    },
                    labels={"attack_cat": attack, "label": label, "official_split": split},
                    evidence=[
                        {
                            "evidence_type": "official_csv_row",
                            "split": split,
                            "feature_fingerprint": fp,
                        }
                    ],
                    provenance={
                        "raw_path": rel(path),
                        "content_hash": file_hash,
                        "hash_algorithm": "sha256",
                        "annotation_method": "source_extracted",
                        "review_status": "source_authoritative",
                        "license": "Check UNSW-NB15 terms; cite Moustafa & Slay (MilCIS 2015)",
                    },
                    split=split,
                    source_extra={"official_split": split},
                )
            )
    return records, fps


def main() -> int:
    raw = RAW / "unsw_nb15"
    train_path = raw / "UNSW_NB15_training-set.csv"
    test_path = raw / "UNSW_NB15_testing-set.csv"
    if not train_path.is_file() or not test_path.is_file():
        raise SystemExit("UNSW train/test CSV missing")

    train_hash = sha256_file(train_path)
    test_hash = sha256_file(test_path)
    train_records, train_fps = load_split(train_path, "train", train_hash)
    test_records, test_fps = load_split(test_path, "test", test_hash)

    train_fp_set = set(train_fps.values())
    test_fp_set = set(test_fps.values())
    overlap = train_fp_set & test_fp_set

    out_dir = NORMALIZED / "unsw_nb15"
    train_out = out_dir / "unsw_nb15_train.jsonl"
    test_out = out_dir / "unsw_nb15_test.jsonl"
    write_jsonl(train_out, train_records)
    write_jsonl(test_out, test_records)

    label_train = Counter(r["labels"]["attack_cat"] for r in train_records)
    label_test = Counter(r["labels"]["attack_cat"] for r in test_records)

    summary = {
        "generated_at_utc": utc_now(),
        "schema_version": SCHEMA_VERSION,
        "train_rows": len(train_records),
        "test_rows": len(test_records),
        "feature_row_overlap_vs_test": len(overlap),
        "feature_row_overlap_rate_vs_test": round(len(overlap) / max(1, len(test_fps)), 6),
        "policy": "Official splits preserved; overlapping feature rows NOT deleted.",
        "label_distribution_train": dict(label_train),
        "label_distribution_test": dict(label_test),
        "outputs": {"train": rel(train_out), "test": rel(test_out)},
        "sha256": {"train": train_hash, "test": test_hash},
    }
    write_json(out_dir / "normalization_summary.json", summary)

    REPORTS.mkdir(parents=True, exist_ok=True)
    sens = {
        "generated_at_utc": utc_now(),
        "dataset": "unsw_nb15",
        "identical_feature_rows_across_official_splits": len(overlap),
        "action": "reported_only",
        "deletion": False,
        "note": (
            "Sensitivity report only. Official train/test identity is preserved for "
            "benchmark comparability. Consumers may optionally exclude overlapping "
            "fingerprints for ablation studies."
        ),
    }
    write_json(REPORTS / "unsw_nb15_dedup_sensitivity.json", sens)
    (REPORTS / "unsw_nb15_dedup_sensitivity.md").write_text(
        "# UNSW-NB15 Deduplication Sensitivity\n\n"
        f"- Identical feature-row fingerprints across official splits: **{len(overlap)}**\n"
        f"- Overlap rate vs test: **{summary['feature_row_overlap_rate_vs_test']}**\n"
        "- Action: **reported only** — rows not deleted.\n",
        encoding="utf-8",
    )
    LOGGER.info(
        "UNSW: train=%s test=%s overlap=%s",
        len(train_records),
        len(test_records),
        len(overlap),
    )
    print(summary["train_rows"], summary["test_rows"], len(overlap))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
