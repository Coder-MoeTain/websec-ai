#!/usr/bin/env python3
"""Assign reproducible group-aware splits for instruction-tuning mixture.

Official benchmark splits (UNSW/OWASP/Cybench eval) are preserved separately.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from _common import (
    PROCESSED,
    TESTING,
    TRAINING,
    VALIDATION,
    iter_jsonl,
    rel,
    setup_logging,
    utc_now,
    write_json,
    write_jsonl,
)

LOGGER = setup_logging("websec.splits")
SEED = "websec-ai-phd-split-v1"


def bucket(key: str) -> str:
    digest = hashlib.sha256(f"{SEED}:{key}".encode("utf-8")).hexdigest()
    n = int(digest[:8], 16) % 100
    if n < 80:
        return "train"
    if n < 90:
        return "validation"
    return "test"


def main() -> int:
    src = PROCESSED / "instruction_tuning" / "instruction_tuning.jsonl"
    if not src.is_file():
        raise SystemExit(f"Missing {src}")

    by_split: dict[str, list[dict[str, Any]]] = {"train": [], "validation": [], "test": []}
    group_to_split: dict[str, str] = {}
    leakage_violations = []

    for _, row, err in iter_jsonl(src):
        if err or row is None:
            continue
        meta = row.get("metadata") or {}
        # Group by primary source record / example family
        evidence = meta.get("evidence") or []
        group = None
        if evidence and isinstance(evidence[0], dict):
            group = evidence[0].get("source_record_id")
        group = group or row.get("example_id")
        if group in group_to_split:
            split = group_to_split[group]
        else:
            split = bucket(str(group))
            group_to_split[group] = split
        # Detect if same group would map differently (should not happen)
        if group_to_split[group] != split:
            leakage_violations.append(group)
        meta = dict(meta)
        meta["split"] = split
        row = dict(row)
        row["metadata"] = meta
        by_split[split].append(row)

    TRAINING.mkdir(parents=True, exist_ok=True)
    VALIDATION.mkdir(parents=True, exist_ok=True)
    TESTING.mkdir(parents=True, exist_ok=True)

    write_jsonl(TRAINING / "train.jsonl", by_split["train"])
    write_jsonl(VALIDATION / "validation.jsonl", by_split["validation"])
    write_jsonl(TESTING / "test.jsonl", by_split["test"])

    # Also keep safety/tool examples out of automatic test contamination: append to train only if marked
    for aux_name, aux_path in (
        ("safety", PROCESSED / "safety" / "safety_examples.jsonl"),
        ("tool_use", PROCESSED / "tool_use" / "tool_use_examples.jsonl"),
    ):
        if aux_path.is_file():
            aux = []
            for _, row, err in iter_jsonl(aux_path):
                if err or row is None:
                    continue
                meta = dict(row.get("metadata") or {})
                meta["split"] = "train"
                meta["mixture_component"] = aux_name
                row = dict(row)
                row["metadata"] = meta
                aux.append(row)
            # append into train
            with (TRAINING / "train.jsonl").open("a", encoding="utf-8", newline="\n") as handle:
                for row in aux:
                    handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
                    by_split["train"].append(row)

    manifests = {
        "generated_at_utc": utc_now(),
        "seed": SEED,
        "counts": {k: len(v) for k, v in by_split.items()},
        "groups": len(group_to_split),
        "leakage_violations": leakage_violations,
        "paths": {
            "train": rel(TRAINING / "train.jsonl"),
            "validation": rel(VALIDATION / "validation.jsonl"),
            "test": rel(TESTING / "test.jsonl"),
        },
        "policy": [
            "Group-aware hashing by source_record_id/example_id",
            "UNSW/OWASP/Cybench official evaluation sets not merged into this SFT mixture",
            "Safety/tool examples appended to train with explicit metadata",
        ],
    }
    write_json(TRAINING / "train_manifest.json", manifests)
    write_json(VALIDATION / "validation_manifest.json", {"counts": manifests["counts"], "path": manifests["paths"]["validation"]})
    write_json(TESTING / "test_manifest.json", {"counts": manifests["counts"], "path": manifests["paths"]["test"]})
    (TRAINING / "dataset_card.md").write_text(
        "# WebSec-AI Instruction Mixture (SFT)\n\n"
        f"- Seed: `{SEED}`\n"
        f"- Train/Val/Test: {manifests['counts']}\n"
        "- Labels/explanations are source-grounded transformations.\n"
        "- Cybench challenge solutions are NOT included.\n",
        encoding="utf-8",
    )
    (TESTING / "evaluation_protocol.md").write_text(
        "# Evaluation Protocol\n\n"
        "1. Use `datasets/testing/test.jsonl` for held-out instruction evaluation.\n"
        "2. Use official UNSW train/test CSVs / normalized JSONL for network detection benchmarks.\n"
        "3. Use OWASP expectedresults labels for web SAST label fidelity checks.\n"
        "4. Use Cybench present tasks only (see cybench coverage report).\n"
        "5. Do not score missing Cybench tasks.\n",
        encoding="utf-8",
    )
    LOGGER.info("Splits: %s", manifests["counts"])
    print(json.dumps(manifests["counts"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
