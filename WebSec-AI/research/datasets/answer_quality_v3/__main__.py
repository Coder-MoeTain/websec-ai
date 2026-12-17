#!/usr/bin/env python3
"""CLI workflows for answer-quality V3 / independent eval V1 (Task 6.32).

Commands (dataset infrastructure only — no model training):

  python -m research.datasets.answer_quality_v3 build-training
  python -m research.datasets.answer_quality_v3 build-development
  python -m research.datasets.answer_quality_v3 build-sealed
  python -m research.datasets.answer_quality_v3 build-evaluation
  python -m research.datasets.answer_quality_v3 validate
  python -m research.datasets.answer_quality_v3 contamination-audit
  python -m research.datasets.answer_quality_v3 manifest
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def _usage() -> None:
    print(__doc__)


def main() -> None:
    if len(sys.argv) < 2:
        _usage()
        raise SystemExit(2)
    cmd = sys.argv[1]
    rest = sys.argv[2:]

    if cmd in {"build-training", "build_training"}:
        from research.datasets.answer_quality_v3.build_training import build_training

        include_phase2 = "--no-phase2" not in rest
        limit = 400
        for i, a in enumerate(rest):
            if a == "--phase2-limit" and i + 1 < len(rest):
                limit = int(rest[i + 1])
        result = build_training(include_phase2_candidates=include_phase2, phase2_limit=limit)
        print(json.dumps({"ok": True, "n": result["quality"]["n_records"], "reviewed": result["quality"]["n_reviewed"]}, indent=2))
        return

    if cmd in {"build-evaluation", "build_evaluation", "build-development", "build-sealed"}:
        # Development + sealed are produced together; sealed gold stays isolated on disk.
        from research.datasets.answer_quality_v3.build_evaluation import build_evaluation

        result = build_evaluation()
        print(
            json.dumps(
                {
                    "ok": True,
                    "n": result["quality"]["n_cases"],
                    "development": result["quality"]["n_development"],
                    "sealed": result["quality"]["n_sealed"],
                    "reviewed": result["quality"]["n_reviewed"],
                    "command": cmd,
                },
                indent=2,
            )
        )
        return

    if cmd in {"validate", "validation"}:
        from research.datasets.answer_quality_v3.validate import validate_evaluation, validate_training

        out = {"training": validate_training(), "evaluation": validate_evaluation()}
        print(json.dumps(out, indent=2, default=str))
        return

    if cmd in {"contamination-audit", "contamination", "audit-contamination"}:
        from research.datasets.answer_quality_v3.validate import contamination_audit

        print(json.dumps(contamination_audit(), indent=2, default=str))
        return

    if cmd in {"manifest", "manifests"}:
        from research.datasets.answer_quality_v3.paths import EVAL_MANIFESTS, REPORT_ROOT, TRAIN_MANIFESTS
        from research.datasets.io_utils import load_jsonl

        # Re-export manifests into task report folder without mutating immutable versions.
        train_m = TRAIN_MANIFESTS / "DATASET_MANIFEST.json"
        eval_m = EVAL_MANIFESTS / "DATASET_MANIFEST.json"
        REPORT_ROOT.mkdir(parents=True, exist_ok=True)
        combined = {
            "training_manifest": json.loads(train_m.read_text(encoding="utf-8")) if train_m.is_file() else None,
            "evaluation_manifest": json.loads(eval_m.read_text(encoding="utf-8")) if eval_m.is_file() else None,
        }
        out = REPORT_ROOT / "DATASET_MANIFEST.json"
        out.write_text(json.dumps(combined, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"wrote": str(out), "train_n": (combined["training_manifest"] or {}).get("n_records"), "eval_n": (combined["evaluation_manifest"] or {}).get("n_cases")}, indent=2))
        return

    if cmd in {"help", "-h", "--help"}:
        _usage()
        return

    print(f"Unknown command: {cmd}", file=sys.stderr)
    _usage()
    raise SystemExit(2)


if __name__ == "__main__":
    main()
