#!/usr/bin/env python3
"""CLI workflows for answer-quality V3 / independent eval V1 (Task 6.32).

Commands (dataset infrastructure only — no model training):

  python -m research.datasets.answer_quality_v3 build-training
  python -m research.datasets.answer_quality_v3 build-development
  python -m research.datasets.answer_quality_v3 build-sealed
  python -m research.datasets.answer_quality_v3 build-evaluation
  python -m research.datasets.answer_quality_v3 validate
  python -m research.datasets.answer_quality_v3 contamination-audit
  python -m research.datasets.answer_quality_v3 triage-near-duplicates
  python -m research.datasets.answer_quality_v3 review-candidates
  python -m research.datasets.answer_quality_v3 readiness-gates
  python -m research.datasets.answer_quality_v3 apply-curation
  python -m research.datasets.answer_quality_v3 pass2
  python -m research.datasets.answer_quality_v3 pass3
  python -m research.datasets.answer_quality_v3 pass4
  python -m research.datasets.answer_quality_v3 pass5
  python -m research.datasets.answer_quality_v3 pass6
  python -m research.datasets.answer_quality_v3 manifest
"""

from __future__ import annotations

import json
import sys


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

    if cmd in {"triage-near-duplicates", "triage", "near-duplicates"}:
        from research.datasets.answer_quality_v3.triage_near_duplicates import triage

        threshold = 0.92
        for i, a in enumerate(rest):
            if a == "--threshold" and i + 1 < len(rest):
                threshold = float(rest[i + 1])
        print(json.dumps(triage(threshold=threshold), indent=2))
        return

    if cmd in {"review-candidates", "review"}:
        from research.datasets.answer_quality_v3.review_candidates import ensure_disagreement_log, review_pass

        ensure_disagreement_log()
        print(json.dumps(review_pass(), indent=2, default=str))
        return

    if cmd in {"apply-curation", "apply_curation", "curate"}:
        from research.datasets.answer_quality_v3.apply_curation import apply

        print(json.dumps(apply(), indent=2))
        return

    if cmd in {"pass2", "pass-2", "curation-pass2"}:
        from research.datasets.answer_quality_v3.pass2_curation import main as pass2_main

        pass2_main()
        return

    if cmd in {"pass3", "pass-3", "curation-pass3"}:
        from research.datasets.answer_quality_v3.pass3_integrity import main as pass3_main

        pass3_main()
        return

    if cmd in {"pass4", "pass-4", "curation-pass4"}:
        from research.datasets.answer_quality_v3.pass4_expansion import main as pass4_main

        pass4_main()
        return

    if cmd in {"pass5", "pass-5", "external-pilot", "task-6.34"}:
        from research.datasets.answer_quality_v3.pass5_external_pilot import main as pass5_main

        pass5_main()
        return

    if cmd in {"pass6", "pass-6", "independent-validation", "task-6.35"}:
        from research.datasets.answer_quality_v3.pass6_independent_validation import main as pass6_main

        pass6_main()
        return

    if cmd in {"readiness-gates", "gates", "training-readiness"}:
        from research.datasets.answer_quality_v3.review_candidates import isolation_and_gates
        from research.datasets.answer_quality_v3.validate import contamination_audit

        contam = contamination_audit()
        gates = isolation_and_gates()
        # Update contamination gate from live audit
        gates["checklist"]["no_train_dev_sealed_contamination"] = {
            "met": contam.get("exact_question_overlap_n", 1) == 0 and contam.get("sealed_gold_blocked_for_training_caller") is True,
            "detail": (
                f"exact_overlap={contam.get('exact_question_overlap_n')}; "
                f"sealed_blocked={contam.get('sealed_gold_blocked_for_training_caller')}"
            ),
        }
        gates["all_gates_met"] = all(v["met"] is True for v in gates["checklist"].values())
        gates["contamination_audit"] = {
            "exact_question_overlap_n": contam.get("exact_question_overlap_n"),
            "sealed_gold_blocked_for_training_caller": contam.get("sealed_gold_blocked_for_training_caller"),
        }
        from research.datasets.answer_quality_v3.paths import REPORT_ROOT, TRAIN_REPORTS
        from research.datasets.io_utils import write_json

        write_json(TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json", gates)
        write_json(REPORT_ROOT / "TRAINING_READINESS_CHECKLIST.json", gates)
        print(json.dumps(gates, indent=2, default=str))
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
