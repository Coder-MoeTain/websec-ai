"""CLI: Phase 8.9H independent human-review package (no fabricated judgments)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_review_v1.phase8_9h import (  # noqa: E402
    REPORT_DIR,
    build_8_9h_package,
)


def main() -> int:
    pack = build_8_9h_package(write=True)
    summary = {
        "phase": "8.9H",
        "package_id": pack["manifest"]["package_id"],
        "status": pack["manifest"]["status"],
        "n_blinded": pack["n_blinded"],
        "n_held_out": pack["manifest"]["n_held_out"],
        "human_validation_claimed": pack["manifest"]["human_validation_claimed"],
        "reviews_completed": pack["manifest"]["reviews_completed"],
        "fabricated_judgments": pack["manifest"]["fabricated_judgments"],
        "agreement_8_9h": pack["agreement_8_9h"]["status"],
        "agreement_8_9d": pack["agreement_8_9d"]["status"],
        "author_consistency_held_out": pack["author_consistency_audit"]["agreement_rate"],
        "phase8_9d_paired_completed": pack["phase8_9d_audit"]["n_paired_completed"],
        "baseline_8_9e_per_case_sha256": pack["manifest"]["baseline_8_9e_per_case_sha256"],
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
        "paths": pack["paths"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
