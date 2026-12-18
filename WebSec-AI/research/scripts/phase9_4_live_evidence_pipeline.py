"""Phase 9.4 — Real evidence pipeline runner (no scanners / GPU / LIVE gates)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_9_4_evidence_pipeline"
PILOT = ROOT / "datasets/reports/phase8/task_9_3_live_pilot"


def main() -> int:
    for k in (
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_MILESTONE_B_INFER",
    ):
        os.environ.pop(k, None)

    OUT.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    proc = subprocess.run(
        [py, "-m", "pytest", "tests/test_phase9_4_live_evidence_pipeline.py", "-q", "--tb=line"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    (OUT / "PYTEST.json").write_text(
        json.dumps(
            {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr},
            indent=2,
        ),
        encoding="utf-8",
    )

    from research.phase8_agent_v1.live_evidence_pipeline import run_live_evidence_pipeline

    pack = run_live_evidence_pipeline(pilot_dir=PILOT, out_dir=OUT)
    checks = [
        {"id": "pipeline_ok", "pass": bool(pack.get("ok"))},
        {"id": "cas_all_ok", "pass": bool(pack.get("cas_all_ok"))},
        {"id": "findings_present", "pass": int((pack.get("normalized") or {}).get("n_findings") or 0) >= 1},
        {
            "id": "no_confirmed",
            "pass": (pack.get("verification") or {}).get("any_confirmed") is False
            and (pack.get("honesty") or {}).get("any_finding_confirmed") is False,
        },
        {"id": "scanners_not_rerun", "pass": (pack.get("honesty") or {}).get("scanners_rerun") is False},
        {"id": "live_gates_closed", "pass": (pack.get("honesty") or {}).get("live_gates_opened") is False},
        {"id": "gpu_off", "pass": (pack.get("honesty") or {}).get("gpu_inference") is False},
        {"id": "pytest", "pass": proc.returncode == 0},
    ]
    n_pass = sum(1 for c in checks if c["pass"])
    summary = {
        "schema_version": "websec_phase9_4_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "n_findings": (pack.get("normalized") or {}).get("n_findings"),
        "n_duplicates": (pack.get("deduplication") or {}).get("n_duplicates"),
        "cas_all_ok": pack.get("cas_all_ok"),
        "blinded_cases": (pack.get("blinded_review") or {}).get("n_cases"),
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "changed_files": [
            "research/phase8_agent_v1/live_evidence_pipeline.py",
            "research/phase8_agent_v1/finding_verify.py",
            "tests/test_phase9_4_live_evidence_pipeline.py",
            "research/scripts/phase9_4_live_evidence_pipeline.py",
        ],
        "honesty": pack.get("honesty"),
    }
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in (
        "all_checks_pass", "n_pass", "n_checks", "n_findings", "n_duplicates",
        "cas_all_ok", "blinded_cases", "honesty",
    )}, indent=2))
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
