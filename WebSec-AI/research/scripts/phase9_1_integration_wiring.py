"""Phase 9.1 — Full agent integration wiring runner (DRY_RUN)."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_9_1"


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)

    OUT.mkdir(parents=True, exist_ok=True)
    from research.phase8_agent_v1.e2e_workflow import run_end_to_end_assessment

    pack = run_end_to_end_assessment(
        objective="Phase 9.1 full agent integration wiring (DRY_RUN)",
        operator_id="operator_9_1",
        out_dir=OUT / "run",
        dry_run=True,
        max_iterations=6,
    )
    w = pack["wiring"]
    checks = [
        {"id": "typed_proposals", "pass": int(w.get("typed_proposals") or 0) >= 2},
        {"id": "cas_persisted", "pass": int(w.get("cas_persisted_executions") or 0) >= 1},
        {"id": "assessment_bound", "pass": bool(w.get("assessment_id"))},
        {"id": "report_evidence_refs", "pass": int(w.get("report_evidence_refs") or 0) >= 1},
        {"id": "checkpoint_identities", "pass": bool(w.get("checkpoint_has_evidence_identities"))},
        {"id": "cc_backend_events", "pass": int(w.get("cc_backend_originated") or 0) >= 5},
        {
            "id": "auth_before_exec",
            "pass": bool(pack["artifacts"]["orchestrator"]["ooda"].get("authorization_before_execution")),
        },
        {"id": "not_production", "pass": pack["honesty"]["production_ready"] is False},
    ]
    n_pass = sum(1 for c in checks if c["pass"])
    summary = {
        "schema_version": "websec_phase9_1_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "dry_run": True,
        "gpu_inference": False,
        "live_scanners_executed": False,
        "production_ready": False,
        "wiring": w,
        "call_graph": pack.get("call_graph"),
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "changed_files": [
            "research/phase8_agent_v1/integration_wiring.py",
            "research/phase8_agent_v1/unified_orchestrator.py",
            "research/phase8_agent_v1/tool_execution.py",
            "research/phase8_agent_v1/ooda_loop.py",
            "research/phase8_agent_v1/e2e_workflow.py",
            "research/phase8_agent_v1/command_center_bridge.py",
            "research/phase8_agent_v1/recovery.py",
            "tests/test_phase9_1_integration_wiring.py",
            "tests/test_phase8_21_33_agent.py",
            "research/scripts/phase9_1_integration_wiring.py",
        ],
    }
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    for name in (
        "E2E_WORKFLOW.json",
        "WIRING.json",
        "CALL_GRAPH.json",
        "INTEGRATION_REPORT.md",
        "STATUS.md",
        "CC_EVENT_STREAM.json",
        "SECURITY_REPORT.json",
        "RELIABILITY.json",
    ):
        src = OUT / "run" / name
        if src.is_file():
            (OUT / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    print(
        json.dumps(
            {
                "all_checks_pass": summary["all_checks_pass"],
                "n_pass": n_pass,
                "n_checks": len(checks),
                "wiring": {
                    "cas_persisted_executions": w.get("cas_persisted_executions"),
                    "typed_proposals": w.get("typed_proposals"),
                    "cc_backend_originated": w.get("cc_backend_originated"),
                },
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
