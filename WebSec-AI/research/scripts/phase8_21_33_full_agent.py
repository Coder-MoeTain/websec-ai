"""Phase 8.21–8.33 — Full agent Stages B–E offline runner."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_8_21_33"


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)

    OUT.mkdir(parents=True, exist_ok=True)
    from research.phase8_agent_v1.e2e_workflow import run_end_to_end_assessment

    pack = run_end_to_end_assessment(
        objective="Authorized lab multi-tool security assessment (DRY_RUN)",
        operator_id="operator_phase8",
        out_dir=OUT / "run",
        target_url="http://127.0.0.1:3000",
        dry_run=True,
        max_iterations=6,
    )

    criteria = pack.get("completion_criteria_snapshot") or {}
    checks = [
        {"id": k, "pass": bool(v)} for k, v in criteria.items()
    ]
    # Core behavioral checks
    ooda = pack["artifacts"]["orchestrator"]["ooda"]
    checks.extend(
        [
            {"id": "multi_step_agent", "pass": bool(ooda.get("multi_step"))},
            {
                "id": "no_auto_confirm",
                "pass": pack["artifacts"]["verification"].get("auto_human_confirmed") is False,
            },
            {
                "id": "cc_backend_events",
                "pass": int(pack["artifacts"]["command_center_events"].get("n_events") or 0) >= 5,
            },
            {
                "id": "all_phases_present",
                "pass": all(
                    f"8.{i}_" in str(pack.get("phases"))
                    or any(str(i) in k for k in (pack.get("phases") or {}))
                    for i in range(21, 34)
                )
                or len(pack.get("phases") or {}) >= 13,
            },
        ]
    )
    # Simpler all_phases check
    checks = [c for c in checks if c["id"] != "all_phases_present"]
    checks.append(
        {
            "id": "all_phases_present",
            "pass": len(pack.get("phases") or {}) >= 13,
        }
    )

    n_pass = sum(1 for c in checks if c["pass"])
    summary = {
        "schema_version": "websec_phase8_21_33_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "gpu_inference": False,
        "live_scanners_executed": False,
        "production_ready": False,
        "stage_a_rerun": False,
        "n_checks": len(checks),
        "n_pass": n_pass,
        "all_checks_pass": n_pass == len(checks),
        "checks": checks,
        "completed_tools": ooda.get("completed_tools"),
        "n_findings": pack["artifacts"]["normalized"].get("n_findings"),
        "n_cc_events": pack["artifacts"]["command_center_events"].get("n_events"),
        "out": str(OUT),
    }

    # Promote key files to OUT root
    run_dir = OUT / "run"
    for name in (
        "E2E_WORKFLOW.json",
        "STATUS.md",
        "ROADMAP_IMPLEMENTATION.md",
        "SECURITY_REPORT.json",
        "CC_EVENT_STREAM.json",
        "VERIFICATION.json",
        "OPERATIONAL_READINESS.json",
    ):
        src = run_dir / name
        if src.is_file():
            (OUT / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    (OUT / "SUMMARY.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )
    (OUT / "STATUS.md").write_text(
        f"""# Phase 8.21–8.33 — Full Agent (Stages B–E)

| Metric | Value |
|--------|-------|
| Checks | {n_pass}/{len(checks)} |
| Multi-step | `{ooda.get('multi_step')}` |
| Tools completed | {ooda.get('completed_tools')} |
| Findings | {pack['artifacts']['normalized'].get('n_findings')} |
| CC events | {pack['artifacts']['command_center_events'].get('n_events')} |
| Production ready | false |
| LIVE / GPU | false / false |
""",
        encoding="utf-8",
    )

    # Architecture roadmap doc
    (OUT / "ARCHITECTURE_ROADMAP.md").write_text(
        """# Full Tool-Using Cybersecurity AI Agent — Roadmap Status

## End-state architecture
Command Center → FROZEN LLM+RAG → OODA Orchestrator → Auth+Registry → Tools → CAS → Evidence Graph → Report

## Stage A (done earlier — not re-run)
8.17–8.20 Human-GT / Evidence integrity / Review / Gap remediation

## Stages B–E (this pack)
8.21 Unified Orchestrator · 8.22 Auth Controller · 8.23 Tool Execution · 8.24 OODA
8.25 Normalize · 8.26 Verify · 8.27 Cross-domain Graph · 8.28 Threat Intel (offline)
8.29 Report · 8.30 Command Center events · 8.31 E2E · 8.32 Recovery · 8.33 Readiness

## Honesty
This is a local DRY_RUN research prototype integration. It does **not** certify production readiness,
LIVE scanner execution, GPU planning, or independent expert validation.
""",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "all_checks_pass": summary["all_checks_pass"],
                "n_pass": n_pass,
                "n_checks": len(checks),
                "completed_tools": ooda.get("completed_tools"),
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
