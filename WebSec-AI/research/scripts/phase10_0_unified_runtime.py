"""Phase 10.0 — Unified autonomous runtime offline runner (NO GPU / LIVE / HTTP)."""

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

OUT = ROOT / "datasets/reports/phase8/task_10_0_unified_runtime"


def main() -> int:
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        os.environ.pop(k, None)
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"

    OUT.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    proc = subprocess.run(
        [py, "-m", "pytest", "tests/test_phase10_0_unified_runtime.py", "-q", "--tb=line"],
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

    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    pack = run_unified_autonomous_runtime(
        objective="Phase 10.0 offline unified autonomous runtime validation",
        operator_id="phase10_operator",
        out_dir=OUT / "runtime_run",
        dry_run=True,
        max_iterations=4,
        enable_model_inference=False,
    )

    ooda = pack.get("ooda") or {}
    auto = pack.get("autonomy_status") or {}
    honesty = pack.get("honesty") or {}
    cc = pack.get("command_center_events") or {}
    events = {e.get("event_type") for e in (cc.get("events") or [])}

    checks = [
        {"id": "pytest", "pass": proc.returncode == 0},
        {"id": "canonical_entry", "pass": "unified_runtime" in str(pack.get("canonical_entry"))},
        {"id": "dry_run", "pass": pack.get("dry_run") is True},
        {"id": "gpu_off", "pass": honesty.get("gpu_inference") is False},
        {"id": "no_confirmed", "pass": honesty.get("any_finding_confirmed") is False},
        {"id": "partial_not_full_autonomy", "pass": auto.get("genuinely_end_to_end_autonomous") is False and auto.get("partially_integrated") is True},
        {"id": "fallback_or_model_attributed", "pass": bool(ooda.get("attribution_counts"))},
        {"id": "multi_step_or_bounded", "pass": int(ooda.get("n_steps") or 0) >= 1},
        {"id": "agent_initialized", "pass": "agent.initialized" in events},
        {"id": "model_decision", "pass": "model.decision" in events},
        {"id": "authorization_checked", "pass": "authorization.checked" in events},
        {"id": "tool_completed", "pass": "tool.execution_completed" in events},
        {"id": "assessment_terminal", "pass": ("assessment.completed" in events) or ("assessment.blocked" in events)},
        {"id": "analyze_stage", "pass": any(s.get("stage") == "ANALYZE" for s in (ooda.get("stages") or []))},
    ]
    n_pass = sum(1 for c in checks if c["pass"])

    report = {
        "schema_version": "websec_phase10_0_report_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "1_files_changed": [
            "research/phase8_agent_v1/unified_runtime.py",
            "research/phase8_agent_v1/unified_orchestrator.py",
            "research/phase8_agent_v1/model_planner_adapter.py",
            "research/phase8_agent_v1/e2e_workflow.py",
            "research/phase8_agent_v1/command_center_bridge.py",
            "research/phase8_agent_v1/tool_execution.py",
            "tests/test_phase10_0_unified_runtime.py",
            "tests/test_phase9_2_frozen_model_integration.py",
            "research/scripts/phase10_0_unified_runtime.py",
        ],
        "2_canonical_call_graph": pack.get("call_graph"),
        "3_model_decision_integration": {
            "adapter": "FrozenModelPlannerAdapter",
            "inference_default": False,
            "attribution_vocabulary": [
                "MODEL_SELECTED",
                "DETERMINISTIC_FALLBACK",
                "OPERATOR_SELECTED",
            ],
            "attribution_counts": ooda.get("attribution_counts"),
            "planner_context_fields": [
                "objective",
                "authorized_target",
                "available_tools",
                "tool_schemas",
                "completed_tools",
                "previous_failures",
                "evidence_and_observation_refs",
                "remaining_budget",
                "existing_findings_hints",
                "unresolved_evidence_gaps",
            ],
            "stop_abstain_supported": True,
        },
        "4_tool_dispatch": {
            "service": "ToolExecutionService",
            "registry": "tool_registry_v1 via CanonicalToolRegistry",
            "execution_kinds": ["REAL_TOOL", "MOCK_TOOL", "OFFLINE_TOOL"],
            "default_kind": "OFFLINE_TOOL",
            "integration_matrix": pack.get("integration_matrix"),
        },
        "5_authorization": {
            "controller": "AuthorizationExecutionController",
            "independent_of_model": True,
            "revalidated_at_execution_boundary": True,
            "out_of_scope_rejected": True,
            "no_model_granted_auth": True,
        },
        "6_cas_evidence": {
            "bridge": "cas_bridge.dual_write_execution",
            "fail_closed_on_persistence": True,
            "n_cas_in_demo_run": sum(
                1 for e in (ooda.get("executions") or []) if e.get("cas_persisted")
            ),
        },
        "7_replanning": {
            "loop": ooda.get("loop"),
            "stop_reason": ooda.get("stop_reason"),
            "analyze_stage": True,
            "duplicate_prevention": True,
            "cas_failure_triggers_replan": True,
        },
        "8_test_results": {
            "pytest_returncode": proc.returncode,
            "pytest_stdout": proc.stdout,
            "checks": checks,
            "n_pass": n_pass,
            "n_checks": len(checks),
            "all_checks_pass": n_pass == len(checks),
        },
        "9_remaining_blockers": [
            "GPU FROZEN inference gated (WEBSEC_MILESTONE_B_INFER) — not enabled in Phase 10.0",
            "LIVE scanners require separate Milestone A approval — not enabled here",
            "Default planning is DETERMINISTIC_FALLBACK without injected/live model output",
            "Parallel library entry points still exist but are marked secondary",
            "Not production-ready; not genuinely end-to-end autonomous yet",
        ],
        "10_autonomy_verdict": auto,
        "honesty": honesty,
    }

    (OUT / "PHASE_10_0_REPORT.json").write_text(
        json.dumps(report, indent=2, default=str), encoding="utf-8"
    )
    md = f"""# Phase 10.0 — Unified Autonomous Runtime Report

## Verdict

**Partially integrated** — not genuinely end-to-end autonomous.

Canonical entry: `{pack.get('canonical_entry')}`

| Item | Result |
|------|--------|
| Offline tests | {n_pass}/{len(checks)} |
| GPU inference | {honesty.get('gpu_inference')} |
| LIVE scanners | {honesty.get('live_scanners_executed')} |
| Attribution (demo) | `{ooda.get('attribution_counts')}` |
| CONFIRMED auto | false |

## Call graph

See `CALL_GRAPH.json` / `RUNTIME_ARCHITECTURE.md` under `runtime_run/`.

## Blockers

{chr(10).join('- ' + b for b in report['9_remaining_blockers'])}

## Changed files

{chr(10).join('- `' + f + '`' for f in report['1_files_changed'])}
"""
    (OUT / "PHASE_10_0_REPORT.md").write_text(md, encoding="utf-8")
    (OUT / "SUMMARY.json").write_text(
        json.dumps(
            {
                "all_checks_pass": n_pass == len(checks),
                "n_pass": n_pass,
                "n_checks": len(checks),
                "genuinely_end_to_end_autonomous": False,
                "partially_integrated": True,
                "gpu_inference": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "all_checks_pass": n_pass == len(checks),
                "n_pass": n_pass,
                "n_checks": len(checks),
                "genuinely_end_to_end_autonomous": False,
                "partially_integrated": True,
            },
            indent=2,
        )
    )
    return 0 if n_pass == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
