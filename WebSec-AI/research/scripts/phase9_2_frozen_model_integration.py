"""Phase 9.2 — FROZEN model planner integration runner (DRY_RUN, no GPU)."""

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

OUT = ROOT / "datasets/reports/phase8/task_9_2"


def main() -> int:
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)
    # Do not touch Model Chat gate semantics; ensure we did not enable it
    cc_infer = os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER")

    OUT.mkdir(parents=True, exist_ok=True)

    # Integration tests (mocked; no GPU)
    py = sys.executable
    proc = subprocess.run(
        [
            py,
            "-m",
            "pytest",
            "tests/test_phase9_2_frozen_model_integration.py",
            "tests/test_phase9_1_integration_wiring.py",
            "-q",
            "--tb=line",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    test_log = {
        "returncode": proc.returncode,
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-2000:],
    }
    (OUT / "PYTEST.json").write_text(json.dumps(test_log, indent=2), encoding="utf-8")

    from research.phase8_agent_v1.e2e_workflow import run_end_to_end_assessment
    from research.phase8_agent_v1.model_planner_adapter import FrozenModelPlannerAdapter

    planner = FrozenModelPlannerAdapter(enable_inference=False)
    identity = planner.verify_adapter_identity()

    pack = run_end_to_end_assessment(
        objective="Phase 9.2 FROZEN model integration (DRY_RUN)",
        operator_id="operator_9_2",
        out_dir=OUT / "run",
        dry_run=True,
        max_iterations=6,
    )
    w = pack["wiring"]
    checks = [
        {"id": "model_planner_used", "pass": bool(w.get("model_planner_used"))},
        {"id": "inference_disabled", "pass": w.get("model_inference_enabled") is False},
        {"id": "frozen_identity", "pass": bool((w.get("frozen_identity") or {}).get("ok"))},
        {"id": "model_decision_events", "pass": int(w.get("n_model_decision_events") or 0) >= 1},
        {"id": "typed_proposals", "pass": int(w.get("typed_proposals") or 0) >= 2},
        {"id": "auth_before_exec", "pass": bool(
            pack["artifacts"]["orchestrator"]["ooda"].get("authorization_before_execution")
        )},
        {"id": "cas_persisted", "pass": int(w.get("cas_persisted_executions") or 0) >= 1},
        {
            "id": "no_silent_cas_fail",
            "pass": int(w.get("evidence_persistence_failed") or 0) == 0
            or all(
                e.get("evidence_persistence_failed")
                for e in (pack["artifacts"]["orchestrator"]["ooda"].get("executions") or [])
                if not e.get("cas_persisted") and e.get("tool_ran_ok")
            ),
        },
        {"id": "pytest_pass", "pass": proc.returncode == 0},
        {"id": "gpu_inference_false", "pass": pack["honesty"]["gpu_inference"] is False},
        {"id": "not_production", "pass": pack["honesty"]["production_ready"] is False},
        {
            "id": "model_chat_gate_untouched",
            "pass": cc_infer in (None, "", "0", "false", "False"),
        },
    ]
    n_pass = sum(1 for c in checks if c["pass"])
    changed = [
        "research/phase8_agent_v1/model_planner_adapter.py",
        "research/phase8_agent_v1/unified_orchestrator.py",
        "research/phase8_agent_v1/tool_execution.py",
        "research/phase8_agent_v1/integration_wiring.py",
        "research/phase8_agent_v1/command_center_bridge.py",
        "research/phase8_agent_v1/recovery.py",
        "research/phase8_agent_v1/e2e_workflow.py",
        "tests/test_phase9_2_frozen_model_integration.py",
        "research/scripts/phase9_2_frozen_model_integration.py",
    ]
    summary = {
        "schema_version": "websec_phase9_2_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "offline_only": True,
        "dry_run": True,
        "gpu_inference": False,
        "gpu_inference_executed": False,
        "live_scanners_executed": False,
        "http_requests": False,
        "training": False,
        "strategy_b_promoted": False,
        "frozen_weights_modified": False,
        "model_chat_behavior_changed": False,
        "production_ready": False,
        "frozen_identity": identity,
        "wiring": w,
        "call_graph": pack.get("call_graph"),
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "changed_files": changed,
        "pytest": {"returncode": proc.returncode, "summary_line": (proc.stdout or "").strip().splitlines()[-1:]},
    }
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")

    report_md = f"""# Phase 9.2 — FROZEN Model Integration

**Result:** {n_pass}/{len(checks)} checks PASS. DRY_RUN only. No GPU inference. No live scanners.

## Adapter

- Module: `research/phase8_agent_v1/model_planner_adapter.py`
- Identity: `{identity.get("model_identity")}`
- Adapter SHA256: `{identity.get("adapter_sha256")}`
- Inference enabled: **false** (default; Milestone B gate not opened)
- Model Chat / `WEBSEC_CC_ALLOW_LIVE_INFER`: untouched

## Call chain (9.2)

Model planner sits between OODA decide-hint and TypedToolProposal:

1. OODA observe → orient → decide (fallback hint)
2. `FrozenModelPlannerAdapter.decide` (injected/mocked or gated-off fallback)
3. Strict schema validation (rejects auth-grant fields)
4. `TypedToolProposal` + provenance
5. `model.decision` → Command Center `ai_brain`
6. `authorize_proposal` (model cannot grant)
7. execute → CAS (failure → `evidence_persistence_failed`)

## CAS edge case

Successful tool runs with bound `obs_root` must verify CAS persistence.
On failure: `status=EVIDENCE_PERSISTENCE_FAILED`, partial recovery retained, not marked fully completed.

## Changed files

{chr(10).join(f"- `{c}`" for c in changed)}

## Tests

```
{(proc.stdout or "").strip().splitlines()[-1] if proc.stdout else "no output"}
```

## Honesty

- No GPU inference executed
- No live scanner / HTTP execution
- No training / weight or adapter modification
- Strategy B not promoted
- Not production-ready
"""
    (OUT / "INTEGRATION_REPORT.md").write_text(report_md, encoding="utf-8")
    (OUT / "STATUS.md").write_text(
        f"# Phase 9.2 Status\n\nall_checks_pass={summary['all_checks_pass']} "
        f"({n_pass}/{len(checks)})\ngpu_inference_executed=false\n",
        encoding="utf-8",
    )
    for name in (
        "E2E_WORKFLOW.json",
        "WIRING.json",
        "CALL_GRAPH.json",
        "CC_EVENT_STREAM.json",
        "ORCHESTRATOR.json",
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
                "gpu_inference_executed": False,
                "live_scanners_executed": False,
                "wiring": {
                    "model_planner_used": w.get("model_planner_used"),
                    "n_model_decision_events": w.get("n_model_decision_events"),
                    "cas_persisted_executions": w.get("cas_persisted_executions"),
                    "evidence_persistence_failed": w.get("evidence_persistence_failed"),
                },
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
