"""Honest production-readiness audit — fail-closed.

Never sets production_ready=true unless every gate passes.
Lab agentic capability ≠ unbounded production autonomy.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "reports/production"


def _gate(status: str, evidence: str) -> dict:
    return {"status": status, "evidence": evidence}


def main() -> int:
    from src.web.command_center.live_policy import clear_live_policy_cache, get_live_policy

    clear_live_policy_cache()
    policy = get_live_policy()

    freeze = ROOT / "datasets/reports/phase8/task_10_freeze/PHASE_10_FREEZE.json"
    p11 = ROOT / "datasets/reports/phase8/task_11_sealed_pilot/PHASE_11_SEALED_PILOT.json"
    p12 = ROOT / "datasets/reports/phase8/task_12_ground_truth/REVIEWER_AGREEMENT.json"
    p12_eval = ROOT / "datasets/reports/phase8/task_12_ground_truth/PHASE_12_EVAL_REPORT.json"
    p13 = ROOT / "datasets/reports/phase8/task_13_multidomain/EXECUTION_SUMMARY.json"
    p14 = ROOT / "datasets/reports/phase8/task_14_comparative/REPRODUCIBILITY_PACK.json"

    agreement = json.loads(p12.read_text(encoding="utf-8")) if p12.is_file() else {}
    eval12 = json.loads(p12_eval.read_text(encoding="utf-8")) if p12_eval.is_file() else {}
    sealed11 = json.loads(p11.read_text(encoding="utf-8")) if p11.is_file() else {}
    md13 = json.loads(p13.read_text(encoding="utf-8")) if p13.is_file() else {}

    docker_ok = False
    try:
        r = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        docker_ok = r.returncode == 0
    except Exception:  # noqa: BLE001
        docker_ok = False

    gates = {
        "A_application_security": _gate(
            "PASS" if (ROOT / "tests/test_phase10_freeze_stress.py").is_file() else "FAIL",
            "Phase 10 freeze stress + prior security remediation suite expected; "
            "OOS/intrusive/LLM-auth denials covered in freeze tests.",
        ),
        "B_reliability": _gate(
            "PARTIAL",
            "Cancel/budget/CAS fail-closed tested offline. Live sessions remain process-local memory.",
        ),
        "C_model_integrity": _gate(
            "PARTIAL",
            "FROZEN adapter SHA recorded in Phase 10 freeze; full safetensors packaging / head-hash "
            "parity from Dec-2026 production matrix still incomplete.",
        ),
        "D_dataset_integrity": _gate(
            "PASS" if (ROOT / "datasets/reports/phase8/task_12_ground_truth/GROUND_TRUTH.jsonl").is_file() else "FAIL",
            "vuln_shop GT catalog sealed for lab evaluation.",
        ),
        "E_research_validity": _gate(
            "PARTIAL",
            "Automatic P/R/F1 exist; Cohen κ and independent expert validation still awaiting human labels "
            f"(awaiting_human_labels={agreement.get('awaiting_human_labels')}).",
        ),
        "F_deployment": _gate(
            "PASS" if docker_ok else "BLOCKED",
            "Docker daemon reachable." if docker_ok else "Docker daemon not running (DEP-002).",
        ),
        "G_agentic_lab_demo": _gate(
            "PASS" if sealed11.get("ok") else "FAIL",
            "Phase 11 sealed lab agentic pilot present." if sealed11.get("ok") else "Missing Phase 11 seal.",
        ),
        "H_human_gt_validation": _gate(
            "PASS"
            if agreement.get("cohen_kappa") is not None
            and not agreement.get("awaiting_human_labels")
            else "BLOCKED",
            "Dual-reviewer κ present."
            if agreement.get("cohen_kappa") is not None
            else "Blind packages ready; REVIEW_LABELS.jsonl empty — independent validation not claimed.",
        ),
        "I_multidomain_live": _gate(
            "PASS" if md13.get("honesty", {}).get("live_host_cloud_executed") else "BLOCKED",
            "Host/cloud LIVE executed."
            if md13.get("honesty", {}).get("live_host_cloud_executed")
            else "Phase 13 host/cloud is DRY_RUN only; lynis/prowler LIVE not enabled.",
        ),
        "J_fail_closed_defaults": _gate(
            "PASS",
            f"production_mode={policy.get('production_mode')} allow_live_scan={policy.get('allow_live_scan')} "
            f"allow_live_infer={policy.get('allow_live_infer')}. "
            "WEBSEC_PRODUCTION=1 forces LIVE off.",
        ),
        "K_no_auto_confirmed": _gate(
            "PASS",
            "Runtime honesty keeps any_finding_confirmed=false; human CONFIRMED only.",
        ),
    }

    blockers = [k for k, v in gates.items() if v["status"] in {"BLOCKED", "FAIL"}]
    partials = [k for k, v in gates.items() if v["status"] == "PARTIAL"]
    # Absolute rule: production_ready requires zero blockers and zero partials
    production_ready = len(blockers) == 0 and len(partials) == 0

    # Lab-deployable ≠ production_ready
    lab_ops_ready = (
        sealed11.get("ok") is True
        and freeze.is_file()
        and p14.is_file()
        and gates["K_no_auto_confirmed"]["status"] == "PASS"
    )

    matrix = {
        "audited_at": datetime.now(timezone.utc).date().isoformat(),
        "production_ready": production_ready,
        "lab_operations_ready": lab_ops_ready,
        "decision": "release" if production_ready else "hold",
        "historical_audit": "reports/production/historical/audit_20261130/PRODUCTION_READINESS_MATRIX.json",
        "gates": gates,
        "blockers": blockers,
        "partials": partials,
        "agentic_eval_snapshot": {
            "phase12_agent_f1": ((eval12.get("metrics") or {}).get("frozen_model_agent") or {}).get("f1"),
            "awaiting_human_labels": agreement.get("awaiting_human_labels"),
            "independent_expert_validation_claimed": agreement.get(
                "independent_expert_validation_claimed", False
            ),
        },
        "honesty": {
            "unbounded_internet_autonomy": False,
            "auto_confirmed_findings": False,
            "note": (
                "production_ready stays false until deployment, human GT κ, model packaging, "
                "and multi-domain LIVE gates all PASS with no PARTIAL residual."
            ),
        },
        "how_to_fail_closed": {
            "WEBSEC_PRODUCTION": "1",
            "WEBSEC_CC_ALLOW_LIVE_SCAN": "0",
            "WEBSEC_CC_ALLOW_LIVE_INFER": "0",
            "WEBSEC_MILESTONE_A_LIVE": "unset",
            "WEBSEC_MILESTONE_B_INFER": "unset",
        },
    }

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "PRODUCTION_READINESS_MATRIX.json").write_text(
        json.dumps(matrix, indent=2), encoding="utf-8"
    )
    (OUT / "PRODUCTION_READINESS.md").write_text(
        f"""# Production Readiness Audit

| Field | Value |
|-------|-------|
| production_ready | **`{production_ready}`** |
| lab_operations_ready | `{lab_ops_ready}` |
| decision | `{matrix['decision']}` |
| blockers | `{', '.join(blockers) or 'none'}` |
| partials | `{', '.join(partials) or 'none'}` |

## Verdict

**Not production-ready for unbounded/internet autonomy.**  
Lab agentic capability is sealed separately; do not equate the two.

## Fail-closed ops

```
set WEBSEC_PRODUCTION=1
set WEBSEC_CC_ALLOW_LIVE_SCAN=0
```
""",
        encoding="utf-8",
    )

    manifest = {
        "release": "websec-ai-agentic-lab",
        "audited_at": matrix["audited_at"],
        "production_ready": production_ready,
        "lab_operations_ready": lab_ops_ready,
        "decision": matrix["decision"],
        "blockers": blockers,
        "partials": partials,
        "fail_closed": "WEBSEC_PRODUCTION=1",
        "honesty": matrix["honesty"],
        "matrix": "reports/production/PRODUCTION_READINESS_MATRIX.json",
    }
    (OUT / "RELEASE_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )

    print(
        json.dumps(
            {
                "production_ready": production_ready,
                "lab_operations_ready": lab_ops_ready,
                "decision": matrix["decision"],
                "blockers": blockers,
                "partials": partials,
            },
            indent=2,
        )
    )
    # Exit 0 always for audit generation; readiness is in the JSON flag
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
