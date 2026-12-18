"""Phase 9.3 — Real execution readiness runner (NO scanners / HTTP / GPU)."""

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

OUT = ROOT / "datasets/reports/phase8/task_9_3"


def main() -> int:
    # Keep all live/infer gates closed
    for k in (
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
    ):
        os.environ.pop(k, None)

    OUT.mkdir(parents=True, exist_ok=True)

    py = sys.executable
    proc = subprocess.run(
        [
            py,
            "-m",
            "pytest",
            "tests/test_phase9_3_real_execution_readiness.py",
            "-q",
            "--tb=line",
        ],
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

    from research.phase8_agent_v1.real_execution_readiness import (
        assess_real_execution_readiness,
    )

    pack = assess_real_execution_readiness(verify_adapter_hash=True)
    (OUT / "READINESS.json").write_text(json.dumps(pack, indent=2, default=str), encoding="utf-8")

    planned = pack["planned_commands"]["tools"]
    checks = [
        {"id": "frozen_identity_ok", "pass": bool(pack["frozen_identity"].get("ok"))},
        {"id": "inference_disabled", "pass": pack["inference_configuration"]["gate_open"] is False},
        {"id": "live_gates_closed", "pass": pack["authorization"]["milestone_a_live_env"] is False},
        {"id": "nmap_binary", "pass": bool(pack["binaries"]["nmap"]["present"])},
        {"id": "zap_binary", "pass": bool(pack["binaries"]["zap"]["present"])},
        {"id": "nuclei_binary", "pass": bool(pack["binaries"]["nuclei"]["present"])},
        {"id": "lynis_prowler_deferred", "pass": all(
            pack["adapter_readiness"][t]["deferred"] for t in ("lynis_audit", "prowler_scan")
        )},
        {"id": "llm_cannot_auth", "pass": pack["authorization"]["llm_cannot_issue_authorization"]},
        {"id": "oos_denied", "pass": pack["authorization"]["out_of_scope_denied"]},
        {"id": "no_scanners_run", "pass": pack["execution_gate"]["scanners_launched"] is False},
        {"id": "no_http", "pass": pack["execution_gate"]["http_requests_sent"] is False},
        {"id": "no_gpu", "pass": pack["execution_gate"]["gpu_inference_run"] is False},
        {"id": "pytest", "pass": proc.returncode == 0},
        {
            "id": "pilot_not_silently_ready",
            "pass": pack["ready_for_controlled_pilot_execution"] is False,
        },
    ]
    n_pass = sum(1 for c in checks if c["pass"])
    changed = [
        "research/phase8_agent_v1/real_execution_readiness.py",
        "research/phase8_agent_v1/tool_execution.py",
        "research/phase8_agent_v1/auth_controller.py",
        "research/phase8_agent_v1/ooda_loop.py",
        "tests/test_phase9_3_real_execution_readiness.py",
        "research/scripts/phase9_3_real_execution_readiness.py",
    ]
    summary = {
        "schema_version": "websec_phase9_3_summary_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "readiness_only": True,
        "ready_for_controlled_pilot_execution": False,
        "ready_to_request_explicit_approval": pack.get("ready_to_request_explicit_approval"),
        "n_blocking": pack.get("n_blocking"),
        "blockers": pack.get("blockers"),
        "frozen_adapter_sha256": pack["frozen_identity"].get("adapter_sha256"),
        "checks": checks,
        "n_pass": n_pass,
        "n_checks": len(checks),
        "all_checks_pass": n_pass == len(checks),
        "changed_files": changed,
        "planned_argv_preview": {
            tid: (planned[tid].get("adapter_argv_when_port_scan")
                  or planned[tid].get("adapter_argv_when_passive_scan")
                  or planned[tid].get("adapter_argv_when_template_scan"))
            for tid in ("nmap_scan", "zap_passive_or_active", "nuclei_scan")
        },
    }
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")

    md = f"""# Phase 9.3 — Real Tool Execution Readiness

**Mode:** READINESS PREPARATION ONLY  
**Pilot execution:** NOT authorized / NOT started  
**Checks:** {n_pass}/{len(checks)} PASS

## Scope

- Target: `{pack['target_scope']}`
- Pilot tools: {', '.join(pack['pilot_tools'])}
- Deferred: {', '.join(pack['deferred_tools'])} (Lynis/Prowler pending separate host/cloud scope)

## FROZEN identity

- Identity: `{pack['frozen_identity'].get('model_identity')}`
- Adapter SHA256: `{pack['frozen_identity'].get('adapter_sha256')}`
- Match expected: **{pack['frozen_identity'].get('ok')}**
- GPU weights loaded: **false**

## Inference / live gates (must stay closed until approval)

| Gate | State |
|------|-------|
| WEBSEC_MILESTONE_B_INFER | closed |
| WEBSEC_MILESTONE_A_LIVE | closed |
| WEBSEC_CC_ALLOW_LIVE_SCAN | closed |
| allow_real_scanner_execution (orchestrator default) | false |

## Planned commands (NOT executed)

### Nmap
```
{' '.join(planned['nmap_scan']['adapter_argv_when_port_scan'])}
```
Proposal args: `{json.dumps(planned['nmap_scan']['proposal_arguments'])}`

### ZAP (passive AF plan)
```
{' '.join(planned['zap_passive_or_active']['adapter_argv_when_passive_scan'])}
```
Requires autorun plan + JAVA_HOME. Milestone A currently clamps to `version` until pilot lifts clamp.

### Nuclei
```
{' '.join(planned['nuclei_scan']['adapter_argv_when_template_scan'])}
```
Milestone A currently clamps to `version` until pilot lifts clamp.

## Authorization requirements

{chr(10).join('- ' + r for r in pack['authorization_requirements_for_pilot'])}

## Expected evidence flow

{chr(10).join(str(i+1) + '. ' + s for i, s in enumerate(pack['expected_evidence_flow']))}

## Remaining blockers

{chr(10).join('- **' + b['id'] + '** (' + b['severity'] + '): ' + b['detail'] for b in pack['blockers'])}

## Explicit approval gate

**Stop here.** No scanner, HTTP, or GPU inference was run in Phase 9.3.

To proceed to a controlled pilot, an operator must explicitly approve:

1. Wire `phase8_agent` LIVE path → `live_execute`
2. Set `WEBSEC_MILESTONE_A_LIVE=1` and `WEBSEC_CC_ALLOW_LIVE_SCAN=1`
3. Operator authorization with `allow_real_scanner_execution=true` for pilot tools only
4. Lift ZAP/Nuclei version clamps for lab-scoped passive/template scans
5. Confirm lab `http://127.0.0.1:3000` is up (HTTP check only after approval)

## Honesty

- scanners_executed: false
- gpu_inference: false
- http_requests: false
- production_ready: false
"""
    (OUT / "READINESS_REPORT.md").write_text(md, encoding="utf-8")
    (OUT / "STATUS.md").write_text(
        f"# Phase 9.3 Status\n\nready_for_controlled_pilot_execution=false\n"
        f"ready_to_request_explicit_approval={pack.get('ready_to_request_explicit_approval')}\n"
        f"all_checks_pass={summary['all_checks_pass']}\n"
        f"scanners_launched=false\nhttp_requests=false\ngpu_inference=false\n",
        encoding="utf-8",
    )
    (OUT / "PLANNED_COMMANDS.json").write_text(
        json.dumps(pack["planned_commands"], indent=2), encoding="utf-8"
    )
    (OUT / "BLOCKERS.json").write_text(
        json.dumps(pack["blockers"], indent=2), encoding="utf-8"
    )

    print(
        json.dumps(
            {
                "all_checks_pass": summary["all_checks_pass"],
                "ready_for_controlled_pilot_execution": False,
                "ready_to_request_explicit_approval": pack.get(
                    "ready_to_request_explicit_approval"
                ),
                "n_blocking": pack.get("n_blocking"),
                "scanners_launched": False,
                "http_requests": False,
                "gpu_inference": False,
                "frozen_ok": pack["frozen_identity"].get("ok"),
            },
            indent=2,
        )
    )
    return 0 if summary["all_checks_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
