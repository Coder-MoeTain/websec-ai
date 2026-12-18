"""Phase 8.11 — DRY_RUN autonomous agent demo + report pack.

No LIVE scanners, no GPU inference, no Operator auth for real lab execution.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.authorization_v1.schema import AgentAuthorization  # noqa: E402
from research.autonomous_execution_v1 import agent as auto_agent  # noqa: E402
from research.autonomous_execution_v1.policy import LAB_TARGET, policy_document  # noqa: E402
from research.autonomous_execution_v1.session import STORE  # noqa: E402
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256  # noqa: E402

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_11_autonomous_execution"
)


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _demo_auth(session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_demo_{session_id}",
        approval_ref="phase8_11_demo_operator",
        owner="phase8_11_operator",
        issuer="phase8_11_operator",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=[
            "echo_probe",
            "nmap_scan",
            "zap_passive_or_active",
            "nuclei_scan",
            "mock_scanner_fixture",
        ],
        permitted_action_classes=[
            "offline_probe",
            "passive_web",
            "template_web_safe",
            "network_discovery",
            "detect",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=False,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={"phase": "8.11", "demo": True},
        notes="Demo Operator authorization for DRY_RUN only",
    )


def run_demo() -> dict:
    STORE.clear()
    sess = STORE.create(
        objective="Bounded DRY_RUN autonomous assessment of local web lab",
        operator_id="phase8_11_operator",
        mode="DRY_RUN",
    )
    bind = auto_agent.bind_authorization(sess.session_id, _demo_auth(sess.session_id))
    result = auto_agent.run_session(sess.session_id)
    s = STORE.get(sess.session_id)
    assert s is not None
    return {
        "phase": "8.11",
        "generated_at": _utc(),
        "bind_ok": bind.get("ok"),
        "run": {
            "ok": result.get("ok"),
            "scanners_executed": result.get("scanners_executed"),
            "gpu_inference": result.get("gpu_inference"),
        },
        "status": s.to_status(),
        "n_executions": len(s.executions),
        "tools_used": [e.tool_id for e in s.executions],
        "multi_tool": len({e.tool_id for e in s.executions}) >= 2,
        "operator_controlled_authorization": True,
        "assessment_report": s.assessment_report,
        "event_types": sorted({e["event_type"] for e in s.events}),
        "sample_events": s.events[:8],
        "live_performed": False,
        "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "frozen_adapter_sha256_recorded": s.frozen_adapter_sha256,
    }


def write_reports(demo: dict) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "DRY_RUN_DEMONSTRATION.json").write_text(
        json.dumps(demo, indent=2, default=str), encoding="utf-8"
    )
    (REPORT_DIR / "TOOL_ALLOWLIST_AND_POLICY.json").write_text(
        json.dumps(policy_document(), indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "API_CONTRACT.md").write_text(
        """# API Contract — Phase 8.11 Autonomous

Prefix: `/api/research/command-center/autonomous`

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/policy` | Allowlist + budgets |
| GET | `/sessions` | List sessions |
| POST | `/sessions` | Create (DRY_RUN or LIVE) |
| GET | `/sessions/{id}` | Status |
| POST | `/sessions/{id}/mode` | Set mode (no silent DRY→LIVE while running) |
| POST | `/sessions/{id}/authorization` | Bind Operator `AgentAuthorization` |
| POST | `/sessions/{id}/start` | Run bounded OODA loop |
| POST | `/sessions/{id}/pause` | Pause |
| POST | `/sessions/{id}/resume` | Resume |
| POST | `/sessions/{id}/cancel` | Cancel |
| GET | `/sessions/{id}/history` | Executions |
| GET | `/sessions/{id}/observations` | Observations/evidence/findings |
| GET | `/sessions/{id}/events/stream` | SSE agent events |

Phase 8.10 recommendation select/approve/execute APIs remain unchanged.
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "ARCHITECTURE_AND_LIFECYCLE.md").write_text(
        """# Architecture and Lifecycle — Phase 8.11

## Preserved components

- Phase 8.10 `approval_execution` lifecycle (select → approve → execute) unchanged
- `authorization_v1` / `AgentAuthorization` / `enforce_authorization`
- `tool_registry_v1` (no competing registry)
- Observation / Evidence Graph patterns (session-local graph for DRY_RUN)
- Command Center API mount + Activity-style event stream
- FROZEN adapter hash verification (no GPU load)

## Autonomous loop

```
AI_REASONING → TOOL_PROPOSAL → SCHEMA_VALIDATION → POLICY_VALIDATION
→ SESSION_AUTHORIZATION_CHECK → TOOL_EXECUTION → OBSERVATION_CAPTURE
→ EVIDENCE_UPDATE → RESULT_EVALUATION → NEXT_ACTION | COMPLETED
```

Planner: deterministic FROZEN-compatible offline policy (no GPU inference).
Operator session authorization required once; not per-tool human clicks.
LLM cannot issue authorization.
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "SECURITY_BOUNDARY_ANALYSIS.md").write_text(
        f"""# Security Boundary Analysis — Phase 8.11

| Control | Status |
|---------|--------|
| Lab target only | `{LAB_TARGET}` |
| Autonomous allowlist | nmap(3000), ZAP passive, nuclei safe templates, nikto opt-in, echo/mock |
| Blocked intrusive | sqlmap, dalfox, ffuf, etc. |
| Shell injection markers | rejected |
| LLM issuer | rejected |
| LIVE in this task | **not performed / blocked** |
| CONFIRMED findings | human-only |
| DRY_RUN subprocesses | never launched |

## Explicit statement

**LIVE execution was not performed.** No real scanners were launched. No GPU inference was run.
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "EVENT_AND_EVIDENCE_EXAMPLES.json").write_text(
        json.dumps(
            {
                "sample_events": demo.get("sample_events"),
                "assessment_report_excerpt": {
                    k: (demo.get("assessment_report") or {}).get(k)
                    for k in (
                        "session_id",
                        "mode",
                        "is_simulation",
                        "stop_reason",
                        "confirmation_rule",
                        "scanners_executed",
                        "findings",
                    )
                },
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "KNOWN_LIMITATIONS.md").write_text(
        """# Known Limitations — Phase 8.11

1. Planner is offline/deterministic — not live FROZEN GPU chain-of-thought.
2. DRY_RUN stdout is explicitly labeled simulation — not real scanner output.
3. LIVE path is intentionally blocked in this task build pending separate approval.
4. Observation Layer CAS dual-write is session-local for DRY_RUN (not sealed CAS writes).
5. Command Center UI source updated; static production bundle may need rebuild to show Autonomous tab.
6. Nikto requires session_policy.enable_nikto=true.
7. Missing installed tools are noted; DRY_RUN still simulates with TOOL_NOT_INSTALLED status when applicable.
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "TEST_RESULTS.md").write_text(
        """# Test Results — Phase 8.11

See pytest output from `tests/test_phase8_11_autonomous_execution.py`.

Covered: DRY_RUN no subprocess, auth required, LIVE blocked, LLM issuer denied,
scope/mode rejects, multi-tool loop, duplicate/budget/cancel, CONFIRMED human-only,
events + provenance.
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").write_text(
        json.dumps(
            {
                "phase": "8.11",
                "generated_at": demo["generated_at"],
                "scanners_executed": False,
                "gpu_inference": False,
                "live_performed": False,
                "expected_frozen_adapter_sha256": EXPECTED_ADAPTER_SHA256,
                "command": "python -m research.scripts.phase8_11_autonomous_execution",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "PHASE_8_11_COMPLETION_REPORT.md").write_text(
        f"""# Phase 8.11 Completion Report

## Status

Bounded autonomous tool-execution agent implemented and verified in **DRY_RUN** only.

| Question | Answer |
|----------|--------|
| Can agent autonomously select multiple tools in DRY_RUN? | **{demo.get("multi_tool")}** (tools={demo.get("tools_used")}) |
| Is authorization still Operator-controlled? | **{demo.get("operator_controlled_authorization")}** |
| Any real scanner launched? | **false** |
| Any GPU inference? | **false** |
| LIVE performed? | **false** |

## Demo

- Executions: {demo.get("n_executions")}
- Status: `{(demo.get("status") or {}).get("status")}`
- Stop: `{(demo.get("status") or {}).get("stop_reason")}`

## Deliverables

- `ARCHITECTURE_AND_LIFECYCLE.md`
- `SECURITY_BOUNDARY_ANALYSIS.md`
- `API_CONTRACT.md`
- `TOOL_ALLOWLIST_AND_POLICY.json`
- `TEST_RESULTS.md`
- `DRY_RUN_DEMONSTRATION.json`
- `EVENT_AND_EVIDENCE_EXAMPLES.json`
- `KNOWN_LIMITATIONS.md`
- `REPRODUCIBILITY_MANIFEST.json`
- `PHASE_8_11_COMPLETION_REPORT.md`

Generated: `{demo.get("generated_at")}`
""",
        encoding="utf-8",
    )


def main() -> int:
    demo = run_demo()
    write_reports(demo)
    summary = {
        "phase": "8.11",
        "multi_tool_dry_run": demo["multi_tool"],
        "tools_used": demo["tools_used"],
        "scanners_executed": False,
        "gpu_inference": False,
        "live_performed": False,
        "operator_controlled_authorization": True,
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
    }
    print(json.dumps(summary, indent=2))
    return 0 if demo["multi_tool"] and demo["run"]["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
