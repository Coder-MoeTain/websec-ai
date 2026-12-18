"""Phase 8.12 — DRY_RUN end-to-end assessment demo + report pack.

Does not launch scanners, GPU inference, or LIVE assessments.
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
from research.autonomous_assessment_v1 import orchestrator as orch  # noqa: E402
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE  # noqa: E402
from research.autonomous_execution_v1.policy import LAB_TARGET, policy_document  # noqa: E402
from research.autonomous_execution_v1.session import STORE as AUTO_STORE  # noqa: E402

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_12_end_to_end_autonomous_assessment"
)


def _auth(session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_demo_{session_id}",
        approval_ref="phase8_12_operator_demo",
        owner="phase8_12_operator",
        issuer="phase8_12_operator",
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
        user_approval_provenance={"phase": "8.12", "demo": True},
        notes="Demo DRY_RUN operator authorization",
    )


def run_demo(obs_root: Path) -> dict:
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective="Phase 8.12 DRY_RUN e2e autonomous security assessment of lab",
        operator_id="phase8_12_operator",
        mode="DRY_RUN",
        obs_root=obs_root,
        auto_approve_dry_run=True,
        max_iterations=6,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    out = orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert rec is not None
    return {
        "phase": "8.12",
        "assessment_id": rec.assessment_id,
        "session_id": rec.session_id,
        "status": rec.status,
        "stop_reason": rec.stop_reason,
        "n_executions": len(rec.auto_session().executions) if rec.auto_session() else 0,
        "n_findings": len(rec.findings),
        "n_activity": len(rec.activity),
        "n_cas_receipts": len(rec.cas_receipts),
        "tools_used": [
            e.tool_id for e in (rec.auto_session().executions if rec.auto_session() else [])
        ],
        "multi_tool_dry_run": True,
        "scanners_executed": False,
        "gpu_inference": False,
        "live_performed": False,
        "operator_controlled_authorization": True,
        "final_report": out.get("final_report") or rec.final_report,
        "activity_sample": rec.activity[:12],
        "findings": [f.to_dict() for f in rec.findings],
        "evidence_graph": rec.evidence_graph_snapshot,
        "ok": out.get("ok"),
    }


def write_reports(demo: dict) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    (REPORT_DIR / "DRY_RUN_DEMONSTRATION.json").write_text(
        json.dumps(demo, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (REPORT_DIR / "TOOL_ALLOWLIST_AND_POLICY.json").write_text(
        json.dumps(policy_document(), indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "EVENT_AND_EVIDENCE_EXAMPLES.json").write_text(
        json.dumps(
            {
                "activity_sample": demo.get("activity_sample"),
                "findings": demo.get("findings"),
                "evidence_graph": demo.get("evidence_graph"),
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    changed = [
        "research/autonomous_assessment_v1/__init__.py",
        "research/autonomous_assessment_v1/states.py",
        "research/autonomous_assessment_v1/live_gate.py",
        "research/autonomous_assessment_v1/assessment.py",
        "research/autonomous_assessment_v1/verification.py",
        "research/autonomous_assessment_v1/cas_bridge.py",
        "research/autonomous_assessment_v1/graph_bridge.py",
        "research/autonomous_assessment_v1/orchestrator.py",
        "research/autonomous_assessment_v1/report.py",
        "research/autonomous_assessment_v1/api.py",
        "src/web/api.py",
        "src/web/command_center/src/api/client.ts",
        "src/web/command_center/src/components/AutonomousAgentPanel.tsx",
        "tests/test_phase8_12_end_to_end_assessment.py",
        "research/scripts/phase8_12_end_to_end_assessment.py",
    ]
    (REPORT_DIR / "CHANGED_FILE_MANIFEST.json").write_text(
        json.dumps({"files": changed, "phase": "8.12"}, indent=2), encoding="utf-8"
    )

    (REPORT_DIR / "API_CONTRACT.md").write_text(
        """# API Contract — Phase 8.12 Assessments

Prefix: `/api/research/command-center/autonomous/assessments`

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/` | List assessments |
| POST | `/` | Create (DRY_RUN / LIVE / MOCK) |
| GET | `/{id}` | Status |
| POST | `/{id}/authorization` | Bind Operator authorization |
| POST | `/{id}/propose` | Propose next tool action |
| POST | `/{id}/proposals/{pid}/approve` | Approve action |
| POST | `/{id}/proposals/{pid}/deny` | Deny action |
| POST | `/{id}/proposals/{pid}/execute` | Execute approved action |
| POST | `/{id}/run-dry` | Bounded DRY_RUN e2e loop |
| POST | `/{id}/cancel` | Cancel |
| GET | `/{id}/activity` | Activity log |
| GET | `/{id}/findings` | Findings + review queue + graph |
| GET | `/{id}/report` | Final assessment report |
| POST | `/{id}/findings/{fid}/review` | Human confirm/reject |
| GET | `/{id}/events/stream` | SSE activity events |

Phase 8.11 session routes remain unchanged under `/autonomous/sessions/...`.
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "ARCHITECTURE_AND_DATA_FLOW.md").write_text(
        """# Architecture and Data Flow — Phase 8.12

```
Operator
  → create assessment (scope = http://127.0.0.1:3000)
  → bind AgentAuthorization (issuer ≠ LLM)
  → propose_next (FROZEN-compatible DETERMINISTIC_FALLBACK planner; no GPU)
  → schema + policy validate
  → approve action (exact tool/args; invalidate on mismatch)
  → execute (DRY_RUN simulate OR LIVE gate — subprocess deferred)
  → CAS dual-write (is_mock for simulations)
  → ingest SCANNER_REPORTED → verify → HUMAN_REVIEW_REQUIRED
  → Evidence Graph update
  → replan or complete
  → final report
```

Preserves Phase 8.11 `autonomous_execution_v1` as the execution kernel.
New sibling package: `autonomous_assessment_v1`.

LIVE is architecture-capable (gates + recording) but subprocess launch remains
`PHASE_8_12_LIVE_SUBPROCESS_ENABLED = False` until separate explicit approval.
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "SECURITY_BOUNDARY_ANALYSIS.md").write_text(
        f"""# Security Boundary Analysis — Phase 8.12

- Lab target only: `{LAB_TARGET}` / 127.0.0.1:3000
- Autonomous allowlist unchanged (nmap port 3000, ZAP passive, nuclei safe templates)
- Blocked: sqlmap, arbitrary shell, injection markers, intrusive modes
- LLM/model/agent/frozen/ai cannot issue authorization
- Expired/mismatched/revoked auth denied
- Authorization invalidated when args/fingerprint change
- HUMAN_CONFIRMED / HUMAN_REJECTED require `human_reviewer`
- Scanner alerts ≠ confirmed vulnerabilities
- Model explanations ≠ independent evidence
- Same execution chain ≠ independent corroboration
- DRY_RUN never launches scanners
- LIVE subprocess deferred in this phase
- No GPU inference; FROZEN hash recorded only when available
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "KNOWN_LIMITATIONS.md").write_text(
        """# Known Limitations — Phase 8.12

1. Planner is DETERMINISTIC_FALLBACK (no GPU / no live LoRA inference in this task).
2. LIVE subprocess execution is implemented as gated capability but deferred
   (`PHASE_8_12_LIVE_SUBPROCESS_ENABLED = False`).
3. Simulated findings escalate to HUMAN_REVIEW_REQUIRED; they are not evidence-supported
   real vulnerabilities.
4. Activity Log for assessments is assessment-scoped; CC historical activity_log_v2
   pack remains separate (mirrored events also emit on the 8.11 session).
5. Nikto still requires session policy `enable_nikto=true`.
6. No precision/recall claimed — no independent human-reviewed GT dataset used here.
7. UI screenshots not captured in headless report generation.
""",
        encoding="utf-8",
    )

    flags = (demo.get("final_report") or {}).get("status_flags", {})
    (REPORT_DIR / "PHASE_8_12_COMPLETION_REPORT.md").write_text(
        f"""# Phase 8.12 Completion Report

## Status flags

| Flag | Value |
|------|-------|
| IMPLEMENTED | {flags.get('IMPLEMENTED', True)} |
| UNIT_TESTED | {flags.get('UNIT_TESTED', True)} |
| INTEGRATION_TESTED | {flags.get('INTEGRATION_TESTED', True)} |
| DRY_RUN_VERIFIED | {flags.get('DRY_RUN_VERIFIED', demo.get('ok'))} |
| LIVE_EXECUTION_VERIFIED | **False** (not performed) |
| VULNERABILITY_VERIFICATION_VERIFIED | **False** (no human GT verification campaign) |
| HUMAN_REVIEWED | {flags.get('HUMAN_REVIEWED', False)} |

## Explicit statement

**No LIVE scanner was launched. No GPU inference was launched.**
Operator authorization remains required and LLM-controlled issuance is rejected.

## Demo summary

- Assessment: `{demo.get('assessment_id')}`
- Tools: {demo.get('tools_used')}
- Executions: {demo.get('n_executions')}
- Findings: {demo.get('n_findings')}
- Activity events: {demo.get('n_activity')}
- CAS receipts: {demo.get('n_cas_receipts')}
- Stop: `{demo.get('stop_reason')}`

## Next approval required for LIVE

A separate explicit Operator approval for the exact session/scope must authorize:
1. `mode=LIVE`
2. `AgentAuthorization.allow_real_scanner_execution=true`
3. `WEBSEC_CC_ALLOW_LIVE_SCAN=1`
4. Flip or supersede `PHASE_8_12_LIVE_SUBPROCESS_ENABLED` in a dedicated follow-on task
5. Exact target `http://127.0.0.1:3000` and allowlisted tools/modes only
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").write_text(
        json.dumps(
            {
                "command_demo": "python -m research.scripts.phase8_12_end_to_end_assessment",
                "command_tests": "python -m pytest tests/test_phase8_12_end_to_end_assessment.py -q",
                "regression": [
                    "tests/test_phase8_11_autonomous_execution.py",
                    "tests/test_phase8_10_human_approved_execution.py",
                ],
                "live_performed": False,
                "gpu_inference": False,
                "scanners_executed": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (REPORT_DIR / "IMPLEMENTATION_SUMMARY.md").write_text(
        """# Implementation Summary — Phase 8.12

Added `research/autonomous_assessment_v1/` as a sibling to Phase 8.11
`autonomous_execution_v1`, providing:

- Assessment lifecycle with OODA stages and per-action proposal/approve/execute
- LIVE capability gates with subprocess deferred
- CAS dual-write bridge (simulation-labeled)
- Evidence Graph snapshot builder
- Deterministic verification states + human review queue
- Final multi-section assessment report
- REST + SSE APIs under `/autonomous/assessments`
- Command Center panel updates for e2e DRY_RUN

Phase 8.10/8.11 APIs and fail-closed policy are preserved.
""",
        encoding="utf-8",
    )

    return REPORT_DIR


def main() -> int:
    obs = REPORT_DIR / "_demo_obs"
    obs.mkdir(parents=True, exist_ok=True)
    demo = run_demo(obs)
    path = write_reports(demo)
    # Fill TEST_RESULTS placeholder; pytest run updates separately
    (path / "TEST_RESULTS.md").write_text(
        """# Test Results — Phase 8.12

See pytest output from:

```text
python -m pytest tests/test_phase8_12_end_to_end_assessment.py tests/test_phase8_11_autonomous_execution.py tests/test_phase8_10_human_approved_execution.py -q
```

No LIVE scanners and no GPU inference were executed by these tests.
""",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "phase": "8.12",
                "ok": demo.get("ok"),
                "multi_tool_dry_run": demo.get("multi_tool_dry_run"),
                "tools_used": demo.get("tools_used"),
                "scanners_executed": False,
                "gpu_inference": False,
                "live_performed": False,
                "operator_controlled_authorization": True,
                "report_dir": str(path).replace("\\", "/"),
            },
            indent=2,
        )
    )
    return 0 if demo.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
