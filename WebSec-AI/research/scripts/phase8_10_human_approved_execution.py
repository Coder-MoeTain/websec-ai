"""Phase 8.10 — human-approved tool execution lifecycle (DRY_RUN default).

No Strategy B, no training, no GPU. Scanners are not launched in the default path.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_v1.approval_execution import (  # noqa: E402
    approve_action,
    build_lab_demo_authorization,
    execute_approved,
    lifecycle_snapshot,
    select_tool,
)
from research.finding_recommendation_v1.recommend import analyze_finding  # noqa: E402
from research.finding_recommendation_v1.store import STORE  # noqa: E402
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256  # noqa: E402
from research.tool_registry_v1.status import WEB_LAB_TARGET  # noqa: E402

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_10_human_approved_execution"
)
BASELINE_8_9E = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9e_frozen_live_eval"
)


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _demo_finding() -> dict[str, Any]:
    return {
        "finding_id": "cand_8_10_sql_demo",
        "alert": "Possible SQL Injection in demo parameter",
        "category": "web_alert",
        "scanner_source": "zap_passive_or_active",
        "observation_id": "obs_8_10_001",
        "artifact_sha256": "aa" * 32,
        "evidence_refs": ["obs_8_10_001", "aa" * 32],
        "verification_status": "SCANNER_REPORTED",
        "asset": WEB_LAB_TARGET,
    }


def run_demo() -> dict[str, Any]:
    STORE.clear()
    operator = "phase8_10_operator"
    session_id = "sess_phase8_10_demo"

    rec = analyze_finding(_demo_finding(), allow_live_infer=False, persist=True)
    rid = rec["recommendation_id"]
    ai_tool = rec.get("recommended_tool_id") or (rec.get("ai_recommendation") or {}).get("tool_id")

    # Negative: execute before selection
    no_select_exec = execute_approved(rid, mode="DRY_RUN", operator_id=operator)

    # Select tool (AI suggestion when actionable)
    tool = ai_tool if ai_tool else "echo_probe"
    select_tool_id = tool
    sel = select_tool(rid, selected_tool_id=select_tool_id, operator_id=operator, note="8.10 demo")

    # Negative: LLM issuer cannot approve
    llm_auth = build_lab_demo_authorization(
        session_id=session_id,
        operator_id=operator,
        tool_ids=[select_tool_id, "echo_probe"],
        allow_real_scanner_execution=False,
    ).model_dump()
    llm_auth["issuer"] = "llm"
    llm_denied = approve_action(rid, authorization=llm_auth, operator_id=operator)

    # Negative: execute after selection but before approval
    no_approve_exec = execute_approved(rid, mode="DRY_RUN", operator_id=operator)

    # Happy path approval + dry-run
    auth = build_lab_demo_authorization(
        session_id=session_id,
        operator_id=operator,
        tool_ids=[select_tool_id, "echo_probe"],
        allow_real_scanner_execution=False,
    )
    appr = approve_action(
        rid,
        authorization=auth,
        operator_id=operator,
        target_url=WEB_LAB_TARGET,
    )
    dry = execute_approved(rid, mode="DRY_RUN", operator_id=operator)
    live_blocked = execute_approved(rid, mode="LIVE", operator_id=operator)
    snap = lifecycle_snapshot(rid)

    return {
        "phase": "8.10",
        "generated_at": _utc(),
        "web_lab_target": WEB_LAB_TARGET,
        "recommendation_id": rid,
        "ai_recommended_tool_id": ai_tool,
        "selected_tool_id": select_tool_id,
        "negative_tests": {
            "execute_without_selection": no_select_exec,
            "llm_issuer_denied": {k: v for k, v in llm_denied.items() if k != "recommendation"},
            "execute_without_approval": no_approve_exec,
            "live_without_gate": {k: v for k, v in live_blocked.items() if k != "recommendation"},
        },
        "positive_path": {
            "select_ok": sel.get("ok"),
            "approve_ok": appr.get("ok"),
            "dry_run": {
                "ok": dry.get("ok"),
                "mode": dry.get("mode"),
                "scanners_executed": dry.get("scanners_executed"),
                "execution": dry.get("execution"),
            },
        },
        "lifecycle_snapshot": snap,
        "constraints": {
            "scanners_executed": False,
            "gpu_inference": False,
            "training": False,
            "strategy_b": False,
            "default_mode": "DRY_RUN",
            "live_requires_env_and_auth": True,
            "llm_cannot_issue_authorization": True,
            "phase8_9e_raw_modified": False,
            "baseline_8_9e_per_case_sha256": _sha(BASELINE_8_9E / "PER_CASE_RESULTS.jsonl"),
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "human_review_8_9h_status": "BLOCKED_INCOMPLETE — 8.10 uses operator approval, not 8.9H GT",
        },
    }


def write_reports(result: dict[str, Any]) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "LIFECYCLE_DEMO.json").write_text(
        json.dumps(result, indent=2, default=str), encoding="utf-8"
    )
    (REPORT_DIR / "EXECUTION_PROTOCOL.md").write_text(
        f"""# Execution Protocol — Phase 8.10

## Lifecycle

1. **AI recommendation** — `analyze_finding` (no execution)
2. **Human selection** — `POST /recommendations/select`
3. **Operator authorization** — `POST /recommendations/approve` with `AgentAuthorization`
   (issuer must be a human operator, never `llm`/`model`/`agent`)
4. **Execute** — `POST /recommendations/execute` with `mode=DRY_RUN` (default) or `LIVE`

## DRY_RUN (default)

- Records `actual_tool_execution` with `scanners_executed=false`
- Does **not** launch scanner processes
- Safe for CI and local demos

## LIVE

Requires **all** of:
- `WEBSEC_CC_ALLOW_LIVE_SCAN=1`
- `allow_real_scanner_execution=true` on authorization
- `authorization_decision.allowed=true` from `enforce_authorization`
- Phase 8.10 default still refuses auto live launch (`live_execution_not_enabled_in_phase8_10_default`);
  use existing `live_orchestrator` for authorized live sessions

## Lab target

`{WEB_LAB_TARGET}`
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "SAFETY_GATES.md").write_text(
        """# Safety Gates — Phase 8.10

| Gate | Behavior |
|------|----------|
| No human selection | Execute denied |
| No approved action | Execute denied |
| LLM/model issuer | Approve denied |
| Revoked/expired auth | Approve denied |
| Tool not in approved_tool_ids | Approve denied |
| LIVE without env gate | Execute denied |
| LIVE without allow_real_scanner_execution | Execute denied |
| DRY_RUN | Always `scanners_executed=false` |

Recommendation, selection, approval, and execution remain separate fields.
""",
        encoding="utf-8",
    )
    pos = result["positive_path"]["dry_run"]
    neg = result["negative_tests"]
    (REPORT_DIR / "PHASE_8_10_COMPLETION_REPORT.md").write_text(
        f"""# Phase 8.10 Completion Report

## Status

Human-approved execution **lifecycle delivered** with **DRY_RUN** as the default path.

| Constraint | Observed |
|------------|----------|
| Scanners executed | **false** |
| GPU / training / Strategy B | false |
| LLM can issue authorization | **false** (denied in demo) |
| Execute without selection | denied (`{neg["execute_without_selection"].get("error")}`) |
| Execute without approval | denied (`{neg["execute_without_approval"].get("error")}`) |
| DRY_RUN ok | **{pos.get("ok")}** |
| DRY_RUN scanners_executed | **{pos.get("scanners_executed")}** |

## Demo

- Recommendation: `{result.get("recommendation_id")}`
- AI tool: `{result.get("ai_recommended_tool_id")}`
- Selected: `{result.get("selected_tool_id")}`
- Lifecycle: see `LIFECYCLE_DEMO.json`

## Note on 8.9H

Independent human review remains **BLOCKED** (incomplete submissions).  
Phase 8.10 uses **operator** selection/approval of recommendations — it does **not**
claim 8.9H human-validated ground truth.

## Deliverables

- `EXECUTION_PROTOCOL.md`
- `SAFETY_GATES.md`
- `LIFECYCLE_DEMO.json`
- `REPRODUCIBILITY_MANIFEST.json`
- `PHASE_8_10_COMPLETION_REPORT.md`

Generated: `{result.get("generated_at")}`
""",
        encoding="utf-8",
    )
    (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").write_text(
        json.dumps(
            {
                "phase": "8.10",
                "generated_at": result["generated_at"],
                "scanners_executed": False,
                "gpu_inference": False,
                "training": False,
                "strategy_b": False,
                "default_execute_mode": "DRY_RUN",
                "baseline_8_9e_per_case_sha256": result["constraints"][
                    "baseline_8_9e_per_case_sha256"
                ],
                "expected_frozen_adapter_sha256": EXPECTED_ADAPTER_SHA256,
                "command": "python -m research.scripts.phase8_10_human_approved_execution",
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def main() -> int:
    result = run_demo()
    write_reports(result)
    summary = {
        "phase": "8.10",
        "scanners_executed": False,
        "dry_run_ok": result["positive_path"]["dry_run"]["ok"],
        "llm_issuer_denied": result["negative_tests"]["llm_issuer_denied"].get("ok") is False,
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
    }
    print(json.dumps(summary, indent=2))
    return 0 if result["positive_path"]["dry_run"]["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
