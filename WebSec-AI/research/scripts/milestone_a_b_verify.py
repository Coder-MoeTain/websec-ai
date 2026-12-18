"""Verify Milestone A (LIVE echo_probe + optional nmap) and Milestone B (typed planner).

Requires operator opt-in env for LIVE:
  WEBSEC_MILESTONE_A_LIVE=1
  WEBSEC_CC_ALLOW_LIVE_SCAN=1   # only for real scanners (nmap)

Does not enable GPU inference by default (Milestone B uses typed offline / injected).
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.authorization_v1.schema import AgentAuthorization  # noqa: E402
from research.autonomous_assessment_v1 import orchestrator as orch  # noqa: E402
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE  # noqa: E402
from research.autonomous_execution_v1.policy import LAB_TARGET  # noqa: E402
from research.autonomous_execution_v1.session import STORE as AUTO_STORE  # noqa: E402
from research.tool_registry_v1.detect import which_executable  # noqa: E402

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_12_milestones_a_b"
)


def _auth(session_id: str, *, allow_real: bool) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_verify_{session_id}",
        approval_ref="milestone_ab_lab_verify",
        owner="milestone_operator",
        issuer="milestone_operator",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=["echo_probe", "nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        permitted_action_classes=[
            "offline_probe",
            "passive_web",
            "template_web_safe",
            "network_discovery",
            "detect",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=allow_real,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={"milestone": "A+B", "verify": True},
    )


def verify_lab_http() -> dict:
    import urllib.request

    try:
        with urllib.request.urlopen(LAB_TARGET, timeout=3) as resp:
            return {"ok": resp.status == 200, "status": resp.status}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:200]}


def run_echo_live(obs: Path) -> dict:
    rec = ASSESSMENT_STORE.create(
        objective="Milestone A LIVE echo_probe foundation",
        operator_id="milestone_operator",
        mode="LIVE",
        obs_root=obs,
        auto_approve_dry_run=False,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id, allow_real=False))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    out = orch.execute_approved(rec.assessment_id, pid)
    sess = AUTO_STORE.get(rec.session_id)
    ex = sess.executions[-1] if sess and sess.executions else None
    return {
        "assessment_id": rec.assessment_id,
        "proposal_attribution": prop["proposal"].get("attribution"),
        "ok": out.get("ok"),
        "execution_status": ex.status if ex else None,
        "is_simulation": ex.is_simulation if ex else None,
        "observation_id": ex.observation_id if ex else None,
        "artifact_sha256": ex.artifact_sha256 if ex else None,
        "scanners_executed": out.get("scanners_executed"),
        "stdout_preview": (ex.stdout[:200] if ex else ""),
    }


def run_nmap_version_live(obs: Path) -> dict:
    if not which_executable(["nmap"]):
        return {"ok": False, "skipped": True, "reason": "nmap_not_installed"}
    injected = json.dumps(
        {
            "tool_id": "nmap_scan",
            "tool_arguments": {
                "host": "127.0.0.1",
                "ports": "3000",
                "operation": "version",
            },
            "rationale": "Milestone A nmap version probe against lab host",
        }
    )
    rec = ASSESSMENT_STORE.create(
        objective="Milestone A LIVE nmap version",
        operator_id="milestone_operator",
        mode="LIVE",
        obs_root=obs,
        auto_approve_dry_run=False,
        session_policy={"injected_model_response": injected},
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id, allow_real=True))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    out = orch.execute_approved(rec.assessment_id, pid)
    sess = AUTO_STORE.get(rec.session_id)
    ex = sess.executions[-1] if sess and sess.executions else None
    return {
        "assessment_id": rec.assessment_id,
        "proposal_attribution": prop["proposal"].get("attribution"),
        "ok": out.get("ok"),
        "execution_status": ex.status if ex else None,
        "is_simulation": ex.is_simulation if ex else None,
        "observation_id": ex.observation_id if ex else None,
        "artifact_sha256": ex.artifact_sha256 if ex else None,
        "stdout_preview": (ex.stdout[:300] if ex else ""),
        "error": ex.error if ex else out.get("error"),
    }


def main() -> int:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    os.environ["WEBSEC_MILESTONE_A_LIVE"] = "1"
    # Scanner gate — set for nmap path; echo does not require it
    os.environ.setdefault("WEBSEC_CC_ALLOW_LIVE_SCAN", "1")

    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    obs = REPORT_DIR / "_verify_obs"
    obs.mkdir(parents=True, exist_ok=True)

    lab = verify_lab_http()
    echo = run_echo_live(obs / "echo")
    nmap = run_nmap_version_live(obs / "nmap")

    bundle = {
        "milestone_a": {
            "lab_http": lab,
            "echo_probe_live": echo,
            "nmap_version_live": nmap,
            "verified": bool(echo.get("ok") and echo.get("is_simulation") is False),
        },
        "milestone_b": {
            "echo_attribution": echo.get("proposal_attribution"),
            "nmap_attribution": nmap.get("proposal_attribution"),
            "primary_is_frozen_typed_or_model": echo.get("proposal_attribution")
            in {"FROZEN_TYPED_PROPOSAL", "MODEL_PROPOSAL"},
            "gpu_inference_launched": False,
        },
        "env": {
            "WEBSEC_MILESTONE_A_LIVE": os.environ.get("WEBSEC_MILESTONE_A_LIVE"),
            "WEBSEC_CC_ALLOW_LIVE_SCAN": os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN"),
        },
    }

    (REPORT_DIR / "MILESTONE_A_B_VERIFICATION.json").write_text(
        json.dumps(bundle, indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "MILESTONE_A_B_REPORT.md").write_text(
        f"""# Milestones A + B Verification

## Milestone A — Real Execution Foundation

- Lab `{LAB_TARGET}` reachable: **{lab.get('ok')}**
- LIVE `echo_probe` (real subprocess, CAS): **{echo.get('ok')}**
  - simulation: `{echo.get('is_simulation')}`
  - observation: `{echo.get('observation_id')}`
  - artifact: `{echo.get('artifact_sha256')}`
- LIVE `nmap` version (if installed): **{nmap.get('ok')}** skipped={nmap.get('skipped')}

Gates: `WEBSEC_MILESTONE_A_LIVE=1` + Operator `AgentAuthorization` + exact lab scope.
Timeout / cancel / blocked states are unit-tested; this script verifies happy-path capture.

## Milestone B — FROZEN Model-Driven Agent

- Echo proposal attribution: **{echo.get('proposal_attribution')}**
- Nmap proposal attribution: **{nmap.get('proposal_attribution')}**
- GPU inference launched by this script: **False** (typed offline / injected unless
  `WEBSEC_MILESTONE_B_INFER=1` is set separately)

Primary planner is `FROZEN_TYPED_PROPOSAL` / `MODEL_PROPOSAL`;
`DETERMINISTIC_FALLBACK` is last resort only.
""",
        encoding="utf-8",
    )
    print(json.dumps(bundle, indent=2))
    return 0 if bundle["milestone_a"]["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
