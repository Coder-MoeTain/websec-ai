"""Phase 13 — Multi-domain Host/Cloud assessment pilot (authorized scopes).

Runs offline DRY_RUN for lynis_audit + prowler_scan (+ optional web tools) under
separate domain-tagged AgentAuthorization. LIVE host/cloud remains gated until
binaries and sandboxed labs are present — honesty recorded.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_13_multidomain"
LAB_WEB = "http://127.0.0.1:3000"


def _bin_present(name: str) -> bool:
    return shutil.which(name) is not None


def main() -> int:
    import os

    from research.authorization_v1.schema import AgentAuthorization
    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        os.environ.pop(k, None)
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"

    OUT.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    sid = f"agsess_phase13_{uuid4().hex[:10]}"

    tools = ["nmap_scan", "lynis_audit", "prowler_scan"]
    auth = AgentAuthorization(
        authorization_id=f"authz_phase13_{uuid4().hex[:10]}",
        approval_ref="PHASE13-MULTIDOMAIN-LAB-SCOPES",
        owner="operator_phase13",
        issuer="operator",
        session_id=sid,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1", "localhost"],
        approved_urls=[LAB_WEB],
        approved_ports=[3000],
        approved_tool_ids=tools,
        permitted_action_classes=[
            "network_discovery",
            "host_audit",
            "cloud_posture",
            "offline_probe",
            "detect",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=False,  # Host/cloud LIVE not opened here
        max_timeout_seconds=300.0,
        max_tool_invocations=6,
        max_wall_seconds=900.0,
        expires_at=(now + timedelta(hours=4)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={
            "phase": "13",
            "domains": ["network", "host", "cloud"],
            "host_scope": "localhost_profile_only",
            "cloud_scope": "sandbox_account_ref_lab",
        },
        notes=(
            "Multi-domain DRY_RUN: Lynis=host lab, Prowler=cloud sandbox ref. "
            "No production cloud. Findings never auto-CONFIRMED."
        ),
    )

    pack = run_unified_autonomous_runtime(
        objective=(
            "Phase 13 multi-domain assessment — network + host (Lynis) + cloud (Prowler); "
            "DRY_RUN sealed evidence; never mark CONFIRMED"
        ),
        operator_id="operator_phase13",
        out_dir=OUT / "runtime_run",
        target_url=LAB_WEB,
        dry_run=True,
        max_iterations=6,
        enable_model_inference=False,
        allow_real_scanner_execution=False,
        plan=tools,
        approved_tool_ids=tools,
        agent_authorization=auth,
    )

    # Probe binary readiness for future LIVE
    readiness = {
        "lynis_on_path": _bin_present("lynis"),
        "prowler_on_path": _bin_present("prowler"),
        "docker_on_path": _bin_present("docker"),
        "live_host_cloud_enabled": False,
        "reason": (
            "LIVE host/cloud deferred: install lynis/prowler (or pinned containers) "
            "and open domain-specific authorization before enabling allow_real_scanner_execution."
        ),
    }
    # Optional: capture docker image availability without running intrusive audits
    if readiness["docker_on_path"]:
        try:
            p = subprocess.run(
                ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            imgs = [ln for ln in (p.stdout or "").splitlines() if "lynis" in ln.lower() or "prowler" in ln.lower()]
            readiness["docker_lynis_prowler_images"] = imgs[:20]
        except Exception as exc:  # noqa: BLE001
            readiness["docker_probe_error"] = str(exc)[:200]

    ooda = pack.get("ooda") or {}
    completed = ooda.get("completed_tools") or []
    domain_map = {
        "nmap_scan": "network",
        "lynis_audit": "host",
        "prowler_scan": "cloud",
        "zap_passive_or_active": "web",
        "nuclei_scan": "web",
    }
    domain_tagged = [
        {"tool_id": t, "domain": domain_map.get(t, "unknown")} for t in completed
    ]

    summary = {
        "schema_version": "websec_phase13_multidomain_v1.0.0",
        "created_at": now.isoformat(),
        "ok": bool(ooda.get("ok")) and set(tools).issubset(set(completed)),
        "dry_run": True,
        "completed_tools": completed,
        "domain_tagged_executions": domain_tagged,
        "authorization_id": auth.authorization_id,
        "scopes": {
            "web": LAB_WEB,
            "host": "localhost_profile_only",
            "cloud": "sandbox_account_ref_lab",
        },
        "binary_readiness": readiness,
        "honesty": {
            "live_host_cloud_executed": False,
            "is_simulation": True,
            "any_finding_confirmed": False,
            "production_ready": False,
            "note": "Sealed DRY_RUN multi-domain wiring; LIVE host/cloud requires separate lab+bins.",
        },
        "attribution": ooda.get("attribution_counts"),
    }
    (OUT / "EXECUTION_SUMMARY.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )
    (OUT / "AUTHORIZATION.json").write_text(
        auth.model_dump_json(indent=2) if hasattr(auth, "model_dump_json") else json.dumps(auth.__dict__, indent=2, default=str),
        encoding="utf-8",
    )
    (OUT / "PHASE_13_MULTIDOMAIN.md").write_text(
        f"""# Phase 13 — Multi-domain Assessment

| Field | Value |
|-------|-------|
| OK | `{summary['ok']}` |
| Mode | DRY_RUN (sealed) |
| Completed | `{completed}` |
| Domains | network + host + cloud |
| LIVE host/cloud | false |
| Auto CONFIRMED | false |

## Scopes

- Web/Network: `{LAB_WEB}`
- Host: localhost profile only (Lynis)
- Cloud: sandbox account ref only (Prowler)

LIVE expansion requires installing binaries and re-issuing authorization with `allow_real_scanner_execution=true` under those scopes only.
""",
        encoding="utf-8",
    )
    (OUT / "BINARY_READINESS.json").write_text(
        json.dumps(readiness, indent=2), encoding="utf-8"
    )
    print(json.dumps({"ok": summary["ok"], "completed": completed, "live": False}, indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
