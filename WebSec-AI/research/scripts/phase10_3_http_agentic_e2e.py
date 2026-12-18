"""Phase 10.3 — Live HTTP Command Center agentic E2E against running server."""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "datasets/reports/phase8/task_10_3_http_agentic_e2e"
BASE = os.environ.get("WEBSEC_CC_BASE", "http://127.0.0.1:8765/api/research/command-center/live")
LAB = "http://127.0.0.1:3000"


def _token() -> str:
    p = ROOT / ".websec_local_token"
    return p.read_text(encoding="utf-8").strip()


def _req(method: str, path: str, body: dict | None = None) -> dict:
    url = f"{BASE}{path}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    r = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {_token()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(r, timeout=900) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    summary: dict = {"ok": False}
    try:
        gates = _req("GET", "/gates")
        (OUT / "GATES.json").write_text(json.dumps(gates, indent=2), encoding="utf-8")

        created = _req(
            "POST",
            "/sessions",
            {
                "target_url": LAB,
                "objective": "HTTP E2E Fully Autonomous Agentic Security Application lab",
                "user_approval_ref": "PHASE103-HTTP-AGENTIC-127.0.0.1:3000",
            },
        )
        sid = created["session"]["session_id"]
        authz = _req(
            "POST",
            f"/sessions/{sid}/authorize",
            {
                "use_default_lab_template": True,
                "allow_real_scanner_execution": True,
                "approval_ref": "PHASE103-HTTP-AGENTIC-127.0.0.1:3000",
            },
        )
        (OUT / "AUTHZ.json").write_text(json.dumps(authz, indent=2, default=str), encoding="utf-8")

        # Async so HTTP returns; poll until COMPLETED/FAILED
        started = _req(
            "POST",
            f"/sessions/{sid}/start",
            {"agentic": True, "run_async": True},
        )
        (OUT / "START.json").write_text(json.dumps(started, indent=2, default=str), encoding="utf-8")

        status = "RUNNING"
        sess = {}
        for _ in range(120):  # up to ~10 min
            time.sleep(5)
            sess = _req("GET", f"/sessions/{sid}")
            status = str((sess.get("session") or {}).get("status") or "")
            if status in {"COMPLETED", "FAILED", "CANCELLED", "BLOCKED"}:
                break

        (OUT / "SESSION_FINAL.json").write_text(
            json.dumps(sess, indent=2, default=str), encoding="utf-8"
        )

        # Find artifacts
        cc_root = ROOT / "datasets/reports/phase8/task_10_3_cc_agentic"
        run_dirs = sorted(
            [p for p in cc_root.glob(f"sess_*{sid}*")]
            or list(cc_root.glob("sess_*")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        n_non_stub = 0
        n_live = 0
        n_model = 0
        completed = []
        stop_reason = None
        pack_auto = {}
        if run_dirs:
            run = run_dirs[0]
            nf = run / "NORMALIZED_FINDINGS.json"
            ur = run / "UNIFIED_RUNTIME.json"
            if nf.is_file():
                norm = json.loads(nf.read_text(encoding="utf-8"))
                findings = norm.get("findings") or []
                n_non_stub = sum(
                    1 for f in findings if f.get("detection_type") != "execution_record"
                )
            if ur.is_file():
                pack = json.loads(ur.read_text(encoding="utf-8"))
                ooda = pack.get("ooda") or {}
                pack_auto = pack.get("autonomy_status") or {}
                completed = ooda.get("completed_tools") or []
                stop_reason = ooda.get("stop_reason")
                n_model = int((ooda.get("attribution_counts") or {}).get("MODEL_SELECTED", 0))
                execs = ooda.get("executions") or []
                n_live = sum(
                    1
                    for e in execs
                    if e.get("execution_kind") == "REAL_TOOL"
                    or (not e.get("is_simulation") and e.get("scanners_executed"))
                )

        app_ok = bool(
            status == "COMPLETED"
            and n_live >= 3
            and n_non_stub > 0
            and set(completed) >= {"nmap_scan", "zap_passive_or_active", "nuclei_scan"}
        )
        summary = {
            "schema_version": "websec_phase10_3_http_agentic_e2e_v1.0.0",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "ok": app_ok,
            "fully_autonomous_agentic_security_application": app_ok,
            "application_path": "http_command_center_live_agentic",
            "session_id": sid,
            "session_status": status,
            "mode": started.get("mode"),
            "live_scan_gate_open": gates.get("live_scan_gate_open"),
            "live_infer_gate_open": gates.get("live_infer_gate_open"),
            "n_real_tool_executions": n_live,
            "n_model_selected": n_model,
            "n_non_stub_findings": n_non_stub,
            "completed_tools": completed,
            "stop_reason": stop_reason,
            "lab_agentic_session_demonstrated": pack_auto.get(
                "lab_agentic_session_demonstrated"
            ),
            "production_ready": False,
            "any_finding_confirmed": False,
        }
        (OUT / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(summary, indent=2, default=str), encoding="utf-8"
        )
        (OUT / "APPLICATION_VERDICT.md").write_text(
            f"""# Fully Autonomous Agentic Security Application — HTTP E2E

| Field | Value |
|-------|-------|
| Result | `{app_ok}` |
| Path | Live HTTP Command Center `agentic=true` |
| Session | `{sid}` / `{status}` |
| REAL_TOOL | {n_live} |
| Findings | {n_non_stub} |
| production_ready | false |

""",
            encoding="utf-8",
        )
        print(json.dumps(summary, indent=2, default=str))
        return 0 if app_ok else 1
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        summary = {"ok": False, "error": f"http_{e.code}", "body": body[:2000]}
        (OUT / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
        print(json.dumps(summary, indent=2))
        return 1
    except Exception as e:  # noqa: BLE001
        summary = {"ok": False, "error": str(e)}
        (OUT / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
        print(json.dumps(summary, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
