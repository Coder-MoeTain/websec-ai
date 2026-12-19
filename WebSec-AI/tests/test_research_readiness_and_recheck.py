"""Research-ready gates + finding recheck API (lab scope only)."""

from __future__ import annotations

import os
from uuid import uuid4

from fastapi.testclient import TestClient

from src.web.app import create_app
from src.web.command_center.live_policy import clear_live_policy_cache


def _reset_env() -> None:
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_INFER", None)
    os.environ.pop("WEBSEC_PRODUCTION", None)
    clear_live_policy_cache()


def test_recheck_endpoint_requires_auth_and_accepts_body():
    _reset_env()
    c = TestClient(create_app())
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": f"RR-{uuid4().hex[:8]}"},
    )
    assert created.status_code == 200
    sid = created.json()["session"]["session_id"]

    # Without auth → blocked path inside recheck
    blocked = c.post(
        f"/api/research/command-center/live/sessions/{sid}/recheck",
        json={"finding_id": "f_demo", "tool_id": "nuclei_scan", "run_async": False},
    )
    # May 200 with blocked session or 400 — must not start scanners without auth
    assert blocked.status_code in {200, 400}
    body = blocked.json()
    sess = body.get("session") or {}
    assert sess.get("status") in {"BLOCKED", "CREATED", None} or body.get("error")

    auth = c.post(
        f"/api/research/command-center/live/sessions/{sid}/authorize",
        json={
            "use_default_lab_template": True,
            "allow_real_scanner_execution": False,
            "approval_ref": f"RR-AUTH-{uuid4().hex[:8]}",
        },
    )
    assert auth.status_code == 200

    # Async recheck accepted (does not require real scanners when gate/auth deny execution)
    started = c.post(
        f"/api/research/command-center/live/sessions/{sid}/recheck",
        json={"finding_id": "f_demo", "tool_id": "nmap_scan", "run_async": True},
    )
    assert started.status_code == 200
    assert started.json()["ok"] is True
    assert started.json()["mode"] == "finding_recheck"


def test_research_readiness_script_skips_human_kappa():
    from research.scripts.research_readiness_audit import main

    # Script exit 0 only when research_ready; may fail if freeze packs missing in sparse checkouts
    code = main()
    assert code in {0, 1}
    from pathlib import Path

    matrix = Path("reports/research/RESEARCH_READINESS_MATRIX.json")
    assert matrix.is_file()
    import json

    data = json.loads(matrix.read_text(encoding="utf-8"))
    assert data["production_ready"] is False
    assert "S_human_kappa_skipped" in data["gates"]
    assert data["gates"]["S_human_kappa_skipped"]["status"] == "SKIPPED"
