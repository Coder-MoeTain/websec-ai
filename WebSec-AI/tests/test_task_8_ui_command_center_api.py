"""Offline API tests for Phase 8 Command Center — no scanner execution."""

from __future__ import annotations

from fastapi.testclient import TestClient

from src.web.app import create_app


def test_command_center_status_and_no_start():
    app = create_app()
    client = TestClient(app)
    r = client.get("/api/research/command-center/status")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["authorization"]["live_session_authorized"] is False
    assert body["assessment"]["progress_percent"] is None
    assert any(t["tool_id"] == "nmap_scan" for t in body["tools"])

    start = client.post("/api/research/command-center/assessment/start")
    assert start.status_code == 200
    assert start.json()["started"] is False
    assert "forbidden" in start.json()["error"]


def test_executions_and_stdout_from_pilot():
    app = create_app()
    client = TestClient(app)
    ex = client.get("/api/research/command-center/executions")
    assert ex.status_code == 200
    arts = ex.json()["executions"]
    if not arts:
        return
    eid = arts[0]["execution_id"]
    out = client.get(f"/api/research/command-center/executions/{eid}/stdout")
    assert out.status_code == 200
    assert len(out.content) > 0


def test_workspace_listing_and_path_guard():
    app = create_app()
    client = TestClient(app)
    listed = client.get("/api/research/command-center/workspace")
    assert listed.status_code == 200
    body = listed.json()
    assert body["read_only"] is True
    assert body["writable"] is False
    blocked = client.get("/api/research/command-center/workspace/read", params={"path": "../secrets.txt"})
    assert blocked.status_code == 400
    entries = body.get("entries") or []
    text_entry = next((e for e in entries if e.get("kind") == "text"), None)
    if text_entry:
        preview = client.get("/api/research/command-center/workspace/read", params={"path": text_entry["path"]})
        assert preview.status_code == 200
        assert preview.json()["binary"] is False
        assert isinstance(preview.json().get("preview"), str)


def test_engagement_read_apis_are_lab_safe():
    app = create_app()
    client = TestClient(app)
    stats = client.get("/api/research/command-center/stats")
    assert stats.status_code == 200
    body = stats.json()
    assert body["read_only"] is True
    assert body["n_confirmed"] == 0
    assert body["n_findings_unique"] >= 0

    tasks = client.get("/api/research/command-center/tasks")
    assert tasks.status_code == 200
    assert tasks.json()["tasks"]
    task_id = tasks.json()["tasks"][0]["id"]
    detail = client.get(f"/api/research/command-center/tasks/{task_id}")
    assert detail.status_code == 200
    missing = client.get("/api/research/command-center/tasks/does-not-exist")
    assert missing.status_code == 404

    findings_stats = client.get("/api/research/command-center/findings/stats")
    assert findings_stats.status_code == 200
    assert findings_stats.json()["n_confirmed"] == 0
    groups = client.get("/api/research/command-center/findings/groups")
    assert groups.status_code == 200
    tree = client.get("/api/research/command-center/findings/asset-tree")
    assert tree.status_code == 200
    exported = client.get("/api/research/command-center/findings/export", params={"format": "csv"})
    assert exported.status_code == 200
    assert exported.json()["format"] == "csv"

    assets = client.get("/api/research/command-center/assets")
    assert assets.status_code == 200
    counts = client.get("/api/research/command-center/assets/counts")
    assert counts.status_code == 200
    coverage = client.get("/api/research/command-center/coverage")
    assert coverage.status_code == 200
    assert "graph" in coverage.json()

    commands = client.get("/api/research/command-center/commands")
    assert commands.status_code == 200
    cmd_stats = client.get("/api/research/command-center/commands/stats")
    assert cmd_stats.status_code == 200

    records = client.get("/api/research/command-center/llm/records")
    assert records.status_code == 200
    logs = client.get("/api/research/command-center/logs")
    assert logs.status_code == 200
    notes = client.get("/api/research/command-center/notifications")
    assert notes.status_code == 200
    search = client.get("/api/research/command-center/search", params={"q": "lab"})
    assert search.status_code == 200

    listed = client.get("/api/research/command-center/workspace")
    text_entry = next((e for e in (listed.json().get("entries") or []) if e.get("kind") == "text"), None)
    if text_entry:
        item = None
        findings = client.get("/api/research/command-center/findings").json()
        for bucket in (findings.get("buckets") or {}).values():
            for row in bucket.get("items") or []:
                fid = row.get("normalized_finding_id") or row.get("finding_id") or row.get("original_finding_id")
                if fid:
                    item = fid
                    break
            if item:
                break
        if item:
            detail = client.get(f"/api/research/command-center/findings/item/{item}")
            assert detail.status_code == 200
            lineage = client.get(f"/api/research/command-center/findings/item/{item}/lineage")
            assert lineage.status_code == 200
        download = client.get(
            "/api/research/command-center/workspace/download",
            params={"path": text_entry["path"]},
        )
        assert download.status_code == 200
        blocked = client.get(
            "/api/research/command-center/workspace/download",
            params={"path": "../secrets.txt"},
        )
        assert blocked.status_code == 400

    retests_active = client.get("/api/research/command-center/findings/retests/active")
    assert retests_active.status_code == 200
    assert retests_active.json()["n"] >= 0

    history = client.get("/api/research/command-center/logs/history", params={"limit": 5, "offset": 0})
    assert history.status_code == 200
    assert "events" in history.json()

    listed_root = client.get("/api/research/command-center/workspace/list")
    assert listed_root.status_code == 200
    assert listed_root.json()["read_only"] is True
    blocked_dir = client.get("/api/research/command-center/workspace/list", params={"path": "../secrets"})
    assert blocked_dir.status_code == 400

    task_id = tasks.json()["tasks"][0]["id"]
    for suffix in ("scope", "goals", "constraints", "outcome", "sessions", "asset-refs", "retests"):
        pack = client.get(f"/api/research/command-center/tasks/{task_id}/{suffix}")
        assert pack.status_code == 200

    audit = client.get("/api/research/command-center/audit")
    assert audit.status_code == 200
    assert audit.json()["read_only"] is True
    report = client.get("/api/research/command-center/report")
    assert report.status_code == 200
    summary = client.get("/api/research/command-center/llm/context/summary")
    assert summary.status_code == 200
    assert summary.json()["tokens"] == "NOT RECORDED"
    by_model = client.get("/api/research/command-center/llm/records/by-model")
    assert by_model.status_code == 200
    mentions = client.get("/api/research/command-center/chat/mentions", params={"q": "lab"})
    assert mentions.status_code == 200
    agents = client.get("/api/research/command-center/agents")
    assert agents.status_code == 200
    assert agents.json()["agents"]
    notify = client.get("/api/research/command-center/notify/meta")
    assert notify.status_code == 200
    assert notify.json()["telegram"] is False
    conversations = client.get("/api/research/command-center/conversations")
    assert conversations.status_code == 200
    tools = client.get("/api/research/command-center/tools/nmap_scan")
    assert tools.status_code == 200
    activity = client.get("/api/research/command-center/activity/1")
    assert activity.status_code in {200, 404}

    findings = client.get("/api/research/command-center/findings").json()
    fid = None
    for bucket in (findings.get("buckets") or {}).values():
        for row in bucket.get("items") or []:
            fid = row.get("normalized_finding_id") or row.get("finding_id") or row.get("original_finding_id")
            if fid:
                break
        if fid:
            break
    if fid:
        retests = client.get(f"/api/research/command-center/findings/item/{fid}/retests")
        assert retests.status_code == 200


def test_findings_confirmed_zero():
    app = create_app()
    client = TestClient(app)
    r = client.get("/api/research/command-center/findings")
    assert r.status_code == 200
    assert r.json()["buckets"]["CONFIRMED"]["n"] == 0


def test_tools_lynis_prowler_out_of_scope_not_auth_blocked():
    app = create_app()
    client = TestClient(app)
    tools = {t["tool_id"]: t for t in client.get("/api/research/command-center/tools").json()["tools"]}
    assert tools["prowler_scan"]["status"] == "OUT_OF_SCOPE"
    assert tools["prowler_scan"]["detail"] == "excluded_web_only_scope"
    assert tools["lynis_audit"]["scope_status"] == "IN_SCOPE"
    assert tools["nikto_scan"]["status"] == "NOT_INSTALLED"
    assert tools["sqlmap_scan"]["status"] in {"NOT_INSTALLED", "IDLE"}
    assert tools["nmap_scan"]["status"] == "COMPLETED"


def test_replay_events_are_recorded_not_live():
    from research.phase8_command_center_v1 import service as svc

    first = next(svc.replay_events())
    assert first["source"] == "RECORDED_PILOT_REPLAY"
    assert first["mock_fixture"] is False
    assert first["progress_percent"] is None
    status = svc.status_payload()
    assert status["sse"]["mode"] == "dual_recorded_and_live"
    assert "recorded_replay" in status["sse"]
    assert "live_session" in status["sse"]
    # Live scan stream exists; feature defaults on for local lab (execution still needs authz)
    from src.web.command_center.live_policy import clear_live_policy_cache
    import os

    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    clear_live_policy_cache()
    status = svc.status_payload()
    assert status["sse"]["live_scan_gate_open"] is True
    assert status["live_authorization"]["live_infer_gate_open"] is False
