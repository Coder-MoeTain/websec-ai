"""AI Agent Activity Log — sealed pilot projection, read-only, no scan/infer."""

from __future__ import annotations

from fastapi.testclient import TestClient

from research.finding_recommendation_v1.store import STORE as REC_STORE
from research.phase8_command_center_v1 import service as svc
from src.web.app import create_app


def test_activity_log_pack_chronology_and_attribution():
    REC_STORE.clear()  # recommendation activity must not reorder sealed pilot chronology
    pack = svc.activity_log_pack()
    assert pack["read_only"] is True
    assert pack["triggers_scan"] is False
    assert pack["triggers_inference"] is False

    events = pack["events"]
    assert events
    # Causal chronological projection: seq ascending; session starts first
    seqs = [int(e["seq"]) for e in events]
    assert seqs == sorted(seqs)
    assert events[0]["category"] == "SESSION_CREATED"
    assert events[-1]["category"] == "SESSION_COMPLETED"
    stamped = [e for e in events if e.get("timestamp_utc") and e["category"].startswith("TOOL_EXECUTION")]
    times = [e["timestamp_utc"] for e in stamped]
    assert times == sorted(times)

    cats = {e["category"] for e in events}
    assert "SESSION_CREATED" in cats
    assert "TOOL_PROPOSAL_GENERATED" in cats
    assert "TOOL_PROPOSAL_VALIDATED" in cats
    assert "TOOL_PROPOSAL_REJECTED" in cats
    assert "AUTHORIZATION_CHECKED" in cats
    assert "TOOL_EXECUTION_STARTED" in cats
    assert "TOOL_EXECUTION_COMPLETED" in cats
    assert "FALLBACK_TRIGGERED" in cats
    assert "OBSERVATION_CAPTURED" in cats
    assert "SESSION_COMPLETED" in cats
    # Not fabricated when telemetry absent
    assert "MODEL_INFERENCE_STARTED" not in cats
    assert "AGENT_INITIALIZED" not in cats

    md = pack["historical_model_decision"]
    assert md["label"] == "HISTORICAL_PHASE8_PILOT"
    assert md["tool_selection_outcome"] == "PARTIAL"
    assert md["schema_valid_decisions"] == "5/8"
    assert md["schema_failures"] == "3/8"
    assert md["model_confirmed_vulnerabilities"] == 0
    assert md["live_inference_on_reports"] is False
    by_tool = {t["tool"]: t for t in md["tools"]}
    assert by_tool["Nmap"]["llm_selected"] is True
    assert by_tool["ZAP"]["llm_selected"] is True
    assert by_tool["Nuclei"]["llm_selected"] is False
    assert "NOT model-selected" in by_tool["Nuclei"]["attribution"]

    # raw model output never invented
    assert all(e["details"]["raw_model_output"] == "NOT RECORDED" for e in events)

    # fallback nuclei attribution
    fb = [e for e in events if e["category"] == "FALLBACK_TRIGGERED" and e.get("tool_name") == "nuclei_scan"]
    assert fb
    assert all(e["selection_kind"] == "deterministic" for e in fb)

    # redaction helper
    assert "[REDACTED]" in str(svc._redact_untrusted({"api_key": "secret123", "ok": True}))


def test_activity_log_api_read_only():
    client = TestClient(create_app())
    r = client.get("/api/research/command-center/activity-log")
    assert r.status_code == 200
    body = r.json()
    assert body["triggers_scan"] is False
    assert body["triggers_inference"] is False
    assert body["historical_model_decision"]["schema_valid_decisions"] == "5/8"
    assert any("Raw model completion" in m for m in body["missing_telemetry"])
    assert body.get("schema_version") == "activity_log_v2"
    assert body.get("historical_immutable") is True
