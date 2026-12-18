"""Activity Log Telemetry V2 — auditability remediation tests."""

from __future__ import annotations

import copy
import hashlib
import json

from fastapi.testclient import TestClient

from research.phase8_command_center_v1 import service as svc
from research.phase8_command_center_v1.activity_telemetry_v2 import (
    SCHEMA_VERSION,
    compute_integrity_hash,
    make_activity_event,
    project_live_event,
    record_model_inference_pair,
    sha256_text,
    verify_integrity_hash,
)
from research.phase8_command_center_v1.live_events import new_event
from research.phase8_command_center_v1.live_session import STORE
from src.web.app import create_app


def test_new_event_timestamp_creation_and_ordering():
    a = make_activity_event(
        event_id="e1",
        category="MODEL_INFERENCE_STARTED",
        session_id="sess_t",
        component="frozen_model_p2",
        component_class="MODEL",
        summary="start",
        seq=1,
        source_artifact="test",
        stamp_now=True,
    )
    b = make_activity_event(
        event_id="e2",
        category="MODEL_INFERENCE_COMPLETED",
        session_id="sess_t",
        component="frozen_model_p2",
        component_class="MODEL",
        summary="done",
        seq=2,
        source_artifact="test",
        parent_event_id="e1",
        stamp_now=True,
    )
    assert a["timestamp_utc"]
    assert b["timestamp_utc"]
    assert a["timestamp_utc"] <= b["timestamp_utc"]
    assert a["seq"] < b["seq"]
    # Sequence is independent of sort_key fallback
    assert a["seq"] == 1
    assert b["seq"] == 2


def test_historical_null_timestamps_preserved():
    pack = svc.activity_log_pack()
    proposals = [e for e in pack["events"] if e["category"] == "TOOL_PROPOSAL_GENERATED"]
    assert proposals
    assert all(e["timestamp_utc"] is None for e in proposals)
    # Sealed historical IDs unchanged across pack calls
    ids1 = list(pack["historical_event_ids"])
    ids2 = list(svc.activity_log_pack()["historical_event_ids"])
    assert ids1 == ids2


def test_raw_versus_parsed_output_separation():
    started, completed = record_model_inference_pair(
        session_id="sess_t",
        seq_start=10,
        model_identity="FROZEN",
        adapter_hash="abc",
        prompt_case_ref="P2",
        raw_input="PROMPT TEXT",
        raw_output='{"tool_id":"nmap_scan"}',
        parsed_proposal={"tool_id": "nmap_scan"},
        schema_validation_result="VALID",
        validation_errors=[],
    )
    d = completed["details"]
    assert d["raw_model_output"] == '{"tool_id":"nmap_scan"}'
    assert d["parsed_tool_proposal"] == {"tool_id": "nmap_scan"}
    assert d["schema_validation_result"] == "VALID"
    assert d["raw_model_output"] != d["parsed_tool_proposal"]
    assert d["raw_model_output_sha256"] == sha256_text('{"tool_id":"nmap_scan"}')
    assert d["inference_started_at"] != "NOT RECORDED"
    assert d["inference_duration_ms"] != "NOT RECORDED"


def test_sha256_integrity_verification():
    ev = make_activity_event(
        event_id="e_hash",
        category="TOOL_PROPOSAL_GENERATED",
        session_id="sess_t",
        component="frozen_model_p2",
        component_class="MODEL",
        summary="x",
        seq=1,
        source_artifact="test",
        stamp_now=True,
        details={"raw_model_output": "hello-world"},
    )
    assert verify_integrity_hash(ev)
    expected = compute_integrity_hash(ev)
    assert ev["integrity_hash"] == expected
    # Tamper
    bad = copy.deepcopy(ev)
    bad["summary"] = "tampered"
    assert not verify_integrity_hash(bad)
    # Digest of raw bytes
    assert sha256_text("hello-world") == hashlib.sha256(b"hello-world").hexdigest()


def test_parent_child_linkage():
    pack = svc.activity_log_pack()
    by_id = {e["event_id"]: e for e in pack["events"]}
    # Validation children point at proposals
    for e in pack["events"]:
        if e["category"] in {"TOOL_PROPOSAL_VALIDATED", "TOOL_PROPOSAL_REJECTED"}:
            parent = e.get("parent_event_id")
            assert parent
            assert parent in by_id
            assert by_id[parent]["category"] == "TOOL_PROPOSAL_GENERATED"
        if e["category"] == "TOOL_EXECUTION_COMPLETED":
            parent = e.get("parent_event_id")
            assert parent and parent.startswith("act_exec_start_")
            assert parent in by_id


def test_derived_versus_recorded_labeling():
    pack = svc.activity_log_pack()
    kinds = {e["record_kind"] for e in pack["events"] if e["event_id"] in set(pack["historical_event_ids"])}
    assert "RECORDED" in kinds
    assert "DERIVED_SUMMARY" in kinds
    derived = [e for e in pack["events"] if e["record_kind"] == "DERIVED_SUMMARY"]
    assert any(e["category"] == "SESSION_CREATED" for e in derived)
    assert any(e["category"] == "EVIDENCE_GRAPH_UPDATED" for e in derived)


def test_missing_execution_references_not_invented():
    pack = svc.activity_log_pack()
    # Proposal events without an execution in the sealed decision keep NOT RECORDED
    for e in pack["events"]:
        if e["category"] == "TOOL_PROPOSAL_GENERATED":
            links = e.get("links") or {}
            # Must not invent fake execution IDs
            assert links.get("execution_id") in (None, "NOT RECORDED") or str(links["execution_id"]).startswith(
                "exec_"
            )
            if links.get("execution_id") == "NOT RECORDED":
                assert e["details"]["execution_id"] == "NOT RECORDED"


def test_historical_immutability_with_live_append():
    pack_before = svc.activity_log_pack()
    hist_before = [e for e in pack_before["events"] if e["event_id"] in set(pack_before["historical_event_ids"])]
    hist_json_before = json.dumps(
        [{k: e[k] for k in ("event_id", "timestamp_utc", "seq", "category", "details", "links")} for e in hist_before],
        sort_keys=True,
        default=str,
    )

    # Append a live session event into STORE
    sess = STORE.create(
        target_url="http://127.0.0.1:3000",
        objective="telemetry_v2_test",
        user_approval_ref="approval_telemetry_v2_test",
    )
    sess.emit("assessment.started", payload={"assessment_id": sess.assessment_id})
    try:
        pack_after = svc.activity_log_pack()
        assert pack_after["historical_immutable"] is True
        hist_after = [e for e in pack_after["events"] if e["event_id"] in set(pack_after["historical_event_ids"])]
        hist_json_after = json.dumps(
            [
                {k: e[k] for k in ("event_id", "timestamp_utc", "seq", "category", "details", "links")}
                for e in hist_after
            ],
            sort_keys=True,
            default=str,
        )
        assert hist_json_before == hist_json_after
        # Live events appear with timestamps
        live = [e for e in pack_after["events"] if e["session_id"] == sess.session_id]
        assert live
        assert all(e.get("timestamp_utc") for e in live)
        assert all(e.get("schema_version") == SCHEMA_VERSION for e in live)
    finally:
        # Cleanup so other tests stay isolated
        with STORE._lock:
            STORE._sessions.pop(sess.session_id, None)


def test_project_live_event_preserves_raw_parsed_and_parent():
    live = new_event(
        "sess_live_x",
        "tool.proposed",
        seq=1,
        tool_id="nmap_scan",
        payload={
            "proposal": {"tool_id": "nmap_scan"},
            "raw_model_output": "RAW<<nmap>>",
            "raw_model_output_sha256": sha256_text("RAW<<nmap>>"),
            "parent_event_id": "evt_parent",
            "note": "raw retained",
        },
    )
    projected = project_live_event(live)
    assert projected["timestamp_utc"]
    assert projected["details"]["raw_model_output"] == "RAW<<nmap>>"
    assert projected["details"]["parsed_tool_proposal"] == {"tool_id": "nmap_scan"}
    assert projected["parent_event_id"] == "evt_parent"
    assert verify_integrity_hash(projected)


def test_activity_log_api_v2_read_only_no_triggers():
    from research.finding_recommendation_v1.store import STORE as REC_STORE

    REC_STORE.clear()
    client = TestClient(create_app())
    r = client.get("/api/research/command-center/activity-log")
    assert r.status_code == 200
    body = r.json()
    assert body["schema_version"] == SCHEMA_VERSION
    assert body["read_only"] is True
    assert body["triggers_scan"] is False
    assert body["triggers_inference"] is False
    assert body["live_infer_default"] is False
    assert body["historical_immutable"] is True
    assert "telemetry_coverage" in body
    assert body["telemetry_coverage"]["after" if False else "before_after"]["after"]["integrity_hash"] is True
    # V2 provenance fields present on events
    sample = body["events"][0]
    assert "integrity_hash" in sample
    assert "links" in sample
    assert "source_component" in sample
    assert "event_type" in sample
    assert any("HISTORICAL: Raw model completion" in m for m in body["missing_telemetry"])


def test_pack_v2_schema_and_coverage_counts():
    from research.finding_recommendation_v1.store import STORE as REC_STORE

    REC_STORE.clear()
    pack = svc.activity_log_pack()
    assert pack["schema_version"] == SCHEMA_VERSION
    cov = pack["telemetry_coverage"]["historical"]
    assert cov["n_events"] > 0
    assert cov["null_timestamp_utc"] > 0
    assert cov["raw_output_not_recorded"] == cov["n_events"] or cov["raw_output_not_recorded"] > 0
    assert all(e["schema_version"] == SCHEMA_VERSION for e in pack["events"] if e["event_id"] in set(pack["historical_event_ids"]))
    assert all(verify_integrity_hash(e) for e in pack["events"] if e.get("integrity_hash"))
