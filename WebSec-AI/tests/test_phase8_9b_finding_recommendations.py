"""Phase 8.9B — finding-driven tool recommendations (no scanner execution)."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from src.web.app import create_app
from research.finding_recommendation_v1.classify import classify_finding
from research.finding_recommendation_v1.evidence import (
    extract_evidence_refs,
    validate_evidence_refs,
)
from research.finding_recommendation_v1.recommend import analyze_finding
from research.finding_recommendation_v1.schema import FindingToolRecommendation, SCHEMA_VERSION
from research.finding_recommendation_v1.store import STORE
from research.finding_recommendation_v1.validate import validate_recommended_tool
from research.phase8_command_center_v1 import service as svc


@pytest.fixture(autouse=True)
def _clear_rec_store():
    STORE.clear()
    yield
    STORE.clear()


def _sql_finding() -> dict:
    return {
        "finding_id": "cand_sql_test_001",
        "alert": "Possible SQL Injection",
        "category": "web_alert",
        "scanner_source": "zap_passive_or_active",
        "observation_id": "obs_test_sql",
        "artifact_sha256": "deadbeef" * 8,
        "evidence_refs": ["obs_test_sql", "deadbeef" * 8],
        "verification_status": "SCANNER_REPORTED",
    }


def test_finding_classification_sql_and_xss():
    sql = classify_finding({"alert": "Possible SQL Injection"})
    assert sql["finding_category"] == "sql_injection"
    assert sql["suggested_tool_id"] == "sqlmap_scan"

    xss = classify_finding({"alert": "User Controllable HTML Element Attribute (Potential XSS)"})
    assert xss["finding_category"] == "xss"
    assert xss["suggested_tool_id"] == "dalfox_scan"


def test_recommendation_schema_required_fields():
    rec = FindingToolRecommendation(
        recommendation_id="rec_x",
        finding_id="cand_1",
        finding_category="sql_injection",
        finding_title="Possible SQL Injection",
        recommended_tool_id="sqlmap_scan",
        recommendation_reason="Additional evidence may help assess the scanner-reported condition.",
        expected_evidence="DB error signatures linked to existing observation",
        confidence="medium",
        authorization_requirement="REQUIRES_AUTHORIZATION",
        recommendation_status="AWAITING_REVIEW",
        evidence_refs=["obs_1"],
        ai_recommendation={"tool_id": "sqlmap_scan"},
        human_selection=None,
        approved_action=None,
        actual_tool_execution=None,
        is_execution=False,
    )
    d = rec.to_public_dict()
    assert d["schema_version"] == SCHEMA_VERSION
    assert d["is_execution"] is False
    assert d["human_selection"] is None
    assert d["approved_action"] is None
    assert d["actual_tool_execution"] is None
    assert d["lifecycle"]["ai_recommendation"]["tool_id"] == "sqlmap_scan"


def test_unknown_tool_rejection():
    ok, status, reason = validate_recommended_tool("not_a_real_tool")
    assert ok is False
    assert status == "REJECTED_UNKNOWN_TOOL"
    assert "unknown_tool" in (reason or "")


def test_injected_unknown_tool_rejected_end_to_end():
    finding = _sql_finding()
    injected = json.dumps(
        {
            "recommended_tool_id": "totally_fake_scanner",
            "recommendation_reason": "should be rejected",
            "expected_evidence": "n/a",
            "confidence": "high",
        }
    )
    rec = analyze_finding(finding, injected_model_response=injected, persist=True)
    assert rec["recommendation_status"] == "REJECTED_UNKNOWN_TOOL"
    assert rec["recommended_tool_id"] is None
    assert rec["is_execution"] is False
    assert rec["actual_tool_execution"] is None


def test_evidence_reference_validation():
    finding = _sql_finding()
    refs = extract_evidence_refs(finding)
    assert "obs_test_sql" in refs
    ok, accepted, reason = validate_evidence_refs(finding, refs)
    assert ok is True
    assert accepted
    bad_ok, _, bad_reason = validate_evidence_refs(finding, ["fabricated_ref_xyz"])
    assert bad_ok is False
    assert "fabricated" in (bad_reason or "")


def test_analyze_sql_recommendation_awaiting_review():
    rec = analyze_finding(_sql_finding(), allow_live_infer=False, persist=True)
    assert rec["finding_category"] == "sql_injection"
    assert rec["recommended_tool_id"] == "sqlmap_scan"
    assert rec["recommendation_status"] == "AWAITING_REVIEW"
    assert rec["authorization_requirement"] == "REQUIRES_AUTHORIZATION"
    assert rec["registry_validated"] is True
    assert rec["is_execution"] is False
    assert rec["human_selection"] is None
    assert rec["approved_action"] is None
    assert rec["actual_tool_execution"] is None
    assert "Additional evidence" in rec["recommendation_reason"]


def test_activity_log_attribution_for_recommendation():
    analyze_finding(_sql_finding(), persist=True)
    events = STORE.activity_events()
    cats = [e["category"] for e in events]
    assert "FINDING_ANALYZED" in cats
    assert "TOOL_PROPOSAL_GENERATED" in cats
    assert "TOOL_PROPOSAL_VALIDATED" in cats
    for e in events:
        assert e["details"].get("is_execution") is False
        assert e.get("details", {}).get("executes_tools") in (False, None)

    pack = svc.activity_log_pack()
    rec_cats = [
        e["category"]
        for e in pack["events"]
        if e.get("session_id") == "sess_finding_recommendation_89b"
        or str(e.get("event_id", "")).startswith("act_rec_")
    ]
    # After seq rewrite, session_id is preserved on recommendation events
    merged = [e for e in pack["events"] if str(e.get("source_artifact", "")).startswith("finding_recommendation")]
    assert merged or any(c == "FINDING_ANALYZED" for c in pack["categories_present"])
    assert pack["recommendation_activity_n"] >= 1
    assert "FINDING_ANALYZED" in pack["category_vocabulary"]


def test_recommendations_pack_no_execution():
    STORE.clear()
    pack = svc.recommendations_pack(auto_analyze=True)
    assert pack["executes_tools"] is False
    assert pack["is_execution"] is False
    assert pack["n_recommendations"] >= 1
    for rec in pack["recommendations"]:
        assert rec.get("is_execution") is False
        assert rec.get("actual_tool_execution") is None
        assert "recommendation_status" in rec
        assert "authorization_requirement" in rec
        assert rec.get("human_selection") is None
        assert rec.get("approved_action") is None


def test_recommendations_http_endpoint():
    client = TestClient(create_app())
    r = client.get("/api/research/command-center/recommendations?auto_analyze=true")
    assert r.status_code == 200
    body = r.json()
    assert body["executes_tools"] is False
    assert body["n_recommendations"] >= 1
    assert body["recommendations"][0]["is_execution"] is False
