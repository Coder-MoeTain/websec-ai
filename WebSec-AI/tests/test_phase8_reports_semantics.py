"""Phase 8 Reports semantics — AI contribution ≠ scanner confirmation."""

from __future__ import annotations

from fastapi.testclient import TestClient

from research.phase8_command_center_v1 import service as svc
from src.web.app import create_app


def test_phase8_reports_pack_ai_vs_scanner_provenance():
    pack = svc.phase8_reports_pack()
    ai = pack["ai_contribution"]
    assert ai["tool_selection_result"] == "PARTIAL"
    assert ai["schema_valid_decisions"] == "5/8"
    assert ai["schema_failures"] == "3/8"
    assert ai["n_schema_ok"] == 5
    assert ai["n_schema_fail"] == 3
    assert ai["n_model_decisions"] == 8
    assert ai["model_confirmed_vulnerabilities"] == 0
    assert ai["live_inference_on_reports"] is False
    assert ai["full_autonomous_vuln_assessment"] is False

    by_tool = {t["tool_id"]: t for t in ai["tools"]}
    assert by_tool["nmap_scan"]["llm_selected"] is True
    assert "Model-selected" in by_tool["nmap_scan"]["attribution"]
    assert by_tool["zap_passive_or_active"]["llm_selected"] is True
    assert by_tool["nuclei_scan"]["llm_selected"] is False
    assert "NOT model-selected" in by_tool["nuclei_scan"]["attribution"]
    assert "deterministic" in str(by_tool["nuclei_scan"]["selection_source"]).lower()

    se = pack["scanner_evidence"]
    assert se["scanner_reported_alerts"] == 41
    assert se["human_review_required"] == 26
    assert se["independently_corroborated"] == 12
    assert se["confirmed_vulnerabilities"] == 0
    assert se["precision"] == "NOT AVAILABLE"
    assert se["recall"] == "NOT AVAILABLE"

    assert "FROZEN model" in pack["disclaimer"]
    assert "upstream tool selection" in pack["disclaimer"]
    assert any("Nuclei" in line for line in pack["research_limitations"])
    assert any("3/8" in line for line in pack["research_limitations"])


def test_findings_bundle_provenance_and_human_only_confirmed():
    bundle = svc.findings_bundle()
    assert bundle["buckets"]["CONFIRMED"]["n"] == 0
    assert bundle["phase8_pilot"]["ai_contribution"]["model_confirmed_vulnerabilities"] == 0
    assert "FROZEN model" in bundle["disclaimer"]

    reported = bundle["buckets"]["SCANNER_REPORTED"]
    assert reported["n"] == 41
    assert reported["n"] == bundle["buckets"]["SCANNER_ALERT"]["n"]
    sample = reported["items"][0]
    assert sample["scanner_execution_id"] != "NOT AVAILABLE"
    assert sample["original_observation_ref"] != "NOT AVAILABLE"
    assert sample["evidence_graph_ref"].startswith("evidence_graph:")
    assert sample.get("confirmed") is False
    assert sample["verification_status"] == "SCANNER_REPORTED"

    corr = bundle["buckets"]["CORROBORATED"]
    assert corr["n"] == 12
    assert all(r.get("independent_corroboration") for r in corr["items"])
    assert all(not r.get("confirmed") for r in corr["items"])

    review = bundle["buckets"]["HUMAN_REVIEW_REQUIRED"]
    assert review["n"] == 26


def test_reports_phase8_api_endpoint():
    client = TestClient(create_app())
    r = client.get("/api/research/command-center/reports/phase8")
    assert r.status_code == 200
    body = r.json()
    assert body["ai_contribution"]["schema_valid_decisions"] == "5/8"
    assert body["ai_contribution"]["model_confirmed_vulnerabilities"] == 0
    assert body["scanner_evidence"]["confirmed_vulnerabilities"] == 0

    fd = client.get("/api/research/command-center/findings")
    assert fd.status_code == 200
    data = fd.json()
    assert data["buckets"]["CONFIRMED"]["n"] == 0
    assert data["phase8_pilot"]["ai_contribution"]["live_inference_on_reports"] is False
    assert "human" in data["confirmed_rule"].lower()
