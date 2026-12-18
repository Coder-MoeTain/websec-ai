"""Phase 8.21–8.33 — Stages B–E offline regressions."""

from __future__ import annotations

from pathlib import Path

import pytest

from research.phase8_agent_v1.auth_controller import AuthorizationExecutionController
from research.phase8_agent_v1.canonical_registry import get_canonical_registry
from research.phase8_agent_v1.e2e_workflow import run_end_to_end_assessment
from research.phase8_agent_v1.finding_verify import verify_findings
from research.phase8_agent_v1.threat_intel import map_threat_intelligence
from research.phase8_agent_v1.unified_orchestrator import UnifiedAgentOrchestrator


def test_canonical_registry_has_assessment_tools():
    reg = get_canonical_registry()
    ids = {t["tool_id"] for t in reg.assessment_tools()}
    for tid in ("nmap_scan", "zap_passive_or_active", "nuclei_scan", "nikto_scan", "lynis_audit", "prowler_scan"):
        assert tid in ids


def test_auth_blocks_unapproved_and_llm_issuer():
    with pytest.raises(ValueError, match="llm_cannot_issue"):
        AuthorizationExecutionController.create(operator_id="x", issuer="llm")
    ctl = AuthorizationExecutionController.create(
        operator_id="op",
        approved_tool_ids=["echo_probe"],
    )
    denied = ctl.authorize_tool("nmap_scan", dry_run=True)
    assert denied["allowed"] is False
    allowed = ctl.authorize_tool("echo_probe", dry_run=True)
    assert allowed["allowed"] is True


def test_ooda_multi_step_and_no_auto_confirm(tmp_path: Path):
    pack = run_end_to_end_assessment(
        objective="lab assessment",
        operator_id="op",
        out_dir=tmp_path / "e2e",
        dry_run=True,
        max_iterations=6,
    )
    ooda = pack["artifacts"]["orchestrator"]["ooda"]
    assert ooda["multi_step"] is True
    assert len(ooda["completed_tools"]) >= 2
    assert pack["artifacts"]["verification"]["auto_human_confirmed"] is False
    assert pack["honesty"]["live_scanners_executed"] is False
    assert (tmp_path / "e2e" / "SECURITY_REPORT.json").is_file()
    assert (tmp_path / "e2e" / "CC_EVENT_STREAM.json").is_file()
    assert pack["artifacts"]["command_center_events"]["n_events"] >= 5


def test_threat_intel_no_auto_cve_without_evidence():
    verification = {
        "findings": [
            {
                "finding_id": "f1",
                "detection_type": "web_alert",
                "title": "Missing Security Header",
                "raw_evidence_reference": None,
                "observation_reference": None,
            }
        ]
    }
    ti = map_threat_intelligence(verification)
    assert ti["mappings"][0]["mapped"] is False
    assert ti["live_nvd_fetch"] is False


def test_verification_rejects_unsupported_and_never_confirms():
    normalized = {
        "findings": [
            {
                "finding_id": "a",
                "tool_id": "nmap_scan",
                "detection_type": "open_port",
                "title": "port",
                "target": "127.0.0.1",
                "endpoint": None,
                "raw_evidence_reference": "a" * 64,
                "observation_reference": "obs1",
                "is_simulation": True,
                "severity": "info",
            },
            {
                "finding_id": "b",
                "tool_id": "nmap_scan",
                "detection_type": "open_port",
                "title": "port",
                "target": "127.0.0.1",
                "endpoint": None,
                "raw_evidence_reference": "b" * 64,
                "observation_reference": "obs2",
                "is_simulation": True,
                "severity": "info",
            },
            {
                "finding_id": "c",
                "tool_id": "echo_probe",
                "detection_type": "x",
                "title": "x",
                "target": None,
                "endpoint": None,
                "raw_evidence_reference": None,
                "observation_reference": None,
                "is_simulation": True,
                "severity": "info",
            },
        ]
    }
    v = verify_findings(normalized)
    assert v["auto_human_confirmed"] is False
    assert v["n_duplicates"] >= 1
    assert v["n_rejected_unsupported"] >= 1
    assert all(f.get("verification_status") != "HUMAN_CONFIRMED" for f in v["findings"])


def test_propose_and_feedback_loop():
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="test",
        dry_run=True,
    )
    prop = orch.propose_next()
    assert prop["ok"] is True
    pid = prop["proposal"]["proposal_id"]
    # Phase 9.1: authorization required before execution
    denied = orch.execute_proposal(pid)
    assert denied["ok"] is False
    assert denied["error"] == "proposal_not_authorized_yet"
    authz = orch.authorize_proposal(pid)
    assert authz["ok"] is True
    exe = orch.execute_proposal(pid)
    assert exe["ok"] is True
    assert len(orch.model_feedback) == 1
