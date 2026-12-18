"""Phase 8.12 — end-to-end autonomous assessment tests (DRY_RUN / mocked only)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1 import orchestrator as orch
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.live_gate import evaluate_live_gates
from research.autonomous_assessment_v1.report import build_final_report
from research.autonomous_assessment_v1.states import VerificationState, assert_transition
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import STORE as AUTO_STORE
from research.autonomous_execution_v1.validate import validate_autonomous_proposal


def _auth(session_id: str, *, allow_real: bool = False, tools: list[str] | None = None) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_812_{session_id}",
        approval_ref="test_operator_approval_812",
        owner="tester",
        issuer="tester",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=tools
        or [
            "echo_probe",
            "nmap_scan",
            "zap_passive_or_active",
            "nuclei_scan",
            "mock_scanner_fixture",
        ],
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
    )


@pytest.fixture(autouse=True)
def _clear(tmp_path: Path, monkeypatch):
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    import research.autonomous_assessment_v1.frozen_planner as fp

    fp._FROZEN_IDENTITY_CACHE = None
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    fp._FROZEN_IDENTITY_CACHE = None


def _create(**kwargs):
    defaults = dict(
        objective="Phase 8.12 DRY_RUN e2e lab assessment",
        operator_id="op812",
        mode="DRY_RUN",
        auto_approve_dry_run=True,
        max_iterations=6,
    )
    defaults.update(kwargs)
    if "obs_root" not in defaults:
        defaults["obs_root"] = kwargs.get("obs_root")
    return ASSESSMENT_STORE.create(**defaults)


def test_full_multi_tool_dry_run(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    out = orch.run_dry_end_to_end(rec.assessment_id)
    assert out["scanners_executed"] is False
    assert out["gpu_inference"] is False
    assert out["ok"] is True
    sess = AUTO_STORE.get(rec.session_id)
    assert sess is not None
    assert len(sess.executions) >= 2
    assert all(e.is_simulation for e in sess.executions)
    assert all(not e.scanners_executed for e in sess.executions)
    report = out["final_report"]
    assert report["status_flags"]["LIVE_EXECUTION_VERIFIED"] is False
    assert report["confirmed_findings_count"] == 0


def test_model_proposal_schema_and_fallback_attribution(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs", auto_approve_dry_run=False)
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    assert prop["ok"] is True
    # Milestone B: primary is FROZEN_TYPED_PROPOSAL (not DETERMINISTIC_FALLBACK)
    assert prop["proposal"]["attribution"] == "FROZEN_TYPED_PROPOSAL"
    assert prop["proposal"]["raw_model_output"] is None
    v = validate_autonomous_proposal(
        tool_id=prop["proposal"]["tool_id"],
        arguments=prop["proposal"]["arguments"],
        session_policy={},
    )
    assert v["ok"] is True


def test_live_requires_authorization(tmp_path: Path):
    rec = _create(mode="LIVE", obs_root=tmp_path / "obs")
    out = orch.run_dry_end_to_end(rec.assessment_id)
    assert out["ok"] is False
    # LIVE path refuses auto e2e
    assert "live" in out["error"]


def test_live_gates_without_env(tmp_path: Path):
    rec = _create(mode="LIVE", obs_root=tmp_path / "obs")
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id, allow_real=True))
    prop = orch.propose_next(rec.assessment_id)
    assert prop["ok"]
    pid = prop["proposal"]["proposal_id"]
    assert orch.approve_action(rec.assessment_id, pid)["ok"]
    exe = orch.execute_approved(rec.assessment_id, pid)
    assert exe["ok"] is False
    assert exe["scanners_executed"] is False


def test_expired_authorization_denied(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    auth = _auth(rec.session_id)
    auth.expires_at = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    out = orch.bind_authorization(rec.assessment_id, auth)
    assert out["ok"] is False


def test_llm_cannot_issue_authorization(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    auth = _auth(rec.session_id)
    auth.issuer = "llm"
    out = orch.bind_authorization(rec.assessment_id, auth)
    assert out["ok"] is False
    assert out["error"] == "llm_cannot_issue_authorization"


def test_out_of_scope_target_rejected():
    with pytest.raises(ValueError, match="target_must_be_lab_only"):
        ASSESSMENT_STORE.create(
            objective="bad",
            operator_id="op",
            target_url="http://evil.example",
        )


def test_arbitrary_shell_and_unsafe_mode_rejected():
    bad = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "3000; rm -rf /", "operation": "version"},
        session_policy={},
    )
    assert bad["ok"] is False
    zap = validate_autonomous_proposal(
        tool_id="zap_passive_or_active",
        arguments={"target_url": LAB_TARGET, "mode": "active"},
        session_policy={},
    )
    assert zap["ok"] is False
    sql = validate_autonomous_proposal(
        tool_id="sqlmap_scan",
        arguments={"url": LAB_TARGET},
        session_policy={},
    )
    assert sql["ok"] is False


def test_tool_timeout_and_partial_failure(tmp_path: Path):
    rec = _create(
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
        session_policy={"force_timeout_tool": "echo_probe"},
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    exe = orch.execute_approved(rec.assessment_id, pid)
    sess = AUTO_STORE.get(rec.session_id)
    assert sess is not None
    assert sess.executions[-1].status == "TIMEOUT"

    rec2 = _create(
        obs_root=tmp_path / "obs2",
        auto_approve_dry_run=False,
        session_policy={"force_fail_tool": "echo_probe"},
    )
    orch.bind_authorization(rec2.assessment_id, _auth(rec2.session_id))
    prop2 = orch.propose_next(rec2.assessment_id)
    orch.approve_action(rec2.assessment_id, prop2["proposal"]["proposal_id"])
    orch.execute_approved(rec2.assessment_id, prop2["proposal"]["proposal_id"])
    sess2 = AUTO_STORE.get(rec2.session_id)
    assert sess2.executions[-1].status == "FAILED"


def test_cancellation_stops_further_execution(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs", auto_approve_dry_run=False)
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.cancel_assessment(rec.assessment_id)
    out = orch.propose_next(rec.assessment_id)
    assert out["ok"] is False
    assert out["error"] == "cancelled"


def test_observation_cas_and_graph(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    out = orch.run_dry_end_to_end(rec.assessment_id)
    assert out["ok"]
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert rec is not None
    assert len(rec.cas_receipts) >= 1
    assert all(r.get("ok") for r in rec.cas_receipts)
    assert rec.evidence_graph_snapshot.get("nodes")
    assert rec.evidence_graph_snapshot.get("human_confirmed_any") is False


def test_duplicate_alert_and_non_independent_corroboration(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert rec is not None
    # All simulation findings require human review; none corroborated as independent
    for f in rec.findings:
        if f.duplicate_of:
            continue
        assert f.verification_state in {
            VerificationState.HUMAN_REVIEW_REQUIRED.value,
            VerificationState.CANDIDATE.value,
            VerificationState.SCANNER_REPORTED.value,
        }
        assert f.confirmed is False
        assert any("non_independent" in n or "simulation" in n for n in f.evidence_notes)


def test_human_only_confirmation(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    finding = next(f for f in rec.findings if f.duplicate_of is None)
    # Non-human actors cannot transition to HUMAN_CONFIRMED
    with pytest.raises(ValueError, match="human_confirmation"):
        assert_transition(
            VerificationState.HUMAN_REVIEW_REQUIRED,
            VerificationState.HUMAN_CONFIRMED,
            actor="agent",
        )
    with pytest.raises(ValueError, match="human_confirmation"):
        assert_transition(
            VerificationState.HUMAN_REVIEW_REQUIRED,
            VerificationState.HUMAN_CONFIRMED,
            actor="scanner",
        )
    assert finding.verification_state == VerificationState.HUMAN_REVIEW_REQUIRED.value
    ok = orch.review_finding(
        rec.assessment_id,
        finding.finding_id,
        decision="confirm",
        reviewer_id="operator_alice",
        note="lab review",
    )
    assert ok["ok"] is True
    assert ok["finding"]["confirmed"] is True
    assert ok["finding"]["verification_state"] == VerificationState.HUMAN_CONFIRMED.value


def test_activity_log_ordering_and_provenance(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert rec is not None
    seqs = [a["seq"] for a in rec.activity]
    assert seqs == sorted(seqs)
    assert seqs == list(range(1, len(seqs) + 1))
    kinds = {a["record_kind"] for a in rec.activity}
    assert "RECORDED" in kinds
    types = {a["event_type"] for a in rec.activity}
    assert "assessment_initialized" in types
    assert "scope_validated" in types
    assert "tool_execution_started" in types
    assert "observation_stored" in types
    assert "assessment_completed" in types
    # No fabricated raw model output
    for a in rec.activity:
        if a["event_type"] == "model_inference_completed":
            assert a["payload"].get("raw_model_output_available") is False


def test_report_accuracy_separates_states(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    report = build_final_report(rec)
    assert report["12_human_confirmed_and_rejected"]["confirmed"] == []
    assert report["status_flags"]["LIVE_EXECUTION_VERIFIED"] is False
    assert report["status_flags"]["VULNERABILITY_VERIFICATION_VERIFIED"] is False
    assert report["scanners_executed"] is False
    assert report["2b_frozen_typed_proposals"]
    assert all(
        p["attribution"] == "FROZEN_TYPED_PROPOSAL"
        for p in report["2b_frozen_typed_proposals"]
    )


def test_mismatched_auth_session(tmp_path: Path):
    rec = _create(obs_root=tmp_path / "obs")
    auth = _auth("other_session")
    out = orch.bind_authorization(rec.assessment_id, auth)
    assert out["ok"] is False


def test_evaluate_live_gates_structure():
    gates = evaluate_live_gates(
        authorization=None,
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "3000", "operation": "version"},
        session_id="x",
        target_url=LAB_TARGET,
    )
    assert gates["gates_ok"] is False
    assert gates["subprocess_allowed"] is False
    assert gates["scanners_would_execute"] is False
    assert "WEBSEC_MILESTONE_A_LIVE_not_set" in gates["reasons"]
