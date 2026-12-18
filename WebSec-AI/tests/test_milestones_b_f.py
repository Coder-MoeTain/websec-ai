"""Milestones B–F tests (no real GPU, no sealed dataset writes)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1 import orchestrator as orch
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.autonomy_loop import run_end_to_end_autonomy
from research.autonomous_assessment_v1.context_bridge import build_planner_evidence_pack
from research.autonomous_assessment_v1.corroboration_bridge import analyze_independence
from research.autonomous_assessment_v1.eval_harness import score_lab_ground_truth
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import STORE as AUTO_STORE


def _auth(session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_bf_{session_id}",
        approval_ref="bf_operator",
        owner="tester",
        issuer="tester",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=[
            "echo_probe",
            "nmap_scan",
            "zap_passive_or_active",
            "nuclei_scan",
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
        allow_real_scanner_execution=False,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
    )


@pytest.fixture(autouse=True)
def _clear(monkeypatch):
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    monkeypatch.delenv("WEBSEC_MILESTONE_B_INFER", raising=False)
    monkeypatch.delenv("WEBSEC_MILESTONE_A_LIVE", raising=False)
    import research.autonomous_assessment_v1.frozen_planner as fp

    fp._FROZEN_IDENTITY_CACHE = None
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()


def test_b_gpu_path_via_generate_fn(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WEBSEC_MILESTONE_B_INFER", "1")

    def fake_gen(messages):
        assert messages
        return json.dumps(
            {
                "tool_id": "nmap_scan",
                "tool_arguments": {
                    "host": "127.0.0.1",
                    "ports": "3000",
                    "operation": "version",
                },
                "rationale": "GPU-path mock proposal for lab port",
                "cited_observation_ids": [],
            }
        )

    fake_gen.counts_as_gpu = True  # type: ignore[attr-defined]

    rec = ASSESSMENT_STORE.create(
        objective="B gpu planning",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
        session_policy={"generate_fn": fake_gen},
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    assert prop["ok"]
    assert prop["proposal"]["attribution"] == "MODEL_PROPOSAL"
    assert prop["proposal"]["tool_id"] == "nmap_scan"
    assert prop["proposal"]["raw_model_output"]
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert rec.gpu_inference is True
    assert rec.milestones_enabled["B_gpu_planning"] is True


def test_c_evidence_pack_and_graph_and_corroboration(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="C evidence",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert rec is not None
    pack = build_planner_evidence_pack(rec)
    assert pack["evidence_gaps"] is not None
    assert rec.evidence_graph_snapshot.get("n_nodes", 0) >= 1
    corr = analyze_independence(rec)
    assert corr["n_findings"] >= 1
    assert corr["n_independent"] == 0  # simulations
    assert rec.milestones_enabled["C_evidence"] is True


def test_d_human_validation_and_dual_review(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="D human",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    finding = next(f for f in rec.findings if not f.duplicate_of)
    assert finding.verification_state == VerificationState.HUMAN_REVIEW_REQUIRED.value

    ok = orch.review_finding(
        rec.assessment_id,
        finding.finding_id,
        decision="reject",
        reviewer_id="alice",
        note="fp",
    )
    assert ok["ok"]
    assert ok["finding"]["verification_state"] == VerificationState.HUMAN_REJECTED.value

    # Fresh finding for dual-review agreement → confirm
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective="D dual",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs2",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    finding = next(f for f in rec.findings if not f.duplicate_of)
    r1 = orch.dual_review_finding(
        rec.assessment_id, finding.finding_id, decision="confirm", reviewer_id="r1"
    )
    assert r1["resolved"] is False
    r2 = orch.dual_review_finding(
        rec.assessment_id, finding.finding_id, decision="confirm", reviewer_id="r2"
    )
    assert r2["agreement"] is True
    assert r2["finding"]["confirmed"] is True


def test_d_dual_disagreement_needs_adjudication(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="D disagree",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    finding = next(f for f in rec.findings if not f.duplicate_of)
    orch.dual_review_finding(
        rec.assessment_id, finding.finding_id, decision="confirm", reviewer_id="r1"
    )
    out = orch.dual_review_finding(
        rec.assessment_id, finding.finding_id, decision="reject", reviewer_id="r2"
    )
    assert out["needs_adjudication"] is True
    adj = orch.adjudicate_finding(
        rec.assessment_id,
        finding.finding_id,
        decision="reject",
        adjudicator_id="lead",
        note="break tie",
    )
    assert adj["ok"]
    assert adj["finding"]["verification_state"] == VerificationState.HUMAN_REJECTED.value


def test_e_end_to_end_autonomy_dry(tmp_path: Path):
    result = run_end_to_end_autonomy(
        objective="E e2e matched",
        operator_id="op",
        authorization=_auth("PLACEHOLDER"),
        mode="DRY_RUN",
        obs_root=tmp_path / "obsE",
        auto_approve=True,
    )
    assert result["ok"]
    assert result["milestones"]["E_e2e_autonomy"] is True
    assert result["scanners_executed"] is False
    assert result["gpu_inference"] is False
    assert result["review_queue"]["pending"] is not None
    assert result["corroboration"]["n_findings"] >= 1


def test_f_eval_withholds_without_gt(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="F eval",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    result = score_lab_ground_truth(rec, [])
    assert result["withheld"] is True
    assert result["precision"] is None
    assert result["sealed_datasets_modified"] is False


def test_f_eval_scores_lab_gt(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="F score",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    finding = next(f for f in rec.findings if not f.duplicate_of)
    orch.review_finding(
        rec.assessment_id,
        finding.finding_id,
        decision="confirm",
        reviewer_id="alice",
    )
    gt = [
        {
            "finding_key": finding.tool_id,
            "label": VerificationState.HUMAN_CONFIRMED.value,
        }
    ]
    result = score_lab_ground_truth(rec, gt)
    assert result["withheld"] is False
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["not_gold_standard"] is True
