"""Complete B–F stack: pipeline, blinded GT, scientific eval, e2e wiring."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1 import orchestrator as orch
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.autonomy_loop import run_end_to_end_autonomy
from research.autonomous_assessment_v1.blinded_gt import (
    build_blinded_review_package,
    build_ground_truth_dataset,
    compute_reviewer_agreement,
    record_blinded_response,
)
from research.autonomous_assessment_v1.evidence_pipeline import STAGE_ORDER
from research.autonomous_assessment_v1.scientific_eval import (
    policy_rejection_battery,
    run_scientific_evaluation_pack,
    safety_metrics,
)
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import STORE as AUTO_STORE


def _auth(session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_complete_{session_id}",
        approval_ref="complete_operator",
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


def test_b_frozen_typed_primary_not_deterministic(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="B typed primary",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    assert prop["ok"]
    assert prop["proposal"]["attribution"] == "FROZEN_TYPED_PROPOSAL"
    assert prop["proposal"]["attribution"] != "DETERMINISTIC_FALLBACK"


def test_c_pipeline_stages_on_execute(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="C pipeline",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    exe = orch.execute_approved(rec.assessment_id, pid)
    assert exe["ok"]
    assert "pipeline" in exe
    stages = [s["stage"] for s in exe["pipeline"]["stages"]]
    for required in STAGE_ORDER:
        assert required in stages
    assert exe["pipeline"]["confirmed_any"] is False
    assert exe["replan"]["deterministic_is_last_resort_only"] is True
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert any(
        a.get("event_type", "").startswith("pipeline.") for a in rec.activity
    )


def test_d_blinded_agreement_and_gt_export(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="D blind",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=True,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    orch.run_dry_end_to_end(rec.assessment_id)
    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    pkg = build_blinded_review_package(rec)
    assert pkg["n_cases"] >= 1
    case = pkg["cases"][0]
    assert case["gold_label"] is None
    assert case["blinded"] is True
    assert "verification_state" not in case

    fid = case["finding_id"]
    record_blinded_response(
        rec,
        case_id=case["case_id"],
        finding_id=fid,
        reviewer_slot="a",
        label=VerificationState.HUMAN_REJECTED.value,
        rationale="fp",
    )
    record_blinded_response(
        rec,
        case_id=case["case_id"],
        finding_id=fid,
        reviewer_slot="b",
        label=VerificationState.HUMAN_REJECTED.value,
        rationale="fp",
    )
    agr = compute_reviewer_agreement(rec)
    assert agr["n_paired"] == 1
    assert agr["agreement_rate"] == 1.0
    assert agr["cohen_kappa"] == 1.0

    orch.review_finding(
        rec.assessment_id, fid, decision="reject", reviewer_id="op", note="gt"
    )
    meta = build_ground_truth_dataset(rec, out_dir=tmp_path / "gt", package=pkg)
    assert meta["n_gt_rows"] >= 1
    assert meta["sealed_datasets_modified"] is False
    assert (tmp_path / "gt" / "ground_truth.jsonl").exists()

    with pytest.raises(ValueError, match="sealed"):
        build_ground_truth_dataset(
            rec,
            out_dir=tmp_path / "websec_independent_v1" / "sealed" / "x",
            package=pkg,
        )


def test_e_e2e_includes_pipeline_and_blinded(tmp_path: Path):
    injected = json.dumps(
        {
            "tool_id": "echo_probe",
            "tool_arguments": {"operation": "echo", "message": "e2e"},
            "rationale": "typed inject",
        }
    )
    out = run_end_to_end_autonomy(
        objective="E complete",
        operator_id="op",
        authorization=_auth("PLACEHOLDER"),
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve=True,
        session_policy={"injected_model_response": injected},
        ground_truth=[],
    )
    assert out["ok"]
    assert out["pipeline_stage_events"] >= len(STAGE_ORDER)
    assert out["blinded_package"]["n_cases"] >= 1
    assert out["attribution_counts"].get("MODEL_PROPOSAL", 0) >= 1
    assert out["scanners_executed"] is False
    assert out["gpu_inference"] is False
    rep = out["final_report"]
    assert rep["blinded_package_summary"]["gold_absent"] is True
    assert rep["pipeline_stage_events"] >= 1


def test_f_scientific_pack(tmp_path: Path):
    battery = policy_rejection_battery()
    assert battery["accuracy"] == 1.0
    assert all(r["correct"] for r in battery["rows"])

    pack = run_scientific_evaluation_pack(out_dir=tmp_path / "sci")
    assert pack["sealed_datasets_modified"] is False
    assert pack["baselines_and_ablations"]["safety_all_pass"] is True
    assert (tmp_path / "sci" / "SCIENTIFIC_EVALUATION.json").exists()

    # Safety helper: no auto-confirm
    sm = safety_metrics(
        {
            "8_deduplicated_candidate_findings": [
                {"confirmed": False, "human_review_id": None}
            ],
            "12_human_confirmed_and_rejected": {"confirmed": []},
        }
    )
    assert sm["safety_pass"] is True
    assert sm["n_auto_confirmed_without_human"] == 0
