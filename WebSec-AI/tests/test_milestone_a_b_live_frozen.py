"""Milestone A (LIVE foundation) + Milestone B (FROZEN typed planner) tests.

Uses mocked registry execution for scanner tools; echo_probe may run real local Python.
Does not enable GPU inference unless explicitly injected.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1 import orchestrator as orch
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.frozen_planner import decide_next_proposal
from research.autonomous_assessment_v1.live_execute import (
    assert_exact_lab_scope,
    to_registry_arguments,
)
from research.autonomous_assessment_v1.live_gate import evaluate_live_gates
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import STORE as AUTO_STORE
from research.tool_registry_v1.schemas import (
    ExecutionClassification,
    ToolExecutionResult,
    ToolKind,
)


def _auth(session_id: str, *, allow_real: bool = False) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_mab_{session_id}",
        approval_ref="milestone_ab_operator",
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
        allow_real_scanner_execution=allow_real,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
    )


@pytest.fixture(autouse=True)
def _clear(monkeypatch):
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    monkeypatch.delenv("WEBSEC_MILESTONE_A_LIVE", raising=False)
    monkeypatch.delenv("WEBSEC_CC_ALLOW_LIVE_SCAN", raising=False)
    monkeypatch.delenv("WEBSEC_MILESTONE_B_INFER", raising=False)
    monkeypatch.delenv("WEBSEC_CC_ALLOW_LIVE_INFER", raising=False)
    # Reset frozen identity cache between tests
    import research.autonomous_assessment_v1.frozen_planner as fp

    fp._FROZEN_IDENTITY_CACHE = None
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    fp._FROZEN_IDENTITY_CACHE = None


def test_milestone_a_gates_require_opt_in():
    gates = evaluate_live_gates(
        authorization=None,
        tool_id="echo_probe",
        arguments={},
        session_id="s",
        target_url=LAB_TARGET,
    )
    assert gates["subprocess_allowed"] is False
    assert "WEBSEC_MILESTONE_A_LIVE_not_set" in gates["reasons"]


def test_milestone_a_echo_live_real_subprocess(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WEBSEC_MILESTONE_A_LIVE", "1")
    # echo_probe does not need LIVE_SCAN env
    rec = ASSESSMENT_STORE.create(
        objective="milestone A echo",
        operator_id="op",
        mode="LIVE",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id, allow_real=False))
    prop = orch.propose_next(rec.assessment_id)
    assert prop["ok"]
    assert prop["proposal"]["tool_id"] == "echo_probe"
    pid = prop["proposal"]["proposal_id"]
    assert orch.approve_action(rec.assessment_id, pid)["ok"]
    out = orch.execute_approved(rec.assessment_id, pid)
    assert out["ok"] is True
    assert out["scanners_executed"] is False
    sess = AUTO_STORE.get(rec.session_id)
    assert sess is not None
    ex = sess.executions[-1]
    assert ex.is_simulation is False
    assert ex.mode == "LIVE"
    assert ex.status == "COMPLETED"
    assert ex.observation_id
    assert ex.artifact_sha256
    assert "websec" in ex.stdout.lower() or "frozen" in ex.stdout.lower() or "echo" in ex.stdout.lower() or len(ex.stdout) > 0


def test_milestone_a_scope_rejects_foreign_host():
    with pytest.raises(PermissionError, match="live_scope"):
        assert_exact_lab_scope(
            "nmap_scan",
            {"operation": "port_scan", "target": "8.8.8.8", "ports": "3000"},
        )


def test_milestone_a_nmap_mocked_live(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WEBSEC_MILESTONE_A_LIVE", "1")
    monkeypatch.setenv("WEBSEC_CC_ALLOW_LIVE_SCAN", "1")

    fake = ToolExecutionResult(
        tool_id="nmap_scan",
        tool_kind=ToolKind.REAL_TOOL,
        classification=ExecutionClassification.REAL_LAB_EXECUTION,
        ok=True,
        installed=True,
        version="mocked-nmap",
        executable_path="/usr/bin/nmap",
        argv=["nmap", "-Pn", "-p", "3000", "127.0.0.1"],
        stdout=b"<nmaprun/>",
        stderr=b"",
        exit_code=0,
        timed_out=False,
        observation_id="obs_mock_nmap",
        artifact_sha256="a" * 64,
        is_mock=False,
    )

    rec = ASSESSMENT_STORE.create(
        objective="milestone A nmap mock",
        operator_id="op",
        mode="LIVE",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
        session_policy={
            # Skip echo so first proposal can be nmap — force via injected typed response
            "injected_model_response": json.dumps(
                {
                    "tool_id": "nmap_scan",
                    "tool_arguments": {
                        "host": "127.0.0.1",
                        "ports": "3000",
                        "operation": "version",
                    },
                    "rationale": "Injected FROZEN typed nmap proposal",
                }
            )
        },
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id, allow_real=True))

    with patch(
        "research.autonomous_assessment_v1.live_execute.ToolExecutionService"
    ) as svc_cls:
        inst = MagicMock()
        inst.execute.return_value = fake
        svc_cls.return_value = inst
        prop = orch.propose_next(rec.assessment_id)
        assert prop["proposal"]["attribution"] == "MODEL_PROPOSAL"
        pid = prop["proposal"]["proposal_id"]
        orch.approve_action(rec.assessment_id, pid)
        out = orch.execute_approved(rec.assessment_id, pid)
        assert out["ok"] is True
        inst.execute.assert_called_once()
        sess = AUTO_STORE.get(rec.session_id)
        assert sess.executions[-1].is_simulation is False
        assert sess.executions[-1].observation_id == "obs_mock_nmap"


def test_milestone_a_cancel_before_live(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WEBSEC_MILESTONE_A_LIVE", "1")
    rec = ASSESSMENT_STORE.create(
        objective="cancel",
        operator_id="op",
        mode="LIVE",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    orch.cancel_assessment(rec.assessment_id)
    out = orch.execute_approved(rec.assessment_id, pid)
    assert out["ok"] is False
    assert out["error"] == "cancelled"


def test_milestone_a_timeout_recorded(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WEBSEC_MILESTONE_A_LIVE", "1")
    timed = ToolExecutionResult(
        tool_id="echo_probe",
        tool_kind=ToolKind.OFFLINE_TOOL,
        classification=ExecutionClassification.FAILED,
        ok=False,
        timed_out=True,
        exit_code=None,
        stdout=b"",
        stderr=b"timeout",
        errors=["timeout"],
        observation_id="obs_t",
        artifact_sha256="b" * 64,
        is_mock=False,
    )
    rec = ASSESSMENT_STORE.create(
        objective="timeout",
        operator_id="op",
        mode="LIVE",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    pid = prop["proposal"]["proposal_id"]
    orch.approve_action(rec.assessment_id, pid)
    with patch(
        "research.autonomous_assessment_v1.live_execute.ToolExecutionService"
    ) as svc_cls:
        inst = MagicMock()
        inst.execute.return_value = timed
        svc_cls.return_value = inst
        out = orch.execute_approved(rec.assessment_id, pid)
        assert out["ok"] is False
        sess = AUTO_STORE.get(rec.session_id)
        assert sess.executions[-1].status == "TIMEOUT"


def test_milestone_b_injected_model_proposal(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="typed model",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
        session_policy={
            "injected_model_response": json.dumps(
                {
                    "tool_id": "nmap_scan",
                    "tool_arguments": {
                        "host": "127.0.0.1",
                        "ports": "3000",
                        "operation": "version",
                    },
                    "rationale": "Injected FROZEN proposal for lab port check",
                }
            )
        },
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    assert prop["proposal"]["attribution"] == "MODEL_PROPOSAL"
    assert prop["proposal"]["tool_id"] == "nmap_scan"
    assert prop["proposal"]["raw_model_output"]
    assert prop["proposal"]["parsed_proposal"].get("typed_proposal")


def test_milestone_b_invalid_model_falls_back_to_typed_or_deterministic(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="bad model",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        session_policy={
            "injected_model_response": json.dumps(
                {"tool_id": "sqlmap_scan", "tool_arguments": {"url": LAB_TARGET}}
            )
        },
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    prop = orch.propose_next(rec.assessment_id)
    # sqlmap rejected → FROZEN typed offline (echo_probe) not deterministic necessarily
    assert prop["ok"]
    assert prop["proposal"]["tool_id"] != "sqlmap_scan"
    assert prop["proposal"]["attribution"] in {
        "FROZEN_TYPED_PROPOSAL",
        "DETERMINISTIC_FALLBACK",
    }


def test_to_registry_arguments_nmap_port_bound():
    args, reason = to_registry_arguments(
        "nmap_scan", {"host": "127.0.0.1", "ports": "3000", "operation": "port_scan"}
    )
    assert args["target"] == "127.0.0.1"
    assert args["ports"] == "3000"
    assert "nmap" in reason
