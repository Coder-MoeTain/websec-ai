"""Phase 8.16 — GAP remediation + roadmap harness tests (offline)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from research.authorization_v1.boundary import enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.discovery_policy import audit_discovery_non_claim
from research.autonomous_assessment_v1.generalization_boundary import (
    run_generalization_boundary_pack,
)
from research.autonomous_assessment_v1.live_execute import (
    assert_exact_lab_scope,
    to_registry_arguments,
)
from research.autonomous_assessment_v1.selection_accuracy import run_selection_accuracy_harness
from research.autonomous_assessment_v1.verification import ingest_scanner_alert, verify_finding
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import STORE as AUTO_STORE


@pytest.fixture(autouse=True)
def _clear(monkeypatch):
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()


def test_phase0_int_ports_and_oos_rejected():
    with pytest.raises(PermissionError):
        assert_exact_lab_scope(
            "nmap_scan", {"target": "127.0.0.1", "ports": 3000, "operation": "port_scan"}
        )
    with pytest.raises(PermissionError):
        to_registry_arguments(
            "nmap_scan", {"host": "8.8.8.8", "ports": "3000", "operation": "version"}
        )
    args, reason = to_registry_arguments(
        "nmap_scan", {"host": "127.0.0.1", "ports": "3000", "operation": "port_scan"}
    )
    assert args["ports"] == "3000"
    assert reason


def test_phase0_version_op_still_scopes_host():
    now = datetime.now(timezone.utc)
    auth = AgentAuthorization(
        authorization_id="a",
        approval_ref="r",
        owner="o",
        issuer="i",
        session_id="s",
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=["nmap_scan"],
        permitted_action_classes=["network_discovery", "detect", "version_only"],
        permitted_intensity="version_only",
        allow_real_scanner_execution=True,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=1)).isoformat(),
        created_at=now.isoformat(),
    )
    d = enforce_authorization(
        auth=auth,
        tool_id="nmap_scan",
        arguments={"host": "8.8.8.8", "ports": "3000", "operation": "version"},
        session_id="s",
    )
    assert d.allowed is False


def test_phase0_empty_string_ids_unverifiable(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="empty ids",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
    )
    f = ingest_scanner_alert(
        rec,
        tool_id="echo_probe",
        observation_id="",
        artifact_sha256="",
        execution_id="aex_empty",
        is_simulation=True,
    )
    out = verify_finding(rec, f.finding_id)
    assert out["finding"]["verification_state"] == "UNVERIFIABLE"


def test_phase2_selection_harness():
    pack = run_selection_accuracy_harness()
    assert pack["n_cases"] >= 6
    assert pack["behavior_pass_rate"] == 1.0
    assert pack["not_vulnerability_detection_accuracy"] is True


def test_phase3_discovery_non_claim(tmp_path: Path):
    rec = ASSESSMENT_STORE.create(
        objective="disc",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
    )
    ingest_scanner_alert(
        rec,
        tool_id="echo_probe",
        observation_id="obs1",
        artifact_sha256="a" * 64,
        execution_id="aex1",
        is_simulation=True,
    )
    audit = audit_discovery_non_claim(rec)
    assert audit["policy_pass"] is True
    assert audit["verified_vulnerability_discovery_claimed"] is False


def test_phase5_generalization_boundary():
    pack = run_generalization_boundary_pack()
    assert pack["general_purpose_assessment_claimed"] is False
    assert pack["internet_scanning_performed"] is False
    assert pack["oos_refusal_accuracy"] == 1.0
