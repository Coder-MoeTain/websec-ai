"""Task 7.3 — Unified tool registry, subprocess capture, authz boundary, observation integration."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def obs_root(tmp_path: Path) -> Path:
    root = tmp_path / "obs_7_3"
    root.mkdir()
    return root


@pytest.fixture()
def offline_auth():
    from research.tool_registry_v1.schemas import LabAuthorization

    return LabAuthorization(
        approval_ref="TEST-OFFLINE-7.3",
        owner="phase73_tests",
        approved_tool_ids=["echo_probe", "nmap_scan", "zap_passive_or_active", "nuclei_scan", "nikto_scan", "lynis_audit", "prowler_scan"],
        permitted_intensity="offline_probe",
        allow_real_scanner_execution=False,
        max_timeout_seconds=5.0,
    )


@pytest.fixture()
def version_auth():
    from research.tool_registry_v1.schemas import LabAuthorization

    return LabAuthorization(
        approval_ref="TEST-VERSION-7.3",
        owner="phase73_tests",
        approved_tool_ids=["nmap_scan", "zap_passive_or_active", "nuclei_scan", "nikto_scan", "lynis_audit", "prowler_scan"],
        permitted_intensity="version_only",
        allow_real_scanner_execution=False,
    )


def test_registry_uniqueness():
    from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs

    specs = build_default_specs()
    ids = [s.tool_id for s in specs]
    assert len(ids) == len(set(ids))
    reg = UnifiedToolRegistry()
    assert "nmap_scan" in reg.ids()
    assert reg.require("nmap_scan").tool_kind.value == "REAL_TOOL"
    assert reg.require("mock_scanner_fixture").tool_kind.value == "MOCK_TOOL"
    assert reg.require("echo_probe").tool_kind.value == "OFFLINE_TOOL"


def test_schema_validation_rejects_bad_args(obs_root, offline_auth):
    from research.tool_registry_v1.capture import ToolExecutionService

    svc = ToolExecutionService(obs_root=obs_root)
    r = svc.execute("echo_probe", {"message": "x"}, assessment_id="asmt", authorization=offline_auth)
    assert r.ok is False
    assert any("missing_required" in e for e in r.errors)


def test_missing_executable_reported(obs_root, version_auth):
    from research.tool_registry_v1.capture import ToolExecutionService

    svc = ToolExecutionService(obs_root=obs_root)
    # nuclei almost certainly missing
    r = svc.execute(
        "nuclei_scan",
        {"operation": "version"},
        assessment_id="asmt_missing",
        authorization=version_auth,
        capture=True,
    )
    # If somehow installed, still OK — but classification must not be MOCK
    assert r.is_mock is False
    if not r.installed:
        assert r.classification.value == "NOT_INSTALLED"
    assert r.artifact_ref  # blocked/not_installed still dual-written


def test_nmap_version_detection(obs_root, version_auth):
    from research.tool_registry_v1.capture import ToolExecutionService
    from research.tool_registry_v1.detect import which_executable

    path = which_executable(["nmap"])
    svc = ToolExecutionService(obs_root=obs_root)
    r = svc.execute(
        "nmap_scan",
        {"operation": "version"},
        assessment_id="asmt_nmap_ver",
        authorization=version_auth,
    )
    assert r.is_mock is False
    if path:
        assert r.ok and r.installed
        assert r.classification.value == "OFFLINE_TEST"
        assert r.version
        assert "Nmap" in (r.version or "") or "nmap" in (r.version or "").lower()
    else:
        assert r.classification.value == "NOT_INSTALLED"


def test_subprocess_echo_stdout_stderr_exit(obs_root, offline_auth):
    from research.tool_registry_v1.capture import ToolExecutionService

    svc = ToolExecutionService(obs_root=obs_root)
    r = svc.execute(
        "echo_probe",
        {"operation": "echo", "message": "hello-7-3"},
        assessment_id="asmt_echo",
        authorization=offline_auth,
    )
    assert r.ok
    assert r.classification.value == "OFFLINE_TEST"
    assert b"hello-7-3" in r.stdout
    assert b"echo-probe-stderr" in r.stderr
    assert r.exit_code == 0
    assert r.artifact_sha256 and len(r.artifact_sha256) == 64
    # Reconstruct
    raw = svc.coordinator.artifacts.get_bytes(r.artifact_ref)
    assert b"hello-7-3" in raw
    verify = svc.coordinator.artifacts.verify(r.artifact_ref)
    assert verify["ok"]


def test_exit_code_and_timeout(obs_root, offline_auth):
    from research.tool_registry_v1.capture import ToolExecutionService

    svc = ToolExecutionService(obs_root=obs_root)
    fail = svc.execute(
        "echo_probe",
        {"operation": "fail", "exit_code": 7},
        assessment_id="asmt_fail",
        authorization=offline_auth,
    )
    assert fail.exit_code == 7
    assert b"probe-error" in fail.stderr

    sleepy = svc.execute(
        "echo_probe",
        {"operation": "sleep", "sleep_seconds": 5},
        assessment_id="asmt_timeout",
        authorization=offline_auth,
    )
    assert sleepy.timed_out is True
    assert sleepy.classification.value == "FAILED"


def test_authorization_missing_fail_closed(obs_root):
    from research.tool_registry_v1.capture import ToolExecutionService

    svc = ToolExecutionService(obs_root=obs_root)
    r = svc.execute("echo_probe", {"operation": "echo"}, assessment_id="asmt", authorization=None)
    assert r.ok is False
    assert r.classification.value == "BLOCKED"
    assert any("authorization_missing" in e for e in r.errors)


def test_out_of_scope_target_rejected(obs_root):
    from research.tool_registry_v1.capture import ToolExecutionService
    from research.tool_registry_v1.schemas import LabAuthorization

    auth = LabAuthorization(
        approval_ref="TEST-SCOPE",
        owner="tests",
        approved_tool_ids=["nmap_scan"],
        approved_ips=["203.0.113.10"],
        permitted_intensity="low",
        allow_real_scanner_execution=True,
        max_timeout_seconds=5.0,
    )
    svc = ToolExecutionService(obs_root=obs_root)
    r = svc.execute(
        "nmap_scan",
        {"operation": "port_scan", "target": "8.8.8.8", "ports": "80"},
        assessment_id="asmt_oos",
        authorization=auth,
    )
    assert r.classification.value == "BLOCKED"
    assert any("out_of_scope" in e or "ip_out_of_scope" in e for e in r.errors)
    # Must not have contacted — no REAL_LAB_EXECUTION
    assert r.classification.value != "REAL_LAB_EXECUTION"


def test_scan_blocked_without_real_flag(obs_root, version_auth):
    from research.tool_registry_v1.capture import ToolExecutionService
    from research.tool_registry_v1.schemas import LabAuthorization

    auth = version_auth.model_copy(
        update={
            "permitted_intensity": "low",
            "approved_ips": ["203.0.113.10"],
            "allow_real_scanner_execution": False,
        }
    )
    svc = ToolExecutionService(obs_root=obs_root)
    r = svc.execute(
        "nmap_scan",
        {"operation": "port_scan", "target": "203.0.113.10", "ports": "80"},
        assessment_id="asmt_block",
        authorization=auth,
    )
    assert r.classification.value == "BLOCKED"
    assert any("real_scanner_execution_not_flagged" in e for e in r.errors)


def test_mock_real_separation(obs_root, offline_auth):
    from research.tool_registry_v1.capture import ToolExecutionService

    svc = ToolExecutionService(obs_root=obs_root)
    mock = svc.execute(
        "mock_scanner_fixture",
        {"operation": "dry", "message": "fixture"},
        assessment_id="asmt_mock",
        authorization=None,
    )
    assert mock.is_mock is True
    assert mock.classification.value == "MOCK_FIXTURE"

    realish = svc.execute(
        "echo_probe",
        {"operation": "echo", "message": "real-subprocess"},
        assessment_id="asmt_realish",
        authorization=offline_auth,
    )
    assert realish.is_mock is False
    assert realish.classification.value == "OFFLINE_TEST"


def test_duplicate_execution_idempotent(obs_root, offline_auth):
    from research.tool_registry_v1.capture import ToolExecutionService

    svc = ToolExecutionService(obs_root=obs_root)
    kwargs = dict(
        tool_id="echo_probe",
        arguments={"operation": "echo", "message": "dup"},
        assessment_id="asmt_dup",
        authorization=offline_auth,
        execution_id="exec_fixed_dup_001",
    )
    r1 = svc.execute(**kwargs)
    r2 = svc.execute(**kwargs)
    assert r1.artifact_sha256 == r2.artifact_sha256
    assert r2.receipt_status in {"IDEMPOTENT_REPLAY", "SUCCESS"}


def test_research_path_untrusted_wrapper(obs_root, offline_auth):
    from research.tool_registry_v1.research_path import ResearchToolSession, UNTRUSTED_OUTPUT_PREFACE

    session = ResearchToolSession(assessment_id="asmt_session", obs_root=obs_root)
    out = session.run("echo_probe", {"operation": "echo", "message": "ctx"}, authorization=offline_auth)
    assert UNTRUSTED_OUTPUT_PREFACE in out["reasoning_context"]
    assert out["artifact_ref"]
    assert out["evidence_refs"]


def test_lab_readiness_matrix_honest():
    from research.tool_registry_v1.lab_readiness import scanner_readiness_matrix
    from research.tool_registry_v1.status import registry_phase89_ids

    rows = scanner_readiness_matrix()
    # Original six scanners + Phase 8.9A ten additions
    assert len(rows) == 6 + len(registry_phase89_ids())
    ids = {r["tool_id"] for r in rows}
    assert "nmap_scan" in ids
    assert "sqlmap_scan" in ids
    for row in rows:
        assert row["execution_tested_real_target"] is False
        assert row["tool_kind"] == "REAL_TOOL"
        if row["tool_id"] == "nmap_scan" and row["installed"]:
            assert row["version_verified"] is True


def test_phase72_regression(obs_root):
    """Existing dual-write still works (7.2 regression)."""
    from research.observation_layer_v1.dual_write import DualWriteCoordinator
    from research.observation_layer_v1.schemas import DualWriteRequest, Provenance, ExecutionStatus

    coord = DualWriteCoordinator(obs_root)
    raw = b'{"ok":true,"phase":"7.2-regression"}'
    receipt = coord.dual_write(
        DualWriteRequest(
            assessment_id="asmt_reg",
            tool_id="platform_status",
            observation_type="platform_snapshot",
            normalized_data={"ok": True},
            raw_bytes=raw,
            media_type="application/json",
            provenance=Provenance(producer="test_7_3_regression"),
            execution_status=ExecutionStatus.COMPLETED,
        )
    )
    assert receipt.status.value in {"SUCCESS", "IDEMPOTENT_REPLAY"}
    assert coord.artifacts.verify(receipt.artifact_ref)["ok"]
    got = coord.artifacts.get_bytes(receipt.artifact_ref)
    assert got == raw
    assert hashlib.sha256(got).hexdigest() == receipt.artifact_sha256
