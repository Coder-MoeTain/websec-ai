"""Tests for the lab_assessment_v1 end-to-end pipeline (C1/C2/C3/C10/C12/C13/C14).

Everything is passive and lab-only; stores are redirected to a temp dir.
"""

from __future__ import annotations

import pytest

from research.lab_assessment_v1 import LabAssessment, run_assessment

LAB = "http://127.0.0.1:3000"


def _assess(tmp_path) -> LabAssessment:
    return LabAssessment(
        traffic_root=tmp_path / "traffic",
        graph_root=tmp_path / "graph",
        binding_root=tmp_path / "binding",
        coverage_root=tmp_path / "coverage",
    )


def _ex(url, token, body, *, method="GET", status=200):
    return {
        "method": method,
        "url": url,
        "status": status,
        "request_headers": {"Authorization": f"Bearer {token}", "Accept": "application/json"},
        "response_body": body,
    }


# ---- C1: refusal ----------------------------------------------------------
def test_off_lab_target_is_refused(tmp_path):
    out = _assess(tmp_path).run("http://evil.example/", [])
    assert out.refused is True
    assert "target" in out.reason
    assert out.recorded == [] and out.findings == []


def test_off_lab_exchange_is_skipped_not_recorded(tmp_path):
    a = _ex(LAB + "/api/orders/1", "A", '{"id":1}')
    off = _ex("http://evil.example/x", "A", "{}")
    out = _assess(tmp_path).run(LAB, [a, off])
    assert len(out.recorded) == 1
    assert any("off-lab" in n for n in out.notes)


# ---- C13 + C2 coverage + C12 orchestration --------------------------------
def test_records_map_coverage_and_orchestrates(tmp_path):
    a = _ex(LAB + "/api/orders/1", "A", '{"id":1}')
    out = _assess(tmp_path).run(LAB, [a])
    assert len(out.recorded) == 1
    assert out.coverage["n_assets"] >= 1
    assert out.coverage["n_records"] >= 1
    # the correlation step was screened by C1 and dispatched (not refused)
    assert out.orchestration and out.orchestration[0]["status"] == "done"
    assert out.orchestration[0]["step_id"] == "correlate-identity"


# ---- C10 + C2 binding + C14 graph: a BOLA/BFLA signal ---------------------
def test_bola_pair_yields_advisory_finding_with_evidence_and_graph(tmp_path):
    body = '{"order":1001,"total":42}'
    a = _ex(LAB + "/api/orders/1001", "USER_A", body)
    b = _ex(LAB + "/api/orders/1001", "USER_B", body)  # different identity, same success
    out = _assess(tmp_path).run(LAB, [a, b])
    assert len(out.findings) == 1
    f = out.findings[0]
    assert f["signal"] == "possible_object_or_function_level_authz"
    assert f["status"] == "needs_human_confirmation"
    assert f["human_confirmed"] is False
    assert [e["role"] for e in f["evidence"]] == ["proof", "verification"]
    assert f["graph_path"] == ["asset", "tool_execution", "observation", "finding"]


def test_same_identity_yields_no_finding(tmp_path):
    body = '{"order":1001,"total":42}'
    a = _ex(LAB + "/api/orders/1001", "SAME", body)
    b = _ex(LAB + "/api/orders/1001", "SAME", body)
    out = _assess(tmp_path).run(LAB, [a, b])
    assert out.findings == []


def test_different_body_yields_no_finding(tmp_path):
    a = _ex(LAB + "/api/orders/1001", "USER_A", '{"order":1001,"owner":"a"}')
    b = _ex(LAB + "/api/orders/1001", "USER_B", '{"order":1001,"owner":"b"}')
    out = _assess(tmp_path).run(LAB, [a, b])
    assert out.findings == []


# ---- C3: redaction at rest ------------------------------------------------
def test_recorded_traffic_is_redacted(tmp_path):
    svc = _assess(tmp_path)
    a = _ex(LAB + "/api/orders/1001", "SUPERSECRETVALUE", '{"id":1001}')
    out = svc.run(LAB, [a])
    tid = out.recorded[0]["tid"]
    rec = svc.recorder.get(tid)
    assert rec is not None
    blob = str(rec.to_dict())
    assert "SUPERSECRETVALUE" not in blob  # credential value never stored verbatim


# ---- evidence binding persisted ------------------------------------------
def test_evidence_binding_is_persisted(tmp_path):
    svc = _assess(tmp_path)
    body = '{"order":7,"total":9}'
    a = _ex(LAB + "/api/orders/7", "USER_A", body)
    b = _ex(LAB + "/api/orders/7", "USER_B", body)
    out = svc.run(LAB, [a, b])
    fid = out.findings[0]["finding_id"]
    bound = svc.binder.get(fid)
    assert bound.evidence_version >= 1
    assert len(bound.refs) == 2


# ---- convenience wrapper --------------------------------------------------
def test_run_assessment_wrapper_with_temp_roots(tmp_path):
    a = _ex(LAB + "/api/orders/1", "A", '{"id":1}')
    out = run_assessment(
        LAB, [a],
        traffic_root=tmp_path / "t", graph_root=tmp_path / "g",
        binding_root=tmp_path / "b", coverage_root=tmp_path / "c",
    )
    assert out.refused is False
    assert len(out.recorded) == 1
