"""Verify dashboard projections with isolated storage and actual passive jobs."""

import hashlib
import json
import os
import sqlite3

import pytest
from fastapi.testclient import TestClient

from src.pilot.passive import correlate
from src.pilot.passive_jobs import Store
from src.web import dashboard, jobs
from src.web.app import create_app
from tests.conftest_auth import ANALYST_TOKEN, TOKEN_MAP_JSON, VIEWER_TOKEN, auth_header


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    queue = Store(tmp_path / "assessments.sqlite3")
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "assessments.sqlite3"))
    monkeypatch.setattr(dashboard, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(jobs, "recover_train_state", lambda: None)
    with TestClient(create_app()) as client:
        yield client, queue, tmp_path


def test_shell_and_dashboard_auth_boundaries(workspace):
    client, _, _ = workspace
    html = client.get("/").text
    for view in ("overview", "issues", "repositories", "passive", "reports", "settings", "documentation",
                 "readiness", "dataset", "train", "model", "experiments", "evaluate", "detect", "pilot"):
        assert f'data-view="{view}"' in html and f'id="view-{view}"' in html
    for asset in ("dashboard.js", "dashboard.css", "console.js"):
        assert client.get(f"/static/{asset}").status_code == 200
    schema = client.get("/openapi.json").json()["paths"]
    assert "/api/passive/jobs/{job_id}/report" in schema
    assert "/api/dashboard/model" in schema
    assert client.get("/api/dashboard/assessments").status_code == 401
    assert client.get("/api/dashboard/model").status_code == 401
    assert client.get("/api/dashboard/assessments", headers=auth_header(VIEWER_TOKEN)).status_code == 403
    assert client.get("/api/dashboard/model", headers=auth_header(VIEWER_TOKEN)).status_code == 200
    response = client.get("/api/dashboard/assessments", headers=auth_header(ANALYST_TOKEN))
    assert "no-store" in response.headers["cache-control"]
    data = response.json()
    assert data["scans"] == {"total": 0, "published": 0, "completed_30d": 0}
    assert not data["activity"] and not data["issues"] and not data["reports"]
    assert all(not counts for counts in data["charts"].values())


def test_readiness_get_does_not_write_reports(workspace, monkeypatch):
    from src.training import readiness

    client, _, path = workspace
    monkeypatch.setattr(readiness, "REPORTS_DIR", path)
    response = client.get("/api/status", headers=auth_header(VIEWER_TOKEN))
    assert response.status_code == 200 and "decision" in response.json()["readiness"]
    assert not list(path.glob("training_readiness.*"))


def test_repository_upload_keeps_auth_and_uses_published_evidence(workspace):
    client, queue, _ = workspace
    path = "/api/passive/jobs/zap"
    capture = {"alerts": [{"url": "https://example.test/", "method": "GET",
                          "alert": "Recorded observation", "risk": "High", "confidence": "False Positive", "cweid": "79"}]}
    params = {"repository": "team/service", "revision": "main"}
    assert client.post(path, params=params, json=capture, headers=auth_header(ANALYST_TOKEN)).status_code == 403
    assert client.post(path, params={"repository": "team/service"}, json=capture, headers=auth_header()).status_code == 422
    created = client.post(path, params=params, json=capture, headers=auth_header())
    assert created.status_code == 202
    job_url = f"{path.rsplit('/', 1)[0]}/{created.json()['job_id']}"
    assert queue.work_once(correlate)
    snapshot = client.get("/api/dashboard/assessments", headers=auth_header()).json()
    assert snapshot["scans"] == {"total": 1, "published": 1, "completed_30d": 1}
    assert snapshot["charts"] == {"type": {"Cross-Site Scripting": 1}, "severity": {"High": 1},
                                 "language": {"Unknown": 1}}
    assert snapshot["findings"] == {"total": 1, "awaiting_review": 1, "suspected_false_positive": 1,
                                    "reviewed": 0, "confirmed_false_positive": 0}
    assert snapshot["repositories"] == [{"name": "team/service", "severity": {"High": 1}, "total": 1}]
    assert snapshot["issues"][0]["risk"] == 7
    assert snapshot["issues"][0]["repository"] == "team/service"
    assert snapshot["activity"][0]["findings"] == 1
    assert snapshot["reports"][0]["repository"] == "team/service"
    for fmt in ("json", "html", "md"):
        report = client.get(f"{job_url}/report", params={"fmt": fmt}, headers=auth_header())
        assert report.status_code == 200
        assert "attachment" in report.headers["content-disposition"]
        assert "operator_supplied" in report.text


def test_old_reports_and_missing_provenance(workspace):
    client, queue, _ = workspace
    queue.submit({}, "test")
    assert queue.work_once(lambda _: {
        "source_binding": {"repository": "team/core"},
        "static": [{"id": "known", "path": "src/index.py", "start_line": 14, "severity": "critical", "cwe": 89}],
        "findings": [{"title": "Source observation", "observation_id": "known", "status": "needs_validation"},
                     {"title": "Unknown observation", "status": "confirmed"}],
        "predictions": [{"status": "scored", "snippet_id": "sample"}],
        "model": {"model_version": "recorded-test-model"},
    })
    for _ in range(25):
        queue.submit({}, "test")
        assert queue.work_once(lambda _: {"findings": []})
    result = client.get("/api/dashboard/assessments", headers=auth_header()).json()
    assert result["scans"]["total"] == 26 and result["reports_included"] == 25
    assert result["findings"]["total"] == 0
    assert len(result["activity"]) == 10 and len(result["reports"]) == 25
    queue.submit({}, "test")
    assert queue.work_once(lambda _: {
        "source_binding": {"repository": "team/core"},
        "static": [{"id": "known", "path": "src/index.py", "start_line": 14, "severity": "critical", "cwe": 89}],
        "findings": [{"title": "Source observation", "observation_id": "known", "status": "needs_validation"},
                     {"title": "Unknown observation", "status": "confirmed"}],
        "predictions": [{"status": "scored", "snippet_id": "sample"}],
        "model": {"model_version": "recorded-test-model"},
    })
    result = client.get("/api/dashboard/assessments", headers=auth_header()).json()
    assert result["charts"]["language"] == {"Python": 1, "Unknown": 1}
    assert result["issues"][0]["line"] == 14
    assert result["issues"][1]["status"] == "needs_validation"
    assert result["latest_analysis"]["version"] == "recorded-test-model"


def test_model_protocols_are_separate_and_calibration_binding_is_checked(workspace):
    client, _, reports = workspace
    (reports / "codebert_v22").mkdir()

    def write(path, data):
        raw = json.dumps(data).encode()
        (reports / path).write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    binding = {"model_version": "codebert-v2.2", "checkpoint_sha256": "a" * 64}
    calibration = {"binding": binding, "raw": {"operating_points": {"f1": {"precision": 0.72}}}}
    digest = write("codebert_v22/calibration.json", calibration)
    write("codebert_v22/model_registry.json", {"binding": binding, "calibration_file_sha256": digest,
                                            "independent_evaluation": "BLOCKED"})
    write("training_summary.json", {"job_id": "train-test", "best_epoch": 2, "history": [
        {"kind": "epoch", "epoch": 2, "validation": {"precision": 0.8, "false_positive": 1, "true_negative": 9}}]})
    write("evaluation_results.json", {"classification_threshold": {"model_version": "old"},
                                     "protocols": {"in_domain": {"codebert_finetuned": {"precision": 0.7}}}})

    def get():
        return client.get("/api/dashboard/model", headers=auth_header(VIEWER_TOKEN)).json()

    results = get()["results"]
    assert results["validation"]["metrics"] == {"precision": 0.8, "false_positive_rate": 0.1}
    assert results["held_out"]["version"] == "old"
    assert results["calibration"]["metrics"] == {"precision": 0.72}
    assert not results["independent"]["metrics"]
    calibration["raw"]["operating_points"]["f1"]["precision"] = 0.95
    write("codebert_v22/calibration.json", calibration)
    assert not get()["results"]["calibration"]["metrics"]


def test_finding_index_resolves_exact_published_record_and_bad_report_is_counted(workspace):
    client, queue, _ = workspace
    skipped = queue.submit({}, "test")["job_id"]
    assert queue.work_once(lambda _: {})
    job = queue.submit({}, "test")["job_id"]
    assert queue.work_once(lambda _: {
        "source_binding": {"repository": "team/core"}, "predictions": None, "alerts": None,
        "static": [
            {"id": "p", "path": "src/main.py", "severity": "medium", "start_line": 2},
            {"id": "j", "path": "src/main.js", "severity": "high", "start_line": 3},
        ],
        "findings": [
            {"title": "Same title", "observation_id": "p", "rationale": "First"},
            None,
            {"title": "Same title", "observation_id": "j", "rationale": "Second"},
        ],
    })
    with sqlite3.connect(queue.path) as con:
        con.execute("UPDATE jobs SET result_json = ? WHERE job_id = ?", ("not-json", skipped))
    summary = client.get("/api/dashboard/assessments", headers=auth_header()).json()
    assert summary["reports_unavailable"] == 1
    assert summary["reports_included"] == 1 and summary["scans"]["published"] == 2
    assert summary["charts"]["language"] == {"JavaScript": 1, "Python": 1}
    report = client.get(f"/api/passive/jobs/{job}", headers=auth_header()).json()["result"]
    assert [(row["language"], report["findings"][row["finding_index"]]["rationale"])
            for row in summary["issues"]] == [("JavaScript", "Second"), ("Python", "First")]


@pytest.mark.skipif(os.environ.get("WEBSEC_DASHBOARD_REAL_MODEL") != "1", reason="Requires pinned V2.2 artifacts and Linux Torch")
def test_dashboard_links_to_real_v22_inference(monkeypatch):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_CODEBERT_V22_RESEARCH", "1")
    client = TestClient(create_app())
    route = "/api/research/codebert-v22/predict"
    body = {"source_code": "def add(a, b):\n    return a + b\n", "language": "python",
            "source_file": "sample.py", "device": "cpu"}
    assert client.post(route, json=body).status_code == 401
    assert client.post(route, json=body, headers=auth_header(ANALYST_TOKEN)).status_code == 403
    assert client.get("/api/dashboard/model", headers=auth_header(VIEWER_TOKEN)).json()["registry"]["research_page"] is False
    registry = client.get("/api/dashboard/model", headers=auth_header()).json()["registry"]
    assert registry["research_page"] is True and registry["production_eligible"] is False
    response = client.post(route, json=body, headers=auth_header())
    assert response.status_code == 200, response.text
    result = response.json()
    assert registry["checkpoint_sha256"] == result["checkpoint_sha256"]
    assert result["checkpoint_sha256"] == "5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22"
    assert result["advisory_only"] is True and result["confirmed_vulnerability"] is False
    assert result["context_strategy"] == "sliding_max" and len(result["window_scores"]) == result["window_count"] == 1
