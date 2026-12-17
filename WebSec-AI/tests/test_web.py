"""Research console API tests. Training is never started by importing the app."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.web.app import create_app
from src.web import jobs
from tests.conftest_auth import ADMIN_TOKEN, TOKEN_MAP_JSON, auth_header


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    monkeypatch.setattr(jobs, "_train_process", None)
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def test_index_renders(client: TestClient):
    response = client.get("/")
    assert response.status_code == 200
    assert "WebSec-AI" in response.text
    assert "Research console" in response.text
    assert 'id="theme-toggle"' in response.text
    assert 'data-view="overview"' in response.text
    assert "nav-icon" in response.text
    assert "/static/theme-init.js" in response.text
    assert "localStorage.getItem" not in response.text


def test_status_endpoint(client: TestClient):
    response = client.get("/api/status", headers=auth_header())
    assert response.status_code == 200
    payload = response.json()
    assert "readiness" in payload
    assert "checkpoints" in payload
    assert "train_config" in payload


def test_pilot_status_does_not_start_a_scan(client: TestClient):
    response = client.get("/api/pilot/status", headers=auth_header())
    assert response.status_code == 200
    payload = response.json()
    assert payload["tools"]["zap"]["active_scan"] == "not_run"
    assert payload["status"] in {"not_run", "recorded"}


def test_model_detail_reads_the_completed_finetune(client: TestClient):
    from src.training.lineage import resolve_detection_threshold

    response = client.get("/api/model", headers=auth_header())
    assert response.status_code == 200
    payload = response.json()
    assert payload["present"] is True
    binding = resolve_detection_threshold(checkpoint_sha256=None)
    assert binding["accepted"] is True, binding["errors"]
    assert payload["threshold"]["threshold"] == binding["threshold"]
    assert payload["threshold"]["current_checkpoint_sha256"] == binding["checkpoint_sha256"]
    assert payload["run"]["best_epoch"] == 2
    assert any(row["selected"] for row in payload["epochs"])
    assert "E:\\" not in response.text
    assert "does not confirm a vulnerability" in response.text


def test_dataset_summary_endpoint(client: TestClient):
    response = client.get("/api/dataset/summary", headers=auth_header())
    assert response.status_code == 200
    payload = response.json()
    assert "language_cwe_matrix" in payload
    assert "source_split_matrix" in payload


def test_train_start_requires_confirm(client: TestClient):
    response = client.post("/api/train/start", json={"confirm": False}, headers=auth_header())
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert detail["error"] == "confirm_required"


@pytest.mark.parametrize("epochs", [0, -2, 1.5, True, "4"])
def test_train_start_rejects_non_positive_or_non_integer_epochs(client, epochs, monkeypatch):
    monkeypatch.setattr(jobs, "start_train", lambda **_: pytest.fail("Invalid epochs reached launcher"))
    response = client.post("/api/train/start", json={"confirm": True, "epochs": epochs}, headers=auth_header())
    assert response.status_code == 422


@pytest.mark.parametrize("epoch_override", [{}, {"epochs": 4}])
def test_train_start_passes_epoch_override_to_child(client, monkeypatch, epoch_override):
    monkeypatch.setattr("src.web.api.status_payload", lambda: {"readiness": {}})
    monkeypatch.setattr(jobs, "recover_train_state", lambda: None)
    monkeypatch.setattr(jobs.train_progress, "clear_run_artifacts", lambda: None)
    monkeypatch.setattr(jobs.train_progress, "write_progress", lambda _: None)
    monkeypatch.setattr(jobs.train_progress, "append_event", lambda *_, **__: None)
    commands = []

    def record_command(command, **_):
        commands.append(command)
        raise OSError("test prevented process launch")

    monkeypatch.setattr(jobs.subprocess, "Popen", record_command)
    response = client.post("/api/train/start", json={"confirm": True, **epoch_override}, headers=auth_header())
    assert response.status_code == 400
    assert response.json()["detail"]["error"] == "spawn_failed"
    command, = commands
    if epoch_override:
        assert command[command.index("--epochs") + 1] == "4"
    else:
        assert "--epochs" not in command


def test_train_start_rejects_when_busy(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    class DummyProc:
        def poll(self):
            return None

    monkeypatch.setattr(jobs, "_train_process", DummyProc())
    response = client.post(
        "/api/train/start",
        json={"confirm": True, "max_steps": 1, "device": "cpu"},
        headers=auth_header(),
    )
    assert response.status_code == 400
    assert response.json()["detail"]["error"] == "busy"


def test_detect_empty_source(client: TestClient):
    response = client.post("/api/detect", json={"source_code": "  ", "language": "python"}, headers=auth_header())
    assert response.status_code == 400


def test_detect_without_checkpoint(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "src.web.api.detect_checkpoint_choice",
        lambda: {"mode": "unavailable", "checkpoint": None, "message": "missing"},
    )
    response = client.post(
        "/api/detect",
        json={"source_code": "x = 1\n", "language": "python"},
        headers=auth_header(),
    )
    assert response.status_code == 409


def test_detect_success_shape(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "src.web.api.detect_checkpoint_choice",
        lambda: {
            "mode": "finetuned",
            "base_dir": "models/base/codebert-base",
            "checkpoint": "models/finetuned/codebert-vuln/best.pt",
            "message": "Using fine-tuned checkpoint best.pt.",
        },
    )
    monkeypatch.setattr("src.web.api.detect_device", lambda _pref: {"device": "cpu", "backend": "cpu"})
    monkeypatch.setattr(
        "src.training.checkpoint_verify.verify_checkpoint",
        lambda *_a, **_k: {"ok": True, "sha256": "abc", "identity": {"sha256": "abc"}},
    )
    def load_pinned(*_args, **kwargs):
        assert kwargs["expected_sha256"] == "abc"
        return object(), object(), "cls"

    monkeypatch.setattr("src.model.inference.load_for_inference", load_pinned)
    monkeypatch.setattr(
        "src.web.api.resolve_detection_threshold",
        lambda **_kwargs: {
            "accepted": True,
            "threshold": 0.35,
            "checkpoint_sha256": "abc",
            "validation_sha256": "val",
            "config_sha256": "cfg",
            "dataset_manifest_sha256": "man",
            "label_mapping": {"0": "secure", "1": "vulnerable"},
        },
    )
    monkeypatch.setattr(
        "src.model.inference.predict_label",
        lambda *_args, **_kwargs: {
            "label": 1,
            "probabilities": [0.2, 0.8],
            "latency_ms": 12.5,
            "truncated": False,
            "decision": "threshold",
            "classification_threshold": 0.35,
        },
    )
    response = client.post(
        "/api/detect",
        json={"source_code": "query = 'select * from users where id=' + user\n", "language": "python"},
        headers=auth_header(),
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["ok"] is True
    assert payload["label"] == 1
    assert payload["label_name"] == "vulnerable"
    assert "probabilities" in payload
    assert payload["classification_threshold"] == 0.35
    assert payload["model_version"] == "codebert-binary-abc"
    assert "limitations" in payload
