"""API coverage for training progress, history, events, and evaluation retrieval."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.training import progress as train_progress
from src.web import jobs
from src.web.app import create_app
from tests.conftest_auth import TOKEN_MAP_JSON, auth_header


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
    monkeypatch.setattr(train_progress, "WEB_DIR", web_dir)
    monkeypatch.setattr(train_progress, "PROGRESS_PATH", web_dir / "train_progress.json")
    monkeypatch.setattr(train_progress, "HISTORY_PATH", web_dir / "train_history.jsonl")
    monkeypatch.setattr(train_progress, "EVENTS_PATH", web_dir / "train_events.jsonl")
    monkeypatch.setattr(train_progress, "EXPERIMENTS_DIR", web_dir / "experiments")
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def test_train_progress_and_history_endpoints(client: TestClient):
    job = train_progress.new_job_id()
    train_progress.clear_run_artifacts()
    train_progress.write_progress(
        train_progress.empty_progress(
            job,
            status="training",
            phase="training",
            mode="smoke",
            device="cpu",
            epoch=1,
            total_epochs=1,
            optimizer_step=1,
            total_optimizer_steps=2,
            overall_progress=50.0,
            train_loss=0.4,
        )
    )
    train_progress.append_history({"kind": "step", "job_id": job, "optimizer_step": 1, "train_loss": 0.4})
    train_progress.append_event(job, "epoch_started", epoch=1)

    headers = auth_header()
    progress = client.get("/api/train/progress", headers=headers).json()
    assert progress["progress"]["job_id"] == job
    assert progress["progress"]["overall_progress"] == 50.0
    assert "resources" in progress
    assert "checkpoints" in progress

    history = client.get("/api/train/history", headers=headers).json()
    assert len(history["history"]) == 1

    events = client.get("/api/train/events", headers=headers).json()
    assert events["total"] == 1
    assert events["events"][0]["event"] == "epoch_started"

    status = client.get("/api/train/status", headers=headers).json()
    assert "status" in status

    checkpoints = client.get("/api/train/checkpoints", headers=headers).json()
    assert "best" in checkpoints
    assert "last" in checkpoints
    assert "pretrained_dir" in checkpoints


def test_recovery_marks_abandoned(client: TestClient, tmp_path: Path):
    job = train_progress.new_job_id()
    train_progress.write_progress(
        train_progress.empty_progress(job, status="training", phase="training", message="mid-run")
    )
    jobs.TRAIN_STATE.write_text(
        json.dumps({"status": "running", "job_id": job, "pid": 99999999, "started_at": "2020-01-01T00:00:00+00:00"}),
        encoding="utf-8",
    )
    recovered = jobs.recover_train_state()
    assert recovered["status"] == "abandoned"
    snap = train_progress.read_progress()
    assert snap["status"] == "failed"


def test_evaluate_latest_and_history(client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    eval_path = reports / "evaluation_results.json"
    eval_path.write_text(json.dumps({"protocols": {"in_domain": {"status": "scored", "samples": 3}}}), encoding="utf-8")
    monkeypatch.setattr("src.web.services.REPORTS_DIR", reports)
    headers = auth_header()
    latest = client.get("/api/evaluate/latest", headers=headers).json()
    assert latest["present"] is True
    assert "in_domain" in latest["results"]["protocols"]

    history_dir = jobs.WEB_REPORTS / "evaluations"
    history_dir.mkdir(parents=True, exist_ok=True)
    (history_dir / "index.jsonl").write_text(
        json.dumps({"id": "eval-1", "path": "x", "created_at": "t", "protocols": ["in_domain"]}) + "\n",
        encoding="utf-8",
    )
    history = client.get("/api/evaluate/history", headers=headers).json()
    assert len(history["evaluations"]) == 1


def test_experiments_endpoints(client: TestClient):
    job = train_progress.new_job_id()
    train_progress.write_progress(train_progress.empty_progress(job, status="completed", mode="smoke"))
    train_progress.archive_experiment(job, {"status": "completed", "best_validation_macro_f1": 0.5})
    headers = auth_header()
    listing = client.get("/api/experiments", headers=headers).json()
    assert any(row["job_id"] == job for row in listing["experiments"])
    detail = client.get(f"/api/experiments/{job}", headers=headers).json()
    assert detail["job_id"] == job
    missing = client.get("/api/experiments/does-not-exist", headers=headers)
    assert missing.status_code == 404
