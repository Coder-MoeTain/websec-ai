"""End-to-end workflows. Heavy model tests are real and do not overwrite research artifacts."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.device import detect_device
from src.training import progress as train_progress
from src.web import jobs
from src.web.app import create_app
from tests.conftest_auth import ADMIN_TOKEN, TOKEN_MAP_JSON, VIEWER_TOKEN, auth_header


def _isolate_jobs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    web_dir = tmp_path / "jobs"
    web_dir.mkdir()
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    monkeypatch.setattr(jobs, "_train_process", None)


def _isolate_progress(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    web_dir = tmp_path / "progress"
    web_dir.mkdir()
    monkeypatch.setattr(train_progress, "WEB_DIR", web_dir)
    monkeypatch.setattr(train_progress, "PROGRESS_PATH", web_dir / "train_progress.json")
    monkeypatch.setattr(train_progress, "HISTORY_PATH", web_dir / "train_history.jsonl")
    monkeypatch.setattr(train_progress, "EVENTS_PATH", web_dir / "train_events.jsonl")
    monkeypatch.setattr(train_progress, "EXPERIMENTS_DIR", web_dir / "experiments")


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "1000")
    _isolate_jobs(monkeypatch, tmp_path)
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def test_startup_and_shutdown_lifespan(client: TestClient):
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json()["live"] is True


def test_cpu_device_selection_does_not_require_gpu():
    info = detect_device("cpu")
    assert info["device"] == "cpu"


def test_dataset_summary_reads_real_reports(client: TestClient):
    response = client.get("/api/dataset/summary", headers=auth_header())
    assert response.status_code == 200
    payload = response.json()
    assert payload["validated_records"]
    assert "split_counts" in payload


def test_export_json_and_csv(client: TestClient):
    denied = client.get("/api/experiments/export", headers=auth_header(VIEWER_TOKEN))
    assert denied.status_code == 403
    as_json = client.get("/api/experiments/export?fmt=json", headers=auth_header(ADMIN_TOKEN))
    assert as_json.status_code == 200
    assert "experiments" in as_json.json()
    as_csv = client.get("/api/experiments/export?fmt=csv", headers=auth_header(ADMIN_TOKEN))
    assert as_csv.status_code == 200
    assert "job_id" in as_csv.text.splitlines()[0]


def test_job_stop_terminates_a_real_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _isolate_jobs(monkeypatch, tmp_path)
    _isolate_progress(monkeypatch, tmp_path)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        jobs._train_process = proc
        jobs._write_state(
            jobs.TRAIN_STATE,
            {"status": "running", "pid": proc.pid, "job_id": "e2e-stop", "command": [sys.executable, "-c"]},
        )
        result = jobs.stop_train()
        assert result["ok"] is True
        assert proc.wait(timeout=15) is not None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def test_real_checkpoint_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.training import checkpoint_verify

    monkeypatch.setattr(checkpoint_verify, "REPORTS_DIR", tmp_path)
    report = checkpoint_verify.verify_checkpoint()
    assert report["status"] == "ok", report["errors"]
    assert report["ok"] is True
    assert report["sha256"]
    assert report["trust"]["format"] in {"pytorch_pickle_legacy", "safetensors"}


def test_real_detection_uses_bound_threshold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.model.inference import load_for_inference, predict_label
    from src.training.lineage import resolve_detection_threshold
    from src.web.services import detect_checkpoint_choice

    choice = detect_checkpoint_choice()
    assert choice["mode"] == "finetuned"
    binding = resolve_detection_threshold(checkpoint_sha256=choice["checkpoint_sha256"])
    assert binding["accepted"] is True
    model, tokenizer, _pooling = load_for_inference(choice["base_dir"], "cpu", checkpoint=choice["checkpoint"])
    secure = predict_label(model, tokenizer, "def add(a, b):\n    return a + b\n", "cpu", threshold=binding["threshold"])
    vulnerable = predict_label(
        model,
        tokenizer,
        "def lookup(cursor, name):\n    cursor.execute('select * from users where name=' + name)\n",
        "cpu",
        threshold=binding["threshold"],
    )
    assert secure["decision"] == "threshold"
    assert vulnerable["decision"] == "threshold"
    assert secure["classification_threshold"] == vulnerable["classification_threshold"] == binding["threshold"]
    assert secure["label"] in {0, 1}
    assert vulnerable["label"] in {0, 1}
    assert len(secure["probabilities"]) == 2
    (tmp_path / "detection.json").write_text(json.dumps({"secure": secure["label"], "vulnerable": vulnerable["label"]}), encoding="utf-8")


def test_training_smoke_on_tiny_split(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.config import load_config
    from src.training.evaluate import _runtime_config
    from src.training.train import train

    _isolate_progress(monkeypatch, tmp_path)
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr("src.training.train.REPORTS_DIR", reports)
    split = tmp_path / "splits"
    split.mkdir()
    rows = [
        {"sample_id": "s0", "label": 0, "language": "python", "cwe_id": "CWE-000", "source_code": "def add(a, b):\n    return a + b\n"},
        {"sample_id": "s1", "label": 1, "language": "python", "cwe_id": "CWE-89", "source_code": "def q(cur, name):\n    cur.execute('select ' + name)\n"},
    ]
    for name in ("train", "validation"):
        (split / f"{name}.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    config = _runtime_config(load_config())
    config["training"] = dict(config["training"])
    config["training"].update(
        {
            "output_dir": str(tmp_path / "finetuned"),
            "split_dir": str(split),
            "freeze_encoder": True,
            "batch_size": 1,
            "epochs": 1,
            "max_sequence_length": 32,
            "preserve_vulnerable_region": False,
            "drop_region_truncated": False,
        }
    )
    original = Path("models") / "finetuned" / "retired_binary_classifier-vuln" / "best.pt"
    before = original.stat().st_mtime_ns
    summary = train(config=config, max_steps=1, device_preference="cpu", job_id="e2e-smoke")
    assert summary.get("optimizer_steps", 0) >= 1
    assert original.stat().st_mtime_ns == before
    produced = list((tmp_path / "finetuned").rglob("*.pt"))
    assert produced


def test_evaluation_smoke_scores_tiny_protocol(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.config import load_config
    from src.training.evaluate import evaluate

    reports = tmp_path / "reports"
    reports.mkdir()
    from src.training import checkpoint_verify

    monkeypatch.setattr(checkpoint_verify, "REPORTS_DIR", reports)
    production_results = Path("reports") / "evaluation_results.json"
    production_before = production_results.read_bytes()
    monkeypatch.setattr("src.training.evaluate.REPORTS_DIR", reports)
    monkeypatch.setattr(
        "src.training.cross_language_lolo.plan_lolo_experiments",
        lambda **_kwargs: {
            "status": "planned",
            "disclaimer": "Smoke isolation. Research LOLO splits were not rewritten.",
            "experiments": {},
            "auto_train": False,
        },
    )
    rows = [
        {"sample_id": "e0", "label": 0, "language": "python", "cwe_id": "CWE-000", "source_code": "def add(a, b):\n    return a + b\n", "synthetic": False},
        {"sample_id": "e1", "label": 1, "language": "python", "cwe_id": "CWE-89", "source_code": "def q(cur, name):\n    cur.execute('select ' + name)\n", "synthetic": False},
    ]

    def _read(name: str):
        if name in {"train", "test"}:
            return rows
        raise FileNotFoundError(name)

    monkeypatch.setattr("src.training.evaluate._read", _read)
    monkeypatch.setattr("src.training.evaluate._read_optional", lambda _name: [])
    import copy

    config = copy.deepcopy(load_config())
    config.setdefault("splits", {})["min_score_records"] = 1
    results = evaluate(config=config, device_preference="cpu", protocols_filter=["in_domain"], threshold=0.35, skip_windows=True)
    finetuned = results["protocols"]["in_domain"]["codebert_finetuned"]
    assert finetuned["status"] == "scored"
    assert finetuned["classification_threshold"] == 0.35
    head = results["protocols"]["in_domain"]["codebert_trained_head"]
    assert head["status"] == "not_run"
    assert "configuration hash" in head["reason"]
    assert results["protocol_roles"]["in_domain"] == "in_domain_held_out_test"
    assert (reports / "evaluation_results.json").is_file()
    assert production_results.read_bytes() == production_before
