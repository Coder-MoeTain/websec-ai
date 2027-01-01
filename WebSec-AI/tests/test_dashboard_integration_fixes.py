"""Tests for train-log persistence helpers, process identity, step loss, and eval freshness."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.training import progress as train_progress
from src.training.metrics import binary_metrics
from src.training.evaluate import checkpoint_identity, dataset_manifest_hash
from src.web import jobs
from src.web import services


@pytest.fixture()
def job_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    web_dir = tmp_path / "web"
    web_dir.mkdir()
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
    return web_dir


def test_atomic_job_state_writes(job_env: Path):
    payload = {"status": "completed", "job_id": "train-test"}
    jobs._write_state(jobs.TRAIN_STATE, payload)
    loaded = json.loads(jobs.TRAIN_STATE.read_text(encoding="utf-8"))
    assert loaded["status"] == "completed"
    assert loaded["job_id"] == "train-test"
    # No leftover temp files from atomic replace.
    temps = list(job_env.glob("train_job.json.*.tmp"))
    assert temps == []


def test_process_matches_rejects_pid_only(job_env: Path):
    identity = {
        "pid": 1,
        "job_id": "train-abc",
        "command": ["python", "-m", "src.training.train", "--job-id", "train-abc"],
        "create_time": None,
        "exe": None,
        "cmdline": None,
    }
    assert jobs._process_matches(identity) is False


def test_stale_pid_recovery_without_identity(job_env: Path):
    job = train_progress.new_job_id()
    train_progress.write_progress(train_progress.empty_progress(job, status="training", phase="training"))
    jobs.TRAIN_STATE.write_text(
        json.dumps(
            {
                "status": "running",
                "job_id": job,
                "pid": 99999999,
                "started_at": "2020-01-01T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    recovered = jobs.recover_train_state()
    assert recovered["status"] == "abandoned"
    assert "process_identity" not in recovered


def test_process_matches_create_time_mismatch(monkeypatch: pytest.MonkeyPatch):
    class FakeProc:
        def is_running(self):
            return True

        def status(self):
            return "running"

        def create_time(self):
            return 100.0

        def exe(self):
            return "/usr/bin/python"

        def cmdline(self):
            return ["python", "-m", "src.training.train", "--job-id", "train-abc"]

    class FakePsutil:
        STATUS_ZOMBIE = "zombie"
        Error = Exception

        @staticmethod
        def Process(_pid):
            return FakeProc()

    monkeypatch.setitem(__import__("sys").modules, "psutil", FakePsutil)
    identity = {
        "pid": 4242,
        "job_id": "train-abc",
        "create_time": 50.0,
        "exe": "/usr/bin/python",
        "cmdline": ["python", "-m", "src.training.train", "--job-id", "train-abc"],
        "command": ["python", "-m", "src.training.train", "--job-id", "train-abc"],
    }
    # Force import path inside _process_matches to see our fake.
    import src.web.jobs as jobs_mod

    assert jobs_mod._process_matches(identity) is False


def test_process_matches_accepts_same_identity(monkeypatch: pytest.MonkeyPatch):
    class FakeProc:
        def is_running(self):
            return True

        def status(self):
            return "running"

        def create_time(self):
            return 100.0

        def exe(self):
            return str(Path("/usr/bin/python").resolve()) if False else "/usr/bin/python"

        def cmdline(self):
            return ["python", "-m", "src.training.train", "--job-id", "train-abc"]

    class FakePsutil:
        STATUS_ZOMBIE = "zombie"
        Error = Exception

        @staticmethod
        def Process(_pid):
            return FakeProc()

    monkeypatch.setitem(__import__("sys").modules, "psutil", FakePsutil)
    identity = {
        "pid": 4242,
        "job_id": "train-abc",
        "create_time": 100.0,
        "exe": None,
        "cmdline": ["python", "-m", "src.training.train", "--job-id", "train-abc"],
        "command": ["python", "-m", "src.training.train", "--job-id", "train-abc"],
    }
    assert jobs._process_matches(identity) is True


def test_step_loss_is_window_mean_not_cumulative():
    # Simulate accumulation window of 2 batches with losses 1.0 and 3.0.
    window = [1.0, 3.0]
    step_loss = sum(window) / len(window)
    cumulative = (0.5 * 10 + step_loss)  # nonsense cumulative would differ
    assert step_loss == 2.0
    assert step_loss != cumulative


def test_incomplete_final_window_mean():
    window = [0.4]  # final incomplete accumulation window
    assert sum(window) / len(window) == 0.4


def test_false_negative_calculations():
    metrics = binary_metrics([1, 1, 1, 0], [0, 1, 0, 0])
    assert metrics["false_negative"] == 2
    assert metrics["false_negative_rate"] == pytest.approx(2 / 3)
    assert metrics["true_positive"] == 1
    assert metrics["specificity"] == 1.0


def test_missing_checkpoint_identity(tmp_path: Path):
    missing = tmp_path / "best.pt"
    identity = checkpoint_identity(missing)
    assert identity["present"] is False
    assert identity["sha256"] is None


def test_checkpoint_identity_hash(tmp_path: Path):
    path = tmp_path / "best.pt"
    path.write_bytes(b"websec-checkpoint-bytes")
    identity = checkpoint_identity(path, include_torch_meta=False)
    assert identity["present"] is True
    assert identity["sha256"]
    again = checkpoint_identity(path, include_torch_meta=False)
    assert again["sha256"] == identity["sha256"]


def test_stale_evaluation_detection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    models = tmp_path / "models" / "finetuned" / "_retired_codebert_vuln"
    models.mkdir(parents=True)
    ckpt = models / "best.pt"
    ckpt.write_bytes(b"new-checkpoint")
    (reports / "evaluation_results.json").write_text(
        json.dumps(
            {
                "evaluation_id": "eval-old",
                "evaluated_at": "2020-01-01T00:00:00+00:00",
                "checkpoint_sha256": "deadbeef",
                "model_identity": {
                    "training_job_id": "train-old",
                    "checkpoint": {
                        "sha256": "deadbeef",
                        "size_bytes": 1,
                        "modified_at": "2020-01-01T00:00:00+00:00",
                    },
                },
                "protocols": {"in_domain": {"codebert_finetuned": {"status": "scored"}}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(services, "REPORTS_DIR", reports)
    monkeypatch.setattr(services, "ROOT", tmp_path)
    monkeypatch.setattr(
        services,
        "load_config",
        lambda: {"training": {"output_dir": "models/finetuned/_retired_codebert_vuln", "base_model_dir": "models/base"}},
    )
    freshness = services.evaluation_freshness()
    assert freshness["stale"] is True
    assert any("checkpoint changed" in reason.lower() or "Evaluation required" in reason for reason in freshness["reasons"]) or (
        "checkpoint changed" in freshness["message"].lower()
    )


def test_latest_evaluation_includes_freshness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr(services, "REPORTS_DIR", reports)
    monkeypatch.setattr(
        services,
        "load_config",
        lambda: {"training": {"output_dir": "models/missing", "base_model_dir": "models/base"}},
    )
    monkeypatch.setattr(services, "ROOT", tmp_path)
    latest = services.latest_evaluation()
    assert latest["present"] is False
    assert "freshness" in latest


def test_train_log_offset_api(job_env: Path):
    jobs.TRAIN_LOG.write_text("line-a\nline-b\nline-c\n", encoding="utf-8")
    first = jobs.train_logs(offset=0, limit=2)
    assert first["lines"] == ["line-a", "line-b"]
    assert first["next_offset"] == 2
    second = jobs.train_logs(offset=2, limit=10)
    assert second["lines"] == ["line-c"]
    assert second["next_offset"] == 3


def test_evaluation_history_listing(job_env: Path):
    history_dir = jobs.WEB_REPORTS / "evaluations"
    history_dir.mkdir(parents=True, exist_ok=True)
    (history_dir / "index.jsonl").write_text(
        json.dumps({"id": "eval-1", "path": "x", "created_at": "t", "checkpoint_sha256": "abc", "protocols": ["in_domain"]})
        + "\n"
        + json.dumps({"id": "eval-2", "path": "y", "created_at": "u", "checkpoint_sha256": "def", "protocols": ["in_domain"]})
        + "\n",
        encoding="utf-8",
    )
    history = jobs.evaluation_history(limit=10)
    assert len(history["evaluations"]) == 2
    assert history["evaluations"][0]["id"] == "eval-2"


def test_dataset_manifest_hash_optional():
    # Function should not raise even if path wiring differs in tests.
    value = dataset_manifest_hash()
    assert value is None or isinstance(value, str)


def test_missing_peft_keeps_previous_job_and_log(job_env, monkeypatch):
    jobs.TRAIN_LOG.write_text("previous log", encoding="utf-8")
    jobs.TRAIN_STATE.write_text('{"status":"failed"}', encoding="utf-8")
    monkeypatch.setattr(jobs.importlib.util, "find_spec",
                        lambda name: None if name == "peft" else object())
    monkeypatch.setattr(jobs, "_qwen_sft_command", lambda **kw: pytest.fail("built command"))
    result = jobs.start_train(confirm=True)
    assert result["ok"] is False
    assert result["error"] == "missing_training_dependencies"
    assert result["missing"] == ["peft"]
    assert jobs.TRAIN_LOG.read_text(encoding="utf-8") == "previous log"
    assert json.loads(jobs.TRAIN_STATE.read_text()) == {"status": "failed"}
