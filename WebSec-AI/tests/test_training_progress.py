"""Training progress and evaluation metric unit tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.training.metrics import binary_metrics, probability_curves
from src.training.progress import (
    append_event,
    append_history,
    clear_run_artifacts,
    compute_progress,
    empty_progress,
    estimate_remaining,
    new_job_id,
    read_events,
    read_history,
    read_progress,
    write_progress,
)
from src.training import progress as progress_mod


@pytest.fixture()
def progress_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(progress_mod, "WEB_DIR", tmp_path)
    monkeypatch.setattr(progress_mod, "PROGRESS_PATH", tmp_path / "train_progress.json")
    monkeypatch.setattr(progress_mod, "HISTORY_PATH", tmp_path / "train_history.jsonl")
    monkeypatch.setattr(progress_mod, "EVENTS_PATH", tmp_path / "train_events.jsonl")
    monkeypatch.setattr(progress_mod, "EXPERIMENTS_DIR", tmp_path / "experiments")
    return tmp_path


def test_compute_progress_smoke_and_full():
    overall, epoch = compute_progress(optimizer_step=5, total_optimizer_steps=20, batch=10, total_batches=40)
    assert overall == 25.0
    assert epoch == 25.0
    overall, _ = compute_progress(optimizer_step=2, total_optimizer_steps=2, batch=None, total_batches=None)
    assert overall == 100.0
    overall, epoch = compute_progress(optimizer_step=0, total_optimizer_steps=None, batch=None, total_batches=None)
    assert overall is None
    assert epoch is None


def test_eta():
    assert estimate_remaining(100, 25) == 300.0
    assert estimate_remaining(10, 0) is None
    assert estimate_remaining(10, 100) == 0.0


def test_progress_persistence(progress_dir: Path):
    job = new_job_id()
    clear_run_artifacts()
    payload = empty_progress(job, status="training", phase="training", optimizer_step=3, total_optimizer_steps=10)
    write_progress(payload)
    append_history({"kind": "step", "job_id": job, "optimizer_step": 3, "train_loss": 0.5})
    append_event(job, "epoch_started", epoch=1)
    loaded = read_progress()
    assert loaded["job_id"] == job
    assert loaded["optimizer_step"] == 3
    assert len(read_history()) == 1
    events = read_events()
    assert events["total"] == 1
    assert events["events"][0]["event"] == "epoch_started"


def test_atomic_write_retries_windows_access_denied(progress_dir: Path, monkeypatch: pytest.MonkeyPatch):
    """WinError 5 on os.replace must not abort progress persistence."""
    destination = progress_dir / "train_progress.json"
    destination.write_text('{"status":"old"}\n', encoding="utf-8")
    calls = {"n": 0}
    real_replace = progress_mod.os.replace

    def flaky_replace(src, dst):
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError(5, "Access is denied")
        return real_replace(src, dst)

    monkeypatch.setattr(progress_mod.os, "replace", flaky_replace)
    monkeypatch.setattr(progress_mod.time, "sleep", lambda _s: None)
    progress_mod._atomic_write_json(destination, {"status": "ok", "job_id": "retry"})
    assert json.loads(destination.read_text(encoding="utf-8"))["status"] == "ok"
    assert calls["n"] == 3


def test_atomic_write_falls_back_when_replace_stays_locked(progress_dir: Path, monkeypatch: pytest.MonkeyPatch):
    destination = progress_dir / "locked.json"
    destination.write_text('{"status":"old"}\n', encoding="utf-8")

    def always_locked(_src, _dst):
        raise OSError(13, "Access is denied")

    monkeypatch.setattr(progress_mod.os, "replace", always_locked)
    monkeypatch.setattr(progress_mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(progress_mod, "_REPLACE_ATTEMPTS", 3)
    progress_mod._atomic_write_json(destination, {"status": "fallback"})
    assert json.loads(destination.read_text(encoding="utf-8"))["status"] == "fallback"


def test_binary_metrics_extensions():
    metrics = binary_metrics([0, 0, 1, 1], [0, 1, 1, 1])
    assert metrics["samples"] == 4
    assert metrics["specificity"] is not None
    assert metrics["balanced_accuracy"] is not None
    assert metrics["mcc"] is not None


def test_probability_curves_single_class_unavailable():
    curves = probability_curves([1, 1, 1], [0.2, 0.8, 0.6])
    assert curves["status"] == "unavailable"
    assert curves["roc_auc"] is None


def test_probability_curves_computed():
    curves = probability_curves([0, 0, 1, 1], [0.1, 0.4, 0.6, 0.9])
    assert curves["status"] == "computed"
    assert curves["roc_auc"] is not None
    assert curves["average_precision"] is not None
    assert curves["roc_curve"]["fpr"]
    assert curves["pr_curve"]["precision"]


def test_misaligned_probabilities_unavailable():
    curves = probability_curves([0, 1], [0.1])
    assert curves["status"] == "unavailable"


def test_binary_metrics_empty():
    assert binary_metrics([], [])["samples"] == 0


def test_gradient_accumulation_step_math():
    # 248 batches, accum=2 => 124 full windows + possible final incomplete window.
    batches = 248
    accum = 2
    full = batches // accum
    rem = 1 if batches % accum else 0
    assert full + rem == 124
    overall, epoch = compute_progress(optimizer_step=62, total_optimizer_steps=124, batch=124, total_batches=248)
    assert overall == 50.0
    assert epoch == 50.0


def test_smoke_run_caps_total_steps():
    overall, _ = compute_progress(optimizer_step=2, total_optimizer_steps=2, batch=5, total_batches=248)
    assert overall == 100.0
