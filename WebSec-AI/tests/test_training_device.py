import pytest

from src import device
from src.training import train
from src.web import jobs


@pytest.mark.parametrize(("requested", "actual"), [("auto", "cpu"), ("cuda", "cuda"), ("cpu", "cpu")])
def test_training_device_selection_keeps_available_devices(monkeypatch, requested, actual):
    observed = {"requested": requested, "device": actual}
    monkeypatch.setattr(device, "detect_device", lambda _: observed)
    assert device.select_training_device(requested) == observed


def test_web_rejects_unavailable_cuda_without_starting_or_resetting_a_job(monkeypatch):
    monkeypatch.setattr(device, "detect_device", lambda _: {
        "requested": "cuda", "device": "cpu", "hint": "Installed PyTorch is CPU-only.",
    })
    monkeypatch.setattr(jobs, "recover_train_state", lambda: pytest.fail("Rejected CUDA reached job handling"))
    result = jobs.start_train(confirm=True, device="cuda")
    assert result["ok"] is False
    assert result["error"] == "device_unavailable"
    assert "GPU console profile" in result["message"]


def test_trainer_fails_before_model_work_when_cuda_is_unavailable(monkeypatch):
    monkeypatch.setattr(device, "detect_device", lambda _: {
        "requested": "cuda", "device": "cpu", "reason": "No CUDA device is visible.",
    })
    monkeypatch.setattr(train, "ensure_dirs", lambda: None)
    monkeypatch.setattr(train, "append_event", lambda *a, **k: None)
    monkeypatch.setattr(train, "archive_experiment", lambda *a, **k: None)
    monkeypatch.setattr(train, "_train_body", lambda **_: pytest.fail("Unavailable CUDA reached the training body"))
    progress = []
    monkeypatch.setattr(train, "write_progress", lambda value: progress.append(dict(value)))
    config = {"training": {"epochs": 6, "batch_size": 8, "max_sequence_length": 256}}
    with pytest.raises(RuntimeError, match="requires CUDA"):
        train.train(config, device_preference="cuda")
    assert progress[-1]["status"] == "failed"
    assert "No CUDA device is visible" in progress[-1]["message"]
