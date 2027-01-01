import sys

import pytest

from src.config import load_config
from src.training import evaluate
from src.training.lineage import training_config_sha256
from src.training import train
from src.web.services import _train_config_view


@pytest.mark.parametrize("epochs", [None, 6])
def test_per_run_epoch_limit(epochs):
    base = {"training": {"epochs": 3, "batch_size": 4}}
    config = train._with_epoch_limit(base, epochs)
    assert config["training"] == {"epochs": epochs or 3, "batch_size": 4}
    assert config.get("training_epochs_override") == epochs
    assert base["training"]["epochs"] == 3


@pytest.mark.parametrize("epochs, expected", [(None, 10), (6, 6)])
def test_project_default_controls_run_config_and_dashboard(epochs, expected):
    verification_config = evaluate._runtime_config()
    before = training_config_sha256(verification_config)
    config = train._with_epoch_limit(train._runtime_config(), epochs)
    assert config["training"]["epochs"] == expected
    assert config["training_epochs_override"] == expected
    assert _train_config_view(load_config())["epochs"] == 10
    assert evaluate._runtime_config()["training"]["epochs"] == 3
    assert training_config_sha256(evaluate._runtime_config()) == before


def test_retired_cli_cannot_launch_training(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["train"])
    monkeypatch.setattr(train, "train", lambda *a, **kw: pytest.fail("trainer launched"))
    with pytest.raises(SystemExit, match="codebert_removed"):
        train.main()


@pytest.mark.parametrize("value", ["0", "-1", "1.5"])
def test_training_cli_rejects_invalid_epochs_before_loading_config(monkeypatch, value):
    monkeypatch.setattr(sys, "argv", ["train", "--epochs", value])
    monkeypatch.setattr(train, "_runtime_config", lambda: pytest.fail("Invalid CLI reached config loading"))
    with pytest.raises(SystemExit) as exc:
        train.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("epochs", [None, 6])
def test_dashboard_command_preserves_step_and_epoch_options(monkeypatch, epochs):
    from types import SimpleNamespace
    from src.web import jobs

    monkeypatch.setitem(sys.modules, "torch", SimpleNamespace())
    command, workers = jobs._qwen_sft_command(
        config=jobs.DEFAULT_QWEN_SFT_CONFIG, job_id="test", max_steps=2,
        device="cpu", epochs=epochs,
    )
    assert workers == 1
    assert command[command.index("--max-steps") + 1] == "2"
    if epochs is None:
        assert "--epochs" not in command
    else:
        assert command[command.index("--epochs") + 1] == str(epochs)
