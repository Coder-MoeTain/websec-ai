import sys

import pytest

from src.config import load_config
from src.training import evaluate
from src.training.lineage import training_config_sha256
from src.training import train
from src.web.services import _train_config_view


@pytest.mark.parametrize(("args", "expected"), [([], 3), (["--epochs", "6"], 6)])
def test_training_cli_uses_per_run_epoch_limit(monkeypatch, args, expected):
    base_config = {"training": {"epochs": 3, "batch_size": 4}}
    monkeypatch.setattr(sys, "argv", ["train", *args, "--max-steps", "2"])
    monkeypatch.setattr(train, "_runtime_config", lambda: base_config)

    def fake_train(config, **options):
        assert config["training"] == {"epochs": expected, "batch_size": 4}
        assert config.get("training_epochs_override") == (expected if args else None)
        assert options["max_steps"] == 2
        return {"best_validation_macro_f1": None, "device": {"device": "cpu"}}

    monkeypatch.setattr(train, "train", fake_train)
    train.main()
    assert base_config["training"]["epochs"] == 3


@pytest.mark.parametrize(("args", "expected"), [([], 10), (["--epochs", "6"], 6)])
def test_project_default_controls_new_cli_runs_and_dashboard(monkeypatch, args, expected):
    verification_config = evaluate._runtime_config()
    before = training_config_sha256(verification_config)
    monkeypatch.setattr(sys, "argv", ["train", *args])

    def fake_train(config, **options):
        assert config["training"]["epochs"] == expected
        assert config["training_epochs_override"] == expected
        assert options["max_steps"] is None
        return {"best_validation_macro_f1": None, "device": {"device": "cpu"}}

    monkeypatch.setattr(train, "train", fake_train)
    train.main()
    assert _train_config_view(load_config())["epochs"] == 10
    assert evaluate._runtime_config()["training"]["epochs"] == 3
    assert training_config_sha256(evaluate._runtime_config()) == before


@pytest.mark.parametrize("value", ["0", "-1", "1.5"])
def test_training_cli_rejects_invalid_epochs_before_loading_config(monkeypatch, value):
    monkeypatch.setattr(sys, "argv", ["train", "--epochs", value])
    monkeypatch.setattr(train, "_runtime_config", lambda: pytest.fail("Invalid CLI reached config loading"))
    with pytest.raises(SystemExit) as exc:
        train.main()
    assert exc.value.code == 2
