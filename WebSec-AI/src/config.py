"""Load YAML configuration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from src.paths import CONFIG_DIR, ROOT


def load_config(path: Path | None = None) -> dict[str, Any]:
    config_path = path or (CONFIG_DIR / "default.yaml")
    if not config_path.is_absolute():
        config_path = ROOT / config_path
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    with config_path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Configuration root must be a mapping: {config_path}")
    return data


def default_training_epochs(config: dict[str, Any]) -> int | None:
    """Read the launch default without changing the historical training recipe."""
    settings = config.get("training_defaults", {})
    if not isinstance(settings, dict):
        raise ValueError("training_defaults must be a mapping.")
    if "epochs" not in settings:
        return None
    epochs = settings["epochs"]
    if type(epochs) is not int or epochs < 1:
        raise ValueError("training_defaults.epochs must be a positive whole number.")
    return epochs
