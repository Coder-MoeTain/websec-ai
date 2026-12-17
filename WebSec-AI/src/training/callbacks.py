"""Checkpoint selection callbacks. Selection uses validation scores only."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class EarlyStopping:
    def __init__(self, patience: int) -> None:
        if patience < 1:
            raise ValueError("patience must be at least 1")
        self.patience = patience
        self.best: float | None = None
        self.bad_epochs = 0
        self.should_stop = False

    def update(self, validation_macro_f1: float) -> bool:
        if self.best is None or validation_macro_f1 > self.best:
            self.best = validation_macro_f1
            self.bad_epochs = 0
        else:
            self.bad_epochs += 1
            self.should_stop = self.bad_epochs >= self.patience
        return self.should_stop


def save_checkpoint(model: Any, path: Any, metadata: dict[str, Any]) -> None:
    import torch

    path.parent.mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.state_dict(), "metadata": metadata}, path)


def load_checkpoint(model: Any, path: Any) -> dict[str, Any]:
    import torch

    from src.training.checkpoint_load import CheckpointRejected, cached_sha256, is_trusted_checkpoint

    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(file_path)
    cached_sha256(file_path)
    if not is_trusted_checkpoint(file_path):
        raise CheckpointRejected(["Checkpoint is outside trusted local model directories."], code="untrusted")
    payload = torch.load(file_path, map_location="cpu", weights_only=False)
    model.load_state_dict(payload["state_dict"])
    return payload["metadata"]
