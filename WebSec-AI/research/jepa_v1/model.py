"""Tiny JEPA-style predictor (PyTorch, optional).

The model maps a 16-d exchange feature vector to four advisory scores:
``surprise``, ``uncertainty``, ``p_no_change``, ``p_refused`` -- all in [0, 1].
Without PyTorch, or without a trained checkpoint, scoring returns neutral zeros
labelled ``untrained``/``unavailable``. The model never makes a decision.

Checkpoints are saved/loaded as PyTorch state dicts with ``weights_only=True``
on load, so loading a checkpoint cannot execute arbitrary code.
"""

from __future__ import annotations

from typing import Any

_FEATURE_LEN = 16
_SCORE_KEYS = ("surprise", "uncertainty", "p_no_change", "p_refused")

try:  # pragma: no cover - import guard
    import torch
    from torch import nn

    MODEL_AVAILABLE = True
except Exception:  # pragma: no cover
    torch = None  # type: ignore
    nn = None  # type: ignore
    MODEL_AVAILABLE = False


def neutral_score(status: str = "untrained") -> dict[str, Any]:
    out: dict[str, Any] = {k: 0.0 for k in _SCORE_KEYS}
    out["status"] = status
    out["trained"] = False
    return out


if MODEL_AVAILABLE:

    class _Net(nn.Module):  # type: ignore[misc]
        def __init__(self, hidden: int = 32) -> None:
            super().__init__()
            self.encoder = nn.Sequential(
                nn.Linear(_FEATURE_LEN, hidden),
                nn.ReLU(),
                nn.Linear(hidden, hidden),
                nn.ReLU(),
            )
            self.head = nn.Linear(hidden, len(_SCORE_KEYS))

        def forward(self, x):  # noqa: ANN001
            return torch.sigmoid(self.head(self.encoder(x)))

    class WorldModel:
        def __init__(self, *, hidden: int = 32) -> None:
            self._net = _Net(hidden=hidden)
            self._net.eval()
            self._trained = False

        @property
        def trained(self) -> bool:
            return self._trained

        def mark_trained(self) -> None:
            self._trained = True

        def score(self, features: list[float]) -> dict[str, Any]:
            if not self._trained:
                return neutral_score("untrained")
            if len(features) != _FEATURE_LEN:
                return neutral_score("bad_features")
            with torch.no_grad():
                x = torch.tensor([features], dtype=torch.float32)
                y = self._net(x)[0].tolist()
            out = {k: float(round(v, 6)) for k, v in zip(_SCORE_KEYS, y)}
            out["status"] = "scored"
            out["trained"] = True
            return out

        def save(self, path: str) -> None:
            torch.save(self._net.state_dict(), path)

        def load(self, path: str) -> None:
            state = torch.load(path, map_location="cpu", weights_only=True)
            self._net.load_state_dict(state)
            self._net.eval()
            self._trained = True

else:

    class WorldModel:  # type: ignore[no-redef]
        """Fallback when PyTorch is unavailable: always neutral/unavailable."""

        trained = False

        def __init__(self, *, hidden: int = 32) -> None:  # noqa: D401
            self._trained = False

        def mark_trained(self) -> None:
            self._trained = False  # cannot train without torch

        def score(self, features: list[float]) -> dict[str, Any]:
            return neutral_score("unavailable")

        def save(self, path: str) -> None:
            raise RuntimeError("PyTorch unavailable: cannot save a world model")

        def load(self, path: str) -> None:
            raise RuntimeError("PyTorch unavailable: cannot load a world model")
