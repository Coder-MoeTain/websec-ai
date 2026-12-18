"""Task heads for the shared encoder (legacy binary classifier stack; retired)."""

from __future__ import annotations

from typing import Any


def binary_head(hidden: int, dropout: float) -> Any:
    import torch
    from torch import nn

    return nn.Sequential(nn.Dropout(dropout), nn.Linear(hidden, 2))


def cwe_head(hidden: int, labels: int, dropout: float) -> Any:
    import torch
    from torch import nn

    _ = torch
    return nn.Sequential(nn.Dropout(dropout), nn.Linear(hidden, labels))


def localization_head(hidden: int) -> Any:
    from torch import nn

    return nn.Linear(hidden, 2)


def confidence_head(hidden: int, dropout: float) -> Any:
    from torch import nn

    return nn.Sequential(nn.Dropout(dropout), nn.Linear(hidden, 1))
