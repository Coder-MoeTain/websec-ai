"""Optimizer-step accounting for gradient accumulation.

The last window of an epoch often contains fewer microbatches than
``gradient_accumulation_steps``. That window still applies its update, and the
gradients are divided by the number of microbatches that were actually
accumulated. The scheduler counts those optimizer updates, not the microbatches.
"""

from __future__ import annotations

import math
from typing import Any


def optimizer_step_count(microbatches: int, accumulation: int) -> int:
    if accumulation < 1:
        raise ValueError("gradient_accumulation_steps must be at least 1")
    if microbatches <= 0:
        return 0
    return math.ceil(microbatches / accumulation)


def finalize_accumulated_window(model: Any, optimizer: Any, scheduler: Any, window: int, max_grad_norm: float) -> None:
    """Scale the summed gradients by the real window size, then step."""
    import torch

    if window <= 0:
        return
    scale = 1.0 / float(window)
    for parameter in model.parameters():
        if parameter.grad is not None:
            parameter.grad.mul_(scale)
    torch.nn.utils.clip_grad_norm_(model.parameters(), max_grad_norm)
    optimizer.step()
    if scheduler is not None:
        scheduler.step()
    optimizer.zero_grad()
