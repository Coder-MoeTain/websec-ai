"""Temperature scaling on validation logits.

The temperature is fit only to the logits and labels the caller supplies.
This module does not read the test split.
"""

from __future__ import annotations

from typing import Any


def fit_temperature(logits: Any, labels: Any, steps: int = 50) -> dict[str, Any]:
    import torch

    logits = torch.as_tensor(logits, dtype=torch.float32)
    labels = torch.as_tensor(labels, dtype=torch.long)
    if logits.ndim != 2 or logits.shape[0] != labels.shape[0] or len(labels) < 2:
        return {"status": "not_run", "reason": "Temperature scaling needs at least two validation rows."}
    if int(labels.min()) == int(labels.max()):
        return {"status": "not_run", "reason": "Temperature scaling needs both classes."}
    log_temperature = torch.nn.Parameter(torch.zeros(()))
    optimizer = torch.optim.LBFGS([log_temperature], lr=0.1, max_iter=steps)

    def closure() -> Any:
        optimizer.zero_grad()
        loss = torch.nn.functional.cross_entropy(logits / log_temperature.exp().clamp_min(1e-3), labels)
        loss.backward()
        return loss

    optimizer.step(closure)
    return {"status": "fit", "temperature": float(log_temperature.exp().detach()), "split": "validation"}


def apply_temperature(logits: Any, temperature: float) -> Any:
    import torch

    return torch.as_tensor(logits, dtype=torch.float32) / float(temperature)
