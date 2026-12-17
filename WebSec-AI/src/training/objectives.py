"""Masked multi-task loss.

Unknown CWE targets use mask value 0 and do not contribute as negatives.
A batch whose masks are all empty returns a zero that stays connected to the
graph so the optimizer step can still run.
"""

from __future__ import annotations

from typing import Any


def multitask_loss(outputs: dict[str, Any], batch: dict[str, Any], weights: dict[str, float]) -> dict[str, Any]:
    import torch
    import torch.nn.functional as F

    parts = []
    binary_weight = float(weights.get("binary", 1.0))
    if binary_weight:
        binary = _masked_mean(
            F.cross_entropy(outputs["binary_logits"], batch["binary_labels"].clamp_min(0), reduction="none"),
            batch["binary_mask"].float(),
        )
        parts.append(binary_weight * binary)
    cwe_weight = float(weights.get("cwe", 1.0))
    if cwe_weight:
        cwe = F.binary_cross_entropy_with_logits(outputs["cwe_logits"], batch["cwe_targets"].float(), reduction="none")
        cwe = _masked_mean(cwe, batch["cwe_mask"].float())
        parts.append(cwe_weight * cwe)
    localization_weight = float(weights.get("localization", 0.0))
    if localization_weight:
        start = F.cross_entropy(outputs["start_logits"], batch["start_positions"].clamp_min(0), reduction="none")
        end = F.cross_entropy(outputs["end_logits"], batch["end_positions"].clamp_min(0), reduction="none")
        parts.append(localization_weight * _masked_mean(start + end, batch["localization_mask"].float()))
    if not parts:
        zero = outputs["binary_logits"].sum() * 0.0
        return {"loss": zero, "weights": weights}
    return {"loss": torch.stack(parts).sum(), "weights": weights}


def _masked_mean(values: Any, mask: Any) -> Any:
    import torch

    selected = values * mask
    denominator = mask.sum()
    if float(denominator) == 0.0:
        return selected.sum()
    return selected.sum() / denominator.clamp_min(1.0)
