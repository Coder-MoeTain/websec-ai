"""Optional LoRA adapters for encoder attention projections.

The base weight is frozen. If the encoder has no matching module, the result
reports that zero adapters were attached.
"""

from __future__ import annotations

from typing import Any


def attach_lora(encoder: Any, rank: int = 8, alpha: float = 16.0, target_modules: tuple[str, ...] = ("query", "value")) -> dict[str, Any]:
    import torch
    from torch import nn

    class LoRALinear(nn.Module):
        def __init__(self, base: nn.Linear) -> None:
            super().__init__()
            self.base = base
            self.base.weight.requires_grad_(False)
            if self.base.bias is not None:
                self.base.bias.requires_grad_(False)
            self.scale = alpha / float(rank)
            self.down = nn.Linear(base.in_features, rank, bias=False)
            self.up = nn.Linear(rank, base.out_features, bias=False)
            nn.init.kaiming_uniform_(self.down.weight, a=5**0.5)
            nn.init.zeros_(self.up.weight)

        def forward(self, inputs: Any) -> Any:
            return self.base(inputs) + self.up(self.down(inputs)) * self.scale

    attached = 0
    for module_name, module in list(encoder.named_modules()):
        leaf = module_name.split(".")[-1]
        if leaf not in target_modules or not isinstance(module, nn.Linear):
            continue
        parent_name, _, child_name = module_name.rpartition(".")
        parent = encoder if not parent_name else _child(encoder, parent_name)
        setattr(parent, child_name, LoRALinear(module))
        attached += 1
    _ = torch
    return {"attached": attached, "rank": rank, "alpha": alpha}


def _child(module: Any, path: str) -> Any:
    current = module
    for part in path.split("."):
        current = getattr(current, part)
    return current
