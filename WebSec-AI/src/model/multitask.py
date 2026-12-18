"""Shared encoder with binary, CWE, localization, and confidence heads (legacy; retired).

The encoder object is supplied by the caller. This module does not download
weights and does not start training.
"""

from __future__ import annotations

from typing import Any

from src.model.heads import binary_head, confidence_head, cwe_head, localization_head


def build_multitask(encoder: Any, cwe_count: int = 10, dropout: float = 0.1) -> Any:
    import torch
    from torch import nn

    class MultiTaskVulnerabilityModel(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.encoder = encoder
            hidden = int(encoder.config.hidden_size)
            self.binary = binary_head(hidden, dropout)
            self.cwe = cwe_head(hidden, cwe_count, dropout)
            self.localization = localization_head(hidden)
            self.confidence = confidence_head(hidden, dropout)

        def forward(self, input_ids: Any, attention_mask: Any) -> dict[str, Any]:
            outputs = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
            sequence = outputs.last_hidden_state
            pooled = outputs.pooler_output if getattr(outputs, "pooler_output", None) is not None else sequence[:, 0]
            span = self.localization(sequence)
            return {
                "binary_logits": self.binary(pooled),
                "cwe_logits": self.cwe(pooled),
                "start_logits": span[:, :, 0],
                "end_logits": span[:, :, 1],
                "confidence_logit": self.confidence(pooled).squeeze(-1),
            }

    _ = torch
    return MultiTaskVulnerabilityModel()
