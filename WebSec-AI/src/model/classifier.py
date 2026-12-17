"""CodeBERT encoder with a binary classification head.

This module does not download a model. The caller supplies an encoder that
was loaded from ``microsoft/codebert-base`` or, in tests, a randomly
initialized encoder with the same interface. A random head is not a trained
vulnerability detector.
"""

from __future__ import annotations

from typing import Any


def build_classifier(encoder: Any, dropout: float = 0.1, num_labels: int = 2) -> Any:
    import torch
    from torch import nn

    class VulnerabilityClassifier(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.encoder = encoder
            hidden = int(encoder.config.hidden_size)
            self.dropout = nn.Dropout(dropout)
            self.classifier = nn.Linear(hidden, num_labels)
            self.pooling = "pooler_output" if _has_pooler(encoder) else "cls_token"

        def forward(self, input_ids: Any, attention_mask: Any) -> Any:
            outputs = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
            pooled, used = _pool(outputs)
            self.pooling = used
            return self.classifier(self.dropout(pooled))

    _ = torch  # keep the import local to environments that have PyTorch
    return VulnerabilityClassifier()


def _has_pooler(encoder: Any) -> bool:
    return getattr(encoder, "pooler", None) is not None


def _pool(outputs: Any) -> tuple[Any, str]:
    pooled = getattr(outputs, "pooler_output", None)
    if pooled is not None:
        return pooled, "pooler_output"
    hidden = outputs.last_hidden_state
    return hidden[:, 0], "cls_token"
