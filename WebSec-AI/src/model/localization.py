"""Token-span localization helpers for the multi-task model.

This module maps model start/end token indexes back to source lines when the
tokenizer provides character offsets. It does not invent a vulnerable region.
"""

from __future__ import annotations

from typing import Any

from src.analysis.localization.lines import line_iou, token_span_to_lines


def decode_span(
    start_logits: Any,
    end_logits: Any,
    attention_mask: Any,
    offsets: list[tuple[int, int]] | None,
    source: str,
) -> dict[str, Any]:
    import torch

    start = torch.as_tensor(start_logits)
    end = torch.as_tensor(end_logits)
    mask = torch.as_tensor(attention_mask).bool()
    start = start.masked_fill(~mask, float("-inf"))
    end = end.masked_fill(~mask, float("-inf"))
    start_index = int(start.argmax().item())
    end_index = int(end.argmax().item())
    if end_index < start_index:
        end_index = start_index
    mapping = token_span_to_lines(offsets, start_index, end_index, source)
    return {
        "start_token": start_index,
        "end_token": end_index,
        "line_mapping": mapping,
        "iou_helper": line_iou,
    }


def batch_decode(
    start_logits: Any,
    end_logits: Any,
    attention_mask: Any,
    offset_batches: list[list[tuple[int, int]] | None],
    sources: list[str],
) -> list[dict[str, Any]]:
    rows = []
    for index, source in enumerate(sources):
        rows.append(
            decode_span(
                start_logits[index],
                end_logits[index],
                attention_mask[index],
                offset_batches[index] if index < len(offset_batches) else None,
                source,
            )
        )
    return rows
