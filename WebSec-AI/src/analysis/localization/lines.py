"""Map a token span back to source lines when offsets are available."""

from __future__ import annotations

from typing import Any


def token_span_to_lines(offsets: list[tuple[int, int]] | None, start_token: int, end_token: int, source: str) -> dict[str, Any]:
    if not offsets or start_token is None or end_token is None:
        return {"available": False, "reason": "no_offset_mapping"}
    if not 0 <= start_token <= end_token < len(offsets):
        return {"available": False, "reason": "token_span_out_of_range"}
    start_char = offsets[start_token][0]
    end_char = offsets[end_token][1]
    if start_char is None or end_char is None:
        return {"available": False, "reason": "special_token_offset"}
    start_line = source.count("\n", 0, start_char) + 1
    end_line = source.count("\n", 0, max(end_char, start_char)) + 1
    return {"available": True, "start_line": start_line, "end_line": end_line}


def line_iou(predicted: dict[str, int] | None, gold: dict[str, int] | None) -> float | None:
    if not predicted or not gold:
        return None
    left = max(int(predicted["start_line"]), int(gold["start_line"]))
    right = min(int(predicted["end_line"]), int(gold["end_line"]))
    overlap = max(0, right - left + 1)
    union = (int(predicted["end_line"]) - int(predicted["start_line"]) + 1) + (int(gold["end_line"]) - int(gold["start_line"]) + 1) - overlap
    if union <= 0:
        return None
    return overlap / union
