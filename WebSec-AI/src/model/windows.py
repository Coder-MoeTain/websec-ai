"""Keep a labeled region inside the model window and build overlapping windows.

Token length is measured with the supplied tokenizer. A region that itself
exceeds the window is not invented back into the context; the report says so.
"""

from __future__ import annotations

from typing import Any


def token_length(tokenizer: Any, text: str) -> int:
    backend = getattr(tokenizer, "tokenizer", tokenizer)
    encoded = backend(text, add_special_tokens=True, truncation=False)
    return len(encoded["input_ids"])


def preserve_region(
    source: str,
    location: dict[str, int] | None,
    tokenizer: Any,
    max_length: int,
) -> tuple[str, dict[str, int] | None, dict[str, Any]]:
    """Return source focused on the labeled lines when the file does not fit.

    The labeled span is kept at the start of the kept lines and neighboring
    lines are added while they still fit. Records are not rewritten in the
    dataset file; the caller uses the returned text for the model only.
    """
    if token_length(tokenizer, source) <= max_length:
        return source, location, {"focused": False, "reason": "full_source_fits"}
    lines = source.splitlines(keepends=True) or [source]
    if not location:
        return source, location, {"focused": False, "reason": "no_labeled_region"}
    start = min(max(1, int(location["start_line"])), len(lines))
    end = min(max(start, int(location["end_line"])), len(lines))
    left = start
    right = end

    def snippet(line_start: int, line_end: int) -> str:
        return "".join(lines[line_start - 1 : line_end])

    best = snippet(left, right)
    region_too_long = token_length(tokenizer, best) > max_length
    if not region_too_long:
        grew = True
        while grew:
            grew = False
            if left > 1 and token_length(tokenizer, snippet(left - 1, right)) <= max_length:
                left -= 1
                best = snippet(left, right)
                grew = True
            if right < len(lines) and token_length(tokenizer, snippet(left, right + 1)) <= max_length:
                right += 1
                best = snippet(left, right)
                grew = True
    new_location = {"start_line": start - left + 1, "end_line": end - left + 1}
    return best, new_location, {
        "focused": True,
        "reason": "region_exceeds_window" if region_too_long else "context_trimmed_around_region",
        "region_exceeds_window": region_too_long,
        "kept_start_line": left,
        "kept_end_line": right,
        "original_location": {"start_line": start, "end_line": end},
    }


def iter_line_windows(source: str, tokenizer: Any, max_length: int, stride_lines: int) -> list[dict[str, Any]]:
    """Overlapping line windows measured in tokenizer tokens.

    ``stride_lines`` is the number of source lines the next window advances.
    A single line that is already longer than ``max_length`` becomes its own
    window and the truncation is recorded on that window.
    """
    lines = source.splitlines(keepends=True) or [source]
    if stride_lines < 1:
        raise ValueError("stride_lines must be at least 1")
    windows: list[dict[str, Any]] = []
    start = 0
    total = len(lines)
    while start < total:
        end = start + 1
        while end <= total:
            chunk = "".join(lines[start:end])
            if token_length(tokenizer, chunk) > max_length:
                break
            end += 1
        if end == start + 1:
            chunk = "".join(lines[start:end])
            truncated_line = token_length(tokenizer, chunk) > max_length
        else:
            end -= 1
            chunk = "".join(lines[start:end])
            truncated_line = False
        windows.append(
            {
                "text": chunk,
                "start_line": start + 1,
                "end_line": end,
                "line_truncated": truncated_line,
            }
        )
        if end >= total:
            break
        next_start = start + stride_lines
        if next_start <= start:
            next_start = start + 1
        if next_start >= end and end < total:
            next_start = end
        start = next_start
    return windows


def overlaps_location(window: dict[str, Any], location: dict[str, int] | None) -> bool:
    if not location:
        return False
    return not (int(window["end_line"]) < int(location["start_line"]) or int(window["start_line"]) > int(location["end_line"]))


def localization_from_windows(
    windows: list[dict[str, Any]],
    location: dict[str, int] | None,
    positive_indexes: list[int],
) -> bool:
    """A vulnerable record is localized when a positive window covers its lines."""
    if not location or not positive_indexes:
        return False
    return any(overlaps_location(windows[index], location) for index in positive_indexes)
