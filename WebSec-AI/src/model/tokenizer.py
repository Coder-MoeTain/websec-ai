"""Tokenize source code and record when a labeled region is truncated."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class TokenizationResult:
    input_ids: Any
    attention_mask: Any
    token_count_untruncated: int
    truncated: bool
    region_truncated: bool
    max_length: int


def covered_character_end(offsets: list[tuple[int, int]]) -> int:
    end = 0
    for start, stop in offsets:
        if stop > end and not (start == 0 and stop == 0):
            end = stop
    return end


def line_char_offset(source: str, line_number: int) -> int:
    if line_number <= 1:
        return 0
    lines = source.splitlines(keepends=True)
    return sum(len(line) for line in lines[: line_number - 1])


def region_was_truncated(source: str, location: dict[str, int] | None, offsets: list[tuple[int, int]], truncated: bool) -> bool:
    if not truncated or not location:
        return False
    start = line_char_offset(source, int(location["start_line"]))
    return start >= covered_character_end(offsets)


class CodeTokenizer:
    def __init__(self, model_path: str, max_length: int = 256, local_files_only: bool = True) -> None:
        from transformers import AutoTokenizer

        self.tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=local_files_only)
        self.max_length = max_length
        limit = int(getattr(self.tokenizer, "model_max_length", max_length) or max_length)
        if limit < 100000 and max_length > limit:
            raise ValueError(f"max_length {max_length} exceeds the tokenizer limit {limit}")

    def encode(
        self,
        source: str,
        location: dict[str, int] | None = None,
        max_length: int | None = None,
        pad: bool = False,
    ) -> TokenizationResult:
        length = max_length or self.max_length
        full = self.tokenizer(source, add_special_tokens=True, truncation=False)
        untruncated = len(full["input_ids"])
        encoded = self.tokenizer(
            source,
            add_special_tokens=True,
            truncation=True,
            padding="max_length" if pad else False,
            max_length=length,
            return_offsets_mapping=True,
        )
        offsets = [(int(start), int(stop)) for start, stop in encoded["offset_mapping"]]
        truncated = untruncated > length
        return TokenizationResult(
            input_ids=encoded["input_ids"],
            attention_mask=encoded["attention_mask"],
            token_count_untruncated=untruncated,
            truncated=truncated,
            region_truncated=region_was_truncated(source, location, offsets, truncated),
            max_length=length,
        )
