"""Label-blind token and function segmentation for offline CodeBERT research."""

from bisect import bisect_right
from dataclasses import dataclass
import re

from src.dataset.code_norm import _parser_for


@dataclass(frozen=True)
class Window:
    ids: tuple[int, ...]
    start: int
    end: int
    start_line: int
    end_line: int


def _function_spans(source, language):
    parser = _parser_for(language)
    if parser is None:
        return []
    raw = source.encode("utf-8")
    root = parser.parse(raw).root_node
    if root.has_error:
        return []
    kinds = {"function_definition", "method_declaration", "constructor_declaration",
             "function_declaration", "method_definition", "arrow_function", "function_expression"}
    spans = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type in kinds:
            spans.append((node.start_byte, node.end_byte))
        else:
            pending.extend(reversed(node.named_children))
    if not spans:
        return []
    # Keep every gap (imports, class declarations, module-level logic), and
    # convert parser byte offsets to Unicode code-point offsets.
    chunks = []
    cursor = 0
    for start, end in sorted(spans):
        if cursor < start:
            chunks.append((cursor, start))
        chunks.append((start, end))
        cursor = end
    if cursor < len(raw):
        chunks.append((cursor, len(raw)))
    output = []
    char_cursor = 0
    for start, end in chunks:
        length = len(raw[start:end].decode("utf-8"))
        output.append((char_cursor, char_cursor + length))
        char_cursor += length
    return output


def windows(tokenizer, source, language, size, overlap, strategy):
    """Return original character/line spans and model IDs, with one result per input."""
    budget = size - tokenizer.num_special_tokens_to_add(pair=False)
    if budget < 1 or not 0 <= overlap < budget:
        raise ValueError("Invalid token window budget or overlap")
    if strategy not in {"head", "sliding", "functions"}:
        raise ValueError("Unknown window strategy")
    spans = _function_spans(source, language) if strategy == "functions" else []
    fallback = strategy == "functions" and not spans
    starts = [0, *(m.end() for m in re.finditer(r"\n", source))]
    result = []
    total = 0
    for lo, hi in spans or [(0, len(source))]:
        encoded = tokenizer(source[lo:hi], add_special_tokens=False, truncation=False,
                            return_offsets_mapping=True, verbose=False)
        ids = encoded["input_ids"]
        offsets = encoded["offset_mapping"]
        total += len(ids)
        if not ids and result:
            continue
        begin = 0
        while begin < len(ids) or (not result and begin == 0):
            end = min(begin + budget, len(ids))
            valid = [(a, b) for a, b in offsets[begin:end] if b > a]
            start_char = lo + min((a for a, _ in valid), default=0)
            end_char = lo + max((b for _, b in valid), default=hi - lo)
            result.append(Window(tuple(tokenizer.build_inputs_with_special_tokens(ids[begin:end])),
                                 start_char, end_char, bisect_right(starts, start_char),
                                 bisect_right(starts, max(start_char, end_char - 1))))
            if strategy == "head" or end == len(ids):
                break
            begin = end - overlap
    return result, {"tokens": total, "fallback": fallback, "truncated": strategy == "head" and total > budget}


def aggregate(values, method, k=3):
    if not values or k <= 0:
        raise ValueError("Need at least one score and a positive k")
    if method == "max":
        return max(values)
    if method == "mean":
        return sum(values) / len(values)
    if method == "topk":
        top = sorted(values, reverse=True)[:k]
        return sum(top) / len(top)
    raise ValueError("Unknown aggregation method")
