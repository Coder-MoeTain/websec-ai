"""V2.2 source-only segmentation and source-located advisory scores."""

from bisect import bisect_right
from dataclasses import dataclass
from itertools import accumulate
from math import fsum, isfinite
import re

from src.dataset.code_norm import _parser_for
from src.evaluation.codebert_v2_context import aggregate

FUNCTIONS = {
    "function_definition", "method_declaration", "constructor_declaration",
    "function_declaration", "method_definition", "arrow_function", "function_expression",
    "generator_function", "generator_function_declaration", "anonymous_function",
}
POLICIES = ("head", "sliding_mean", "sliding_max", "sliding_topk", "functions", "hybrid")


@dataclass(frozen=True)
class Window:
    ids: tuple[int, ...]
    start: int
    end: int
    start_line: int
    end_line: int
    roles: tuple[str, ...]
    function: str | None = None
    function_range: tuple[int, int] | None = None
    function_lines: tuple[int, int] | None = None


def _function_spans(source, language):
    parser = _parser_for(language)
    if not parser:
        return []
    raw = source.encode("utf-8")
    root = parser.parse(raw).root_node
    if root.has_error:
        return []
    accepted = []
    todo = [root]
    while todo:
        node = todo.pop()
        if node.type not in FUNCTIONS:
            todo.extend(reversed(node.named_children))
            continue
        name = node.child_by_field_name("name")
        if name is None and node.parent is not None and node.parent.type == "variable_declarator":
            name = node.parent.child_by_field_name("name")
        display = raw[name.start_byte:name.end_byte].decode("utf-8") if name else f"<anonymous:{node.start_point.row+1}>"
        accepted.append((node.start_byte, node.end_byte, display))
    if not accepted:
        return []
    result, byte_pos, char_pos = [], 0, 0
    for lo, hi, name in accepted:
        if lo > byte_pos:
            stop = char_pos + len(raw[byte_pos:lo].decode("utf-8"))
            result.append((char_pos, stop, None))
            char_pos = stop
        stop = char_pos + len(raw[lo:hi].decode("utf-8"))
        result.append((char_pos, stop, name))
        char_pos, byte_pos = stop, hi
    if char_pos < len(source):
        result.append((char_pos, len(source), None))
    return result


def segment(tokenizer, source, language, size, overlap, strategy):
    """Return all bounded windows and exact offsets into the original text."""
    budget = size - tokenizer.num_special_tokens_to_add(pair=False)
    if not source or not 0 <= overlap < budget:
        raise ValueError("Empty source or invalid window budget/overlap.")
    if strategy not in ("head", "sliding", "functions", "hybrid"):
        raise ValueError("Unknown window strategy.")
    starts = [0, *(m.end() for m in re.finditer("\n", source))]
    line = lambda pos: bisect_right(starts, pos)
    spans = _function_spans(source, language) if strategy in {"functions", "hybrid"} else []
    fallback = strategy in {"functions", "hybrid"} and not spans
    result = {}

    def add(part, role, head=False):
        lo, hi, name = part
        tokens = tokenizer(source[lo:hi], add_special_tokens=False, truncation=False,
                           return_offsets_mapping=True, verbose=False)
        ids, offsets = tokens["input_ids"], tokens["offset_mapping"]
        end = 0
        for i in range(0, max(1, len(ids)), budget-overlap):
            end = min(i+budget, len(ids))
            chosen = [(a, b) for a, b in offsets[i:end] if b > a]
            start_char = lo + min((a for a, _ in chosen), default=0)
            end_char = lo + max((b for _, b in chosen), default=hi-lo)
            tokens_with_specials = tuple(tokenizer.build_inputs_with_special_tokens(ids[i:end]))
            key = (start_char, end_char, tokens_with_specials)
            prior = result.get(key)
            roles = tuple(sorted(set((*(prior.roles if prior else ()), role))))
            result[key] = Window(tokens_with_specials, start_char, end_char, line(start_char),
                                 line(max(start_char, end_char-1)), roles,
                                 name if name is not None else (prior.function if prior else None),
                                 (lo, hi) if name is not None else (prior.function_range if prior else None),
                                 (line(lo), line(hi-1)) if name is not None else (prior.function_lines if prior else None))
            if head or end == len(ids):
                break
        return len(ids), end

    file_span = (0, len(source), None)
    file_tokens = None
    included = None
    if strategy != "functions" or fallback:
        file_tokens, included = add(file_span, "file", strategy == "head")
    if spans:
        segmented = sum(add(span, "function" if span[2] is not None else "file_gap")[0] for span in spans)
    else:
        segmented = file_tokens
    return list(result.values()), {
        "function_fallback": fallback, "function_count": sum(span[2] is not None for span in spans),
        "content_tokens": file_tokens if file_tokens is not None else segmented,
        "truncated": strategy == "head" and included < file_tokens,
        "omitted_head_tokens": file_tokens - included if strategy == "head" else 0,
    }


def _coverage_mean(windows, scores):
    """Weight each covered character once, sharing its weight across overlaps."""
    positions = {}
    for w in windows:
        positions[w.start] = positions.get(w.start, 0) + 1
        positions[w.end] = positions.get(w.end, 0) - 1
    endpoints = sorted(positions)
    running = accumulate(positions[x] for x in endpoints)
    integrals = [0.0, *accumulate((b-a)/n if n else 0.0 for a,b,n in zip(endpoints, endpoints[1:], running))]
    prefix = dict(zip(endpoints, integrals, strict=True))
    weights = [prefix[w.end] - prefix[w.start] for w in windows]
    total = fsum(weights)
    return fsum(w*s for w,s in zip(weights,scores,strict=True))/total if total else aggregate(scores, "mean")


def combine(windows, scores, policy, top_k=3):
    if len(windows) != len(scores) or not scores or not all(isfinite(x) and 0 <= x <= 1 for x in scores):
        raise ValueError("Missing or invalid window scores.")
    if policy == "hybrid":
        return _coverage_mean(windows, scores)
    if policy == "functions":
        by_func = {}
        for w, p in zip(windows, scores, strict=True):
            by_func.setdefault(w.function_range, []).append(p)
        return aggregate([aggregate(values, "mean") for values in by_func.values()], "mean")
    return aggregate(scores, {"head": "mean", "sliding_mean": "mean", "sliding_max": "max", "sliding_topk": "topk"}[policy], top_k)


def strategy(policy):
    return "sliding" if policy.startswith("sliding_") else policy


def score_batch(model, tokenizer, windows, size, device, batch=8):
    import torch

    scores = []
    with torch.inference_mode():
        for i in range(0, len(windows), batch):
            inputs = [w.ids for w in windows[i:i+batch]]
            padded = [(*ids, *((tokenizer.pad_token_id,) * (size-len(ids)))) for ids in inputs]
            attention = [[1]*len(ids) + [0]*(size-len(ids)) for ids in inputs]
            logits = model(input_ids=torch.tensor(padded, device=device),
                           attention_mask=torch.tensor(attention, device=device))
            scores.extend(torch.softmax(logits, dim=-1)[:, 1].cpu().tolist())
    return scores


def evidence(windows, scores):
    return [{"start_char": w.start, "end_char_exclusive": w.end, "start_line": w.start_line,
             "end_line": w.end_line, "roles": list(w.roles), "function": w.function,
             "function_char_range": w.function_range, "function_line_range": w.function_lines,
             "raw_window_probability": p}
            for w,p in zip(windows,scores,strict=True)]
