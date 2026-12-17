"""Preserve detailed context scores and policy disagreements on development rows."""

from collections import defaultdict
from statistics import mean

from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v22_context import POLICIES
from src.evaluation.codebert_v22_eval import BASE, STUDY, _packed_digest, benchmark, cohorts, metrics
from src.evaluation.codebert_v22_inference import load_bound, validate_registry


if __name__ == "__main__":
    reg, checkpoint = validate_registry(STUDY)
    binding = reg["binding"]
    _, data = cohorts()
    rows = data["selection"]
    model, tokenizer, limit = load_bound(checkpoint, BASE, binding, "cuda")
    if binding["size"] > limit:
        raise ValueError("Frozen policy exceeds position limit.")
    scores, details = benchmark(model, tokenizer, rows, binding["size"], binding["overlap"],
                                POLICIES, include_evidence=True)
    records = []
    for i, row in enumerate(rows):
        context = {k: values[i] for k, values in details.items()}
        grouped = defaultdict(list)
        for w in context["functions"]["windows"]:
            if w["function_char_range"] is not None:
                grouped[(w["function"], tuple(w["function_char_range"]), tuple(w["function_line_range"]))].append(
                    w["raw_window_probability"])
        fs = [{"name": name, "char_range": char, "line_range": lines, "mean_probability": mean(p), "window_count": len(p)}
              for (name, char, lines), p in grouped.items()]
        records.append({"id": row["sample_id"], "file": row["provenance"].get("file"), "language": row["language"],
                        "recorded_label": row["label"], "default_decisions": {k: int(v[i] > .5) for k,v in scores.items()},
                        "scores": {k: v[i] for k,v in scores.items()}, "context": context, "function_means": fs})
    y = [r["label"] for r in rows]
    publish(STUDY / "context_trace.json", {
        "binding": binding, "selection_digest": _packed_digest(rows),
        "scope": "Development selection diagnostics, not used to retune or choose the registered threshold.",
        "comparison_point": "Raw score > 0.5 for all policies; registered threshold is not transferred.",
        "metrics": {k: metrics(y, p) for k,p in scores.items()}, "records": records,
    })
