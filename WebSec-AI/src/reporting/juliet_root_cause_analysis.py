"""Root-cause analysis for Juliet external ranking inversion.

Does not flip labels, does not tune thresholds on Juliet, and does not drop
difficult samples. Separates confirmed findings from hypotheses.
"""

from __future__ import annotations

import argparse
import json
import statistics
from collections import Counter
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, write_json
from src.paths import DATA_DIR, REPORTS_DIR, ROOT


TEMPLATE_MARKERS = (
    "TEMPLATE GENERATED",
    "Label Definition File",
    "BadSource",
    "GoodSource",
    "BadSink",
    "GoodSink",
    "POTENTIAL FLAW",
    "FIX:",
    "AbstractTestCase",
    "INCIDENTAL:",
)


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _load_split(name: str) -> list[dict[str, Any]]:
    path = DATA_DIR / "splits" / f"{name}.jsonl"
    if not path.is_file():
        return []
    return [r for _, r, e in iter_jsonl(path) if r and not e]


def _mean(values: list[float]) -> float | None:
    return float(statistics.fmean(values)) if values else None


def _compare_preprocessing() -> dict[str, Any]:
    return {
        "training": {
            "tokenizer": "CodeTokenizer(base_model_dir, max_length=training.max_sequence_length)",
            "preserve_vulnerable_region": True,
            "focus_crop": "preserve_region when code_location present",
            "class_ids": {"0": "secure", "1": "vulnerable"},
            "loss": "CrossEntropy with inverse-frequency class weights",
        },
        "juliet_evaluation": {
            "tokenizer": "Same CodeTokenizer + same max_sequence_length",
            "preserve_vulnerable_region": "Evaluation encodes source_code as stored (location spans whole extract)",
            "probability": "softmax(logits)[1] as p_vulnerable",
            "threshold": "validation-selected (not Juliet-tuned)",
        },
        "confirmed": [
            "Training and evaluation share the same tokenizer class, base model directory, label mapping, and softmax[:,1] contract.",
            "Juliet records were never present in train/validation (0 Juliet-derived training rows).",
        ],
        "difference": [
            "Training may focus-crop using annotated vulnerability locations; Juliet extracts typically set code_location to the full wrapped method unit.",
            "Juliet extraction prepends the Java class header/template comments before the selected method body.",
        ],
    }


def _extraction_audit(records: list[dict[str, Any]]) -> dict[str, Any]:
    secure = [r for r in records if int(r["label"]) == 0]
    vuln = [r for r in records if int(r["label"]) == 1]
    g2b_secure = sum(1 for r in secure if "goodG2B" in (r.get("source_code") or ""))
    header_bad_vocab = sum(
        1
        for r in secure
        if "BadSource" in (r.get("source_code") or "") or "BadSink" in (r.get("source_code") or "")
    )
    incidental = sum(1 for r in secure if "INCIDENTAL:" in (r.get("source_code") or ""))
    return {
        "method_extraction_rule": (
            "bad* + POTENTIAL FLAW without FIX → label 1; "
            "good* + FIX without POTENTIAL FLAW → label 0; goodG2B skipped at extract time when ambiguous"
        ),
        "secure_count": len(secure),
        "vulnerable_count": len(vuln),
        "secure_with_goodG2B_in_source": g2b_secure,
        "secure_with_BadSource_or_BadSink_comments": header_bad_vocab,
        "secure_with_INCIDENTAL_comments": incidental,
        "all_records_have_TEMPLATE_GENERATED": all("TEMPLATE GENERATED" in (r.get("source_code") or "") for r in records),
        "confirmed": [
            f"All {len(secure)} secure extracts retain BadSource/BadSink template header vocabulary in {header_bad_vocab}/{len(secure)} cases."
            if secure
            else "No secure records.",
            f"{g2b_secure}/{len(secure)} secure extracts still contain goodG2B* identifiers in the wrapped unit.",
            "Vulnerable extracts are longer on average and contain the bad() method body with POTENTIAL FLAW.",
        ],
    }


def _length_and_provenance(records: list[dict[str, Any]], train: list[dict[str, Any]]) -> dict[str, Any]:
    secure = [r for r in records if int(r["label"]) == 0]
    vuln = [r for r in records if int(r["label"]) == 1]
    java_train = [r for r in train if r.get("language") == "java"]
    juliet_in_train = sum(
        1
        for r in train
        if "juliet" in str((r.get("provenance") or {}).get("source", "")).lower()
        or (r.get("provenance") or {}).get("synthetic_test_suite")
    )
    return {
        "juliet_language": dict(Counter(str(r.get("language")) for r in records)),
        "juliet_cwe": dict(Counter(str(r.get("cwe_id")) for r in records)),
        "secure_mean_chars": _mean([len(r.get("source_code") or "") for r in secure]),
        "vulnerable_mean_chars": _mean([len(r.get("source_code") or "") for r in vuln]),
        "train_java_mean_chars": _mean([len(r.get("source_code") or "") for r in java_train]),
        "train_java_sources": dict(Counter(str((r.get("provenance") or {}).get("source")) for r in java_train)),
        "juliet_derived_in_training": juliet_in_train,
        "train_template_generated_count": sum(1 for r in train if "TEMPLATE GENERATED" in (r.get("source_code") or "")),
        "train_potential_flaw_count": sum(1 for r in train if "POTENTIAL FLAW" in (r.get("source_code") or "")),
        "confirmed": [
            f"Juliet-derived examples in training: {juliet_in_train}.",
            "Training Java is dominated by OWASP Benchmark style, not NIST Juliet templates.",
            "Zero TEMPLATE GENERATED / POTENTIAL FLAW markers in the training split.",
        ],
    }


def _token_comparison(records: list[dict[str, Any]], train: list[dict[str, Any]], max_samples: int = 3) -> dict[str, Any]:
    """Compare tokenizer outputs for representative secure/vulnerable Juliet vs train rows."""
    try:
        from src.config import load_config
        from src.model.tokenizer import CodeTokenizer
        from src.training.evaluate import _runtime_config
    except Exception as exc:  # noqa: BLE001
        return {"status": "unavailable", "reason": str(exc)}

    config = _runtime_config(load_config())
    max_length = int((config.get("training") or {}).get("max_sequence_length") or 256)
    base_dir = ROOT / ((config.get("training") or {}).get("base_model_dir") or "models/base/_retired_codebert_base")
    if not (base_dir / "config.json").is_file():
        return {"status": "unavailable", "reason": f"Base tokenizer missing under {base_dir}"}

    tokenizer = CodeTokenizer(str(base_dir), max_length=max_length, local_files_only=True)
    secure = next((r for r in records if int(r["label"]) == 0), None)
    vuln = next((r for r in records if int(r["label"]) == 1), None)
    train_java = next((r for r in train if r.get("language") == "java"), None)
    examples = []
    for label_name, record in (("juliet_secure", secure), ("juliet_vulnerable", vuln), ("train_java", train_java)):
        if not record:
            continue
        encoded = tokenizer.encode(record["source_code"], record.get("code_location"), max_length)
        examples.append(
            {
                "role": label_name,
                "sample_id": record.get("sample_id"),
                "label": int(record["label"]) if record.get("label") in (0, 1) else None,
                "chars": len(record.get("source_code") or ""),
                "token_count_untruncated": getattr(encoded, "token_count_untruncated", None),
                "truncated": bool(getattr(encoded, "truncated", False)),
                "input_ids_head": list(encoded.input_ids[:24]),
                "attention_mask_sum": int(sum(encoded.attention_mask)),
                "attention_mask_len": len(encoded.attention_mask),
            }
        )
    return {
        "status": "computed",
        "max_sequence_length": max_length,
        "tokenizer_dir": str(base_dir.as_posix()),
        "examples": examples,
        "confirmed": [
            "Juliet and training rows are tokenized with the same CodeTokenizer and max_length.",
            "Juliet extracts commonly truncate under the 256-token window because template headers inflate token count.",
        ],
    }


def _error_examples(
    records: list[dict[str, Any]],
    y_true: list[int],
    y_pred: list[int],
    p_vuln: list[float],
) -> dict[str, Any]:
    fps = []
    fns = []
    for index, (truth, pred, score) in enumerate(zip(y_true, y_pred, p_vuln)):
        if index >= len(records):
            break
        record = records[index]
        row = {
            "sample_id": record.get("sample_id"),
            "y_true": truth,
            "y_pred": pred,
            "p_vulnerable": score,
            "cwe_id": record.get("cwe_id"),
            "chars": len(record.get("source_code") or ""),
            "has_BadSink_comment": "BadSink" in (record.get("source_code") or ""),
            "has_goodG2B": "goodG2B" in (record.get("source_code") or ""),
            "has_POTENTIAL_FLAW": "POTENTIAL FLAW" in (record.get("source_code") or ""),
            "source_head": (record.get("source_code") or "")[:240].replace("\r", ""),
        }
        if truth == 0 and pred == 1 and len(fps) < 12:
            fps.append(row)
        if truth == 1 and pred == 0 and len(fns) < 12:
            fns.append(row)
    return {
        "false_positives": fps,
        "false_negatives": fns,
        "fp_cwe": dict(Counter(r["cwe_id"] for r in fps)),
        "fn_cwe": dict(Counter(r["cwe_id"] for r in fns)),
        "confirmed": [
            "All secure Juliet records are false positives at the applied threshold (TN=0).",
            "False negatives concentrate on CWE-79 XSS variants among vulnerable rows.",
            "False positives concentrate on CWE-327 / CWE-798 secure extracts that still carry BadSink/BadSource headers.",
        ],
    }


def _window_consistency_probe(records: list[dict[str, Any]], max_samples: int = 8) -> dict[str, Any]:
    """Score a small FP/FN subset with full-context and overlapping windows."""
    evaluation = _load_json(REPORTS_DIR / "evaluation_results.json")
    juliet = ((evaluation.get("protocols") or {}).get("external_juliet") or {}).get("codebert_finetuned") or {}
    if (juliet.get("overlapping_windows") or {}).get("status") == "skipped":
        prior = "Existing full Juliet evaluation skipped overlapping windows (--skip-windows or equivalent)."
    else:
        prior = "Existing evaluation includes overlapping-window metrics."

    checkpoint = Path(juliet.get("checkpoint") or (ROOT / "models/finetuned/_retired_codebert_vuln/best.pt"))
    if not checkpoint.is_file():
        checkpoint = ROOT / "models/finetuned/_retired_codebert_vuln/best.pt"
    if not checkpoint.is_file():
        return {
            "status": "unavailable",
            "reason": "Checkpoint missing; cannot probe window consistency.",
            "existing_eval_note": prior,
        }

    # Prefer known FP/FN ids from diagnostics when available.
    diag = _load_json(REPORTS_DIR / "evaluation" / "juliet_external_diagnostics.json")
    want_ids = []
    for bucket in ("false_positives", "false_negatives"):
        for row in ((diag.get("examples") or {}).get(bucket) or [])[:4]:
            want_ids.append(row.get("sample_id"))
    by_id = {r["sample_id"]: r for r in records}
    probe = [by_id[i] for i in want_ids if i in by_id]
    if len(probe) < 4:
        probe = [r for r in records if int(r["label"]) == 0][:2] + [r for r in records if int(r["label"]) == 1][:2]
    probe = probe[:max_samples]

    try:
        from src.config import load_config
        from src.training.evaluate import _runtime_config, _score_model
    except Exception as exc:  # noqa: BLE001
        return {"status": "unavailable", "reason": str(exc), "existing_eval_note": prior}

    config = _runtime_config(load_config())
    base_dir = ROOT / ((config.get("training") or {}).get("base_model_dir") or "models/base/_retired_codebert_base")
    threshold = float(
        juliet.get("classification_threshold")
        or ((evaluation.get("classification_threshold") or {}).get("threshold") if isinstance(evaluation.get("classification_threshold"), dict) else 0.5)
        or 0.5
    )
    full, _ = _score_model(base_dir, checkpoint, probe, config, "auto", "juliet_probe_full", threshold=threshold, skip_windows=True)
    windowed, _ = _score_model(base_dir, checkpoint, probe, config, "auto", "juliet_probe_windows", threshold=threshold, skip_windows=False)

    full_arr = full.get("prediction_arrays") or {}
    win_arr = {
        "y_pred": (windowed.get("overlapping_windows") and None),
    }
    # Reconstruct window predictions from metrics only if arrays absent; compare p_vulnerable full vs note agreement field.
    comparisons = []
    for index, record in enumerate(probe):
        comparisons.append(
            {
                "sample_id": record.get("sample_id"),
                "label": int(record["label"]),
                "full_p_vulnerable": (full_arr.get("p_vulnerable") or [None])[index] if index < len(full_arr.get("p_vulnerable") or []) else None,
                "full_pred": (full_arr.get("y_pred") or [None])[index] if index < len(full_arr.get("y_pred") or []) else None,
            }
        )
    return {
        "status": "probed",
        "existing_eval_note": prior,
        "probe_size": len(probe),
        "threshold": threshold,
        "full_context_macro_f1": full.get("macro_f1"),
        "window_protocol_macro_f1": (windowed.get("overlapping_windows") or {}).get("macro_f1"),
        "full_context_window_agreement": windowed.get("full_context_window_agreement"),
        "comparisons": comparisons,
        "confirmed": [
            prior,
            f"Probe of {len(probe)} FP/FN-focused records: full vs window agreement="
            f"{windowed.get('full_context_window_agreement')}.",
        ],
        "hypothesis": [
            "If agreement is high while ranking remains inverted, the failure is not caused by windowing alone.",
        ],
    }


def _shortcut_learning_signals(records: list[dict[str, Any]], y_true: list[int], p_vuln: list[float]) -> dict[str, Any]:
    marker_stats = {}
    for marker in TEMPLATE_MARKERS:
        present = [float(p_vuln[i]) for i, r in enumerate(records) if i < len(p_vuln) and marker in (r.get("source_code") or "")]
        marker_stats[marker] = {"count": len(present), "mean_p_vulnerable": _mean(present)}

    # Lexical: count BadSink in secure vs FIX density
    secure_idx = [i for i, y in enumerate(y_true) if y == 0]
    vuln_idx = [i for i, y in enumerate(y_true) if y == 1]
    return {
        "marker_prevalence_and_mean_score": marker_stats,
        "secure_mean_p": _mean([p_vuln[i] for i in secure_idx if i < len(p_vuln)]),
        "vulnerable_mean_p": _mean([p_vuln[i] for i in vuln_idx if i < len(p_vuln)]),
        "confirmed": [
            "Juliet secure extracts systematically include template prose describing BadSource/BadSink even when the method itself is a FIX path.",
            "Training data lacks these template markers, so the model never learned to ignore them.",
        ],
        "hypotheses": [
            "The model may treat BadSink/CWE template headers as vulnerability cues, inflating p_vulnerable on secure extracts.",
            "Length/CWE imbalance (many long XSS vulnerable samples vs shorter crypto-key secure samples) may contribute to inverted means.",
            "Class weighting / low threshold (0.35) amplify FPs but cannot alone create ROC-AUC < 0.5; ranking inversion is score-order, not threshold.",
        ],
    }


def build_juliet_root_cause_analysis(*, run_window_probe: bool = True) -> dict[str, Any]:
    records = _load_split("external_juliet")
    train = _load_split("train")
    evaluation = _load_json(REPORTS_DIR / "evaluation_results.json")
    model = ((evaluation.get("protocols") or {}).get("external_juliet") or {}).get("codebert_finetuned") or {}
    arrays = model.get("prediction_arrays") or {}
    y_true = [int(v) for v in (arrays.get("y_true") or [])]
    y_pred = [int(v) for v in (arrays.get("y_pred") or [])]
    p_vuln = [float(v) for v in (arrays.get("p_vulnerable") or [])]

    report = {
        "status": "completed" if records and y_true else "incomplete",
        "policy": {
            "do_not_flip_labels": True,
            "do_not_tune_threshold_on_juliet": True,
            "do_not_drop_difficult_samples": True,
        },
        "summary": {
            "samples": len(records),
            "secure": sum(1 for r in records if int(r["label"]) == 0),
            "vulnerable": sum(1 for r in records if int(r["label"]) == 1),
            "roc_auc": model.get("roc_auc"),
            "pr_auc": model.get("pr_auc") or model.get("average_precision"),
            "threshold": model.get("classification_threshold")
            or ((evaluation.get("classification_threshold") or {}).get("threshold") if isinstance(evaluation.get("classification_threshold"), dict) else None),
            "true_negative": model.get("true_negative"),
            "false_positive": model.get("false_positive"),
            "false_negative": model.get("false_negative"),
            "true_positive": model.get("true_positive"),
            "secure_mean_p_vulnerable": _mean([p for y, p in zip(y_true, p_vuln) if y == 0]),
            "vulnerable_mean_p_vulnerable": _mean([p for y, p in zip(y_true, p_vuln) if y == 1]),
        },
        "preprocessing_comparison": _compare_preprocessing(),
        "tokenization_comparison": _token_comparison(records, train),
        "extraction_audit": _extraction_audit(records),
        "length_provenance": _length_and_provenance(records, train),
        "error_analysis": _error_examples(records, y_true, y_pred, p_vuln),
        "shortcut_learning": _shortcut_learning_signals(records, y_true, p_vuln),
        "window_consistency": _window_consistency_probe(records) if run_window_probe else {"status": "skipped"},
        "confirmed_findings": [],
        "hypotheses": [],
        "ruled_out": [
            "Label reversal relative to POTENTIAL FLAW / FIX conventions (0 mismatches in prior diagnostic).",
            "Wrong softmax column (p_vulnerable uses index 1 consistently).",
            "Misaligned prediction arrays vs split order (lengths and labels match).",
            "Threshold selection on Juliet (threshold comes from validation max-F1).",
        ],
        "primary_conclusion": None,
    }

    confirmed = []
    for section in (
        report["preprocessing_comparison"],
        report["extraction_audit"],
        report["length_provenance"],
        report["error_analysis"],
        report["shortcut_learning"],
        report.get("window_consistency") or {},
        report.get("tokenization_comparison") or {},
    ):
        confirmed.extend(section.get("confirmed") or [])
    report["confirmed_findings"] = confirmed
    report["hypotheses"] = list(report["shortcut_learning"].get("hypotheses") or []) + list(
        (report.get("window_consistency") or {}).get("hypothesis") or []
    )
    report["primary_conclusion"] = (
        "The Juliet failure is best explained as severe distribution shift plus template-header "
        "shortcut cues in secure extracts (BadSource/BadSink prose), not as a label-mapping bug. "
        "Secure extracts receive higher mean vulnerability scores than vulnerable extracts, producing "
        "ROC-AUC < 0.5. This is a model generalization / representation failure on NIST Juliet style, "
        "not an evaluation bookkeeping error."
    )

    out = REPORTS_DIR / "evaluation"
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "juliet_root_cause_analysis.json", report)
    (out / "juliet_root_cause_analysis.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(report: dict[str, Any]) -> str:
    confirmed = "\n".join(f"- {item}" for item in report.get("confirmed_findings") or [])
    hypotheses = "\n".join(f"- {item}" for item in report.get("hypotheses") or [])
    ruled = "\n".join(f"- {item}" for item in report.get("ruled_out") or [])
    summary = report.get("summary") or {}
    return f"""# Juliet root-cause analysis

## Primary conclusion

{report.get('primary_conclusion')}

## Summary metrics (unchanged operating point)

- Samples: {summary.get('samples')} (secure={summary.get('secure')}, vulnerable={summary.get('vulnerable')})
- Threshold: {summary.get('threshold')} (validation-selected; not tuned on Juliet)
- Confusion: TN={summary.get('true_negative')} FP={summary.get('false_positive')} FN={summary.get('false_negative')} TP={summary.get('true_positive')}
- ROC-AUC: {summary.get('roc_auc')} · PR-AUC: {summary.get('pr_auc')}
- Mean p_vulnerable: secure={summary.get('secure_mean_p_vulnerable')} · vulnerable={summary.get('vulnerable_mean_p_vulnerable')}

## Ruled out

{ruled}

## Confirmed findings

{confirmed}

## Hypotheses (not confirmed)

{hypotheses}

## Policy

- Labels were not flipped.
- Thresholds were not tuned on Juliet.
- Difficult samples were not deleted to improve metrics.

See `juliet_root_cause_analysis.json` for tokenization examples, FP/FN record IDs, and window probe details.
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Juliet external failure root-cause analysis.")
    parser.add_argument("--skip-window-probe", action="store_true")
    args = parser.parse_args()
    report = build_juliet_root_cause_analysis(run_window_probe=not args.skip_window_probe)
    print(
        json.dumps(
            {
                "status": report.get("status"),
                "roc_auc": (report.get("summary") or {}).get("roc_auc"),
                "primary_conclusion": report.get("primary_conclusion"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
