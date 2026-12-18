"""Raw vs sanitized Juliet evaluation and full window comparison.

Preserves historical evaluation_results.json. Does not tune thresholds on Juliet.
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import load_config
from src.dataset.juliet_sanitize import FORBIDDEN_MARKERS, build_sanitized_juliet_split
from src.io_utils import iter_jsonl, write_json
from src.paths import DATA_DIR, REPORTS_DIR, ROOT
from src.training.checkpoint_verify import verify_checkpoint
from src.training.evaluate import _runtime_config, _score_model


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [r for _, r, e in iter_jsonl(path) if r and not e]


def _resolve_threshold() -> float:
    selected = REPORTS_DIR / "selected_threshold.json"
    if selected.is_file():
        payload = json.loads(selected.read_text(encoding="utf-8"))
        if isinstance(payload, dict) and payload.get("threshold") is not None:
            return float(payload["threshold"])
    hist = REPORTS_DIR / "evaluation_results.json"
    if hist.is_file():
        payload = json.loads(hist.read_text(encoding="utf-8"))
        block = payload.get("classification_threshold") or {}
        if isinstance(block, dict) and block.get("threshold") is not None:
            return float(block["threshold"])
    return 0.5


def _token_stats(records: list[dict[str, Any]], max_length: int, base_dir: Path) -> dict[str, Any]:
    from src.model.tokenizer import CodeTokenizer

    tokenizer = CodeTokenizer(str(base_dir), max_length=max_length, local_files_only=True)
    lengths = []
    truncated = 0
    for record in records:
        encoded = tokenizer.encode(record["source_code"], record.get("code_location"), max_length)
        tok = int(getattr(encoded, "token_count_untruncated", len(encoded.input_ids)))
        lengths.append(tok)
        if getattr(encoded, "truncated", False) or tok > max_length:
            truncated += 1
    lengths_sorted = sorted(lengths)
    return {
        "n": len(lengths),
        "mean": (sum(lengths) / len(lengths)) if lengths else None,
        "min": lengths_sorted[0] if lengths_sorted else None,
        "p50": lengths_sorted[len(lengths_sorted) // 2] if lengths_sorted else None,
        "max": lengths_sorted[-1] if lengths_sorted else None,
        "truncated_count": truncated,
        "truncation_rate": (truncated / len(lengths)) if lengths else None,
        "max_sequence_length": max_length,
    }


def _metric_view(scored: dict[str, Any]) -> dict[str, Any]:
    if scored.get("status") != "scored":
        return {"status": scored.get("status", "NOT_RUN"), "reason": scored.get("reason")}
    return {
        "status": "scored",
        "samples": scored.get("samples"),
        "accuracy": scored.get("accuracy"),
        "precision": scored.get("precision"),
        "recall": scored.get("recall"),
        "vulnerable_recall": scored.get("vulnerable_recall", scored.get("recall")),
        "secure_recall": scored.get("secure_recall", scored.get("specificity")),
        "macro_f1": scored.get("macro_f1"),
        "roc_auc": scored.get("roc_auc"),
        "pr_auc": scored.get("pr_auc") or scored.get("average_precision"),
        "false_positive_rate": scored.get("false_positive_rate"),
        "false_negative_rate": scored.get("false_negative_rate"),
        "true_negative": scored.get("true_negative"),
        "false_positive": scored.get("false_positive"),
        "false_negative": scored.get("false_negative"),
        "true_positive": scored.get("true_positive"),
        "confusion_matrix": scored.get("confusion_matrix"),
        "mean_p_vulnerable_secure": _mean_by_class(scored, 0),
        "mean_p_vulnerable_vulnerable": _mean_by_class(scored, 1),
        "full_context_window_agreement": scored.get("full_context_window_agreement"),
        "overlapping_windows": scored.get("overlapping_windows"),
        "localization": scored.get("localization"),
        "mean_latency_ms": scored.get("mean_latency_ms"),
        "checkpoint_sha256": scored.get("checkpoint_sha256"),
        "classification_threshold": scored.get("classification_threshold"),
    }


def _mean_by_class(scored: dict[str, Any], label: int) -> float | None:
    arrays = scored.get("prediction_arrays") or {}
    y_true = arrays.get("y_true") or []
    p = arrays.get("p_vulnerable") or []
    vals = [float(p[i]) for i, y in enumerate(y_true) if int(y) == label and i < len(p)]
    return (sum(vals) / len(vals)) if vals else None


def _marker_frequencies(records: list[dict[str, Any]]) -> dict[str, Any]:
    secure = [r for r in records if int(r["label"]) == 0]
    vuln = [r for r in records if int(r["label"]) == 1]

    def _counts(rows: list[dict[str, Any]]) -> dict[str, int]:
        return {marker: sum(1 for r in rows if marker in (r.get("source_code") or "")) for marker in FORBIDDEN_MARKERS}

    return {
        "secure": _counts(secure),
        "vulnerable": _counts(vuln),
        "secure_n": len(secure),
        "vulnerable_n": len(vuln),
    }


def _peak_memory_mb() -> float | None:
    try:
        import torch

        if torch.cuda.is_available():
            return float(torch.cuda.max_memory_allocated() / (1024 * 1024))
    except Exception:  # noqa: BLE001
        return None
    return None


def run_juliet_sanitized_benchmark(
    *,
    checkpoint: Path | str | None = None,
    device_preference: str = "auto",
    skip_windows: bool = False,
) -> dict[str, Any]:
    config = _runtime_config(load_config())
    training = config.get("training") or {}
    base_dir = ROOT / (training.get("base_model_dir") or "models/base/_retired_codebert_base")
    max_length = int(training.get("max_sequence_length") or 256)
    threshold = _resolve_threshold()

    default_ckpt = ROOT / (training.get("output_dir") or "models/finetuned/_retired_codebert_vuln") / "best.pt"
    ckpt_path = Path(checkpoint) if checkpoint else default_ckpt
    if not ckpt_path.is_absolute():
        ckpt_path = ROOT / ckpt_path

    verification = verify_checkpoint(ckpt_path, config=config)
    out_dir = REPORTS_DIR / "evaluation"
    out_dir.mkdir(parents=True, exist_ok=True)

    # Always (re)build sanitized split; never mutate original.
    sanitize_report = build_sanitized_juliet_split()
    raw_records = _load_jsonl(DATA_DIR / "splits" / "external_juliet.jsonl")
    san_records = _load_jsonl(DATA_DIR / "splits" / "external_juliet_sanitized.jsonl")

    if not verification.get("ok"):
        report = {
            "status": "NOT_RUN",
            "reason": f"Checkpoint unavailable/invalid: {verification.get('errors')}",
            "checkpoint": str(ckpt_path),
            "verification": verification,
            "threshold": threshold,
            "sanitization": sanitize_report,
            "token_stats": {
                "raw": _token_stats(raw_records, max_length, base_dir) if raw_records and (base_dir / "config.json").is_file() else None,
                "sanitized": _token_stats(san_records, max_length, base_dir) if san_records and (base_dir / "config.json").is_file() else None,
            },
            "marker_frequencies": {
                "raw": _marker_frequencies(raw_records),
                "sanitized": _marker_frequencies(san_records),
            },
        }
        write_json(out_dir / "juliet_raw_vs_sanitized.json", report)
        (out_dir / "juliet_raw_vs_sanitized.md").write_text(_raw_vs_san_md(report), encoding="utf-8")
        write_json(out_dir / "juliet_window_comparison.json", {"status": "NOT_RUN", "reason": report["reason"]})
        (out_dir / "juliet_window_comparison.md").write_text("# Juliet window comparison\n\nNOT_RUN\n", encoding="utf-8")
        return report

    # Align IDs
    raw_by_id = {r["sample_id"]: r for r in raw_records}
    san_by_id = {r["sample_id"]: r for r in san_records}
    shared_ids = [sid for sid in raw_by_id if sid in san_by_id]
    raw_aligned = [raw_by_id[sid] for sid in shared_ids]
    san_aligned = [san_by_id[sid] for sid in shared_ids]

    token_stats = {
        "raw": _token_stats(raw_aligned, max_length, base_dir),
        "sanitized": _token_stats(san_aligned, max_length, base_dir),
    }

    # Score raw and sanitized with identical settings.
    # Full-context pass (skip_windows=True) for apples-to-apples classification metrics,
    # then optional full window pass for window comparison on both sets.
    started = time.perf_counter()
    try:
        import torch

        if torch.cuda.is_available():
            torch.cuda.reset_peak_memory_stats()
    except Exception:  # noqa: BLE001
        pass

    raw_full, _ = _score_model(
        base_dir, ckpt_path, raw_aligned, config, device_preference, "juliet_raw_full", threshold=threshold, skip_windows=True
    )
    san_full, _ = _score_model(
        base_dir, ckpt_path, san_aligned, config, device_preference, "juliet_sanitized_full", threshold=threshold, skip_windows=True
    )

    window_block: dict[str, Any]
    if skip_windows:
        window_block = {"status": "skipped", "reason": "Caller requested --skip-windows."}
    else:
        raw_win, _ = _score_model(
            base_dir, ckpt_path, raw_aligned, config, device_preference, "juliet_raw_windows", threshold=threshold, skip_windows=False
        )
        san_win, _ = _score_model(
            base_dir,
            ckpt_path,
            san_aligned,
            config,
            device_preference,
            "juliet_sanitized_windows",
            threshold=threshold,
            skip_windows=False,
        )
        window_block = {
            "status": "scored",
            "samples": len(raw_aligned),
            "threshold": threshold,
            "raw": {
                "full_context": _metric_view(raw_win),
                "overlapping_windows": raw_win.get("overlapping_windows"),
                "agreement": raw_win.get("full_context_window_agreement"),
                "localization": raw_win.get("localization"),
            },
            "sanitized": {
                "full_context": _metric_view(san_win),
                "overlapping_windows": san_win.get("overlapping_windows"),
                "agreement": san_win.get("full_context_window_agreement"),
                "localization": san_win.get("localization"),
            },
            "delta_false_positives_raw_full_vs_window": _fp_delta(raw_full, raw_win.get("overlapping_windows") or {}),
            "delta_false_negatives_raw_full_vs_window": _fn_delta(raw_full, raw_win.get("overlapping_windows") or {}),
            "delta_false_positives_sanitized_full_vs_window": _fp_delta(san_full, san_win.get("overlapping_windows") or {}),
            "delta_false_negatives_sanitized_full_vs_window": _fn_delta(san_full, san_win.get("overlapping_windows") or {}),
            "runtime_seconds": None,
            "peak_cuda_memory_mb": _peak_memory_mb(),
        }

    elapsed = time.perf_counter() - started
    if isinstance(window_block, dict) and window_block.get("status") == "scored":
        window_block["runtime_seconds"] = elapsed

    root_cause_update = {
        "confirmed_observations": [
            "Original Juliet source_code retains the same naming/comment cues used to derive labels.",
            f"Sanitized split built for {len(san_aligned)} aligned sample_ids with labels stored outside source_code.",
            f"Marker frequencies on raw secure/vulnerable rows: {_marker_frequencies(raw_aligned)}",
            f"Marker frequencies on sanitized rows (should be near-zero forbidden markers): {_marker_frequencies(san_aligned)}",
        ],
        "possible_shortcut_learning_effects": [
            "If raw metrics substantially exceed sanitized metrics, benchmark-label cues likely contributed to scores.",
            "If sanitized metrics remain poor (ROC-AUC≈0.5 or inverted), residual distribution shift / generalization failure remains.",
        ],
        "distribution_shift_hypotheses": [
            "Juliet template style is absent from training (OWASP-dominated Java).",
            "Sanitization removes cue leakage but does not create in-domain distribution match.",
        ],
        "token_truncation_effects": token_stats,
        "extraction_artifacts": [
            "Extraction wraps selected methods with class headers that historically included CWE/BadSink prose.",
            "Sanitizer neutralizes those headers for evaluation-only inputs.",
        ],
        "causal_claim_policy": (
            "Template-header cues are a confirmed contamination risk. They are a proven cause of label leakage into "
            "model inputs, but claiming they are the sole cause of ranking inversion requires the controlled "
            "raw-vs-sanitized comparison below."
        ),
    }

    report = {
        "status": "completed",
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "checkpoint": str(ckpt_path.as_posix()),
        "checkpoint_sha256": verification.get("sha256"),
        "base_model_dir": str(base_dir.as_posix()),
        "threshold": threshold,
        "threshold_source": "selected_threshold.json or historical evaluation (not Juliet-tuned)",
        "samples_aligned": len(shared_ids),
        "sanitization": {
            "records": sanitize_report.get("records"),
            "failures": sanitize_report.get("failures"),
            "destination_sha256": sanitize_report.get("destination_sha256"),
        },
        "token_stats": token_stats,
        "raw_full_context": _metric_view(raw_full),
        "sanitized_full_context": _metric_view(san_full),
        "marker_frequencies": {
            "raw": _marker_frequencies(raw_aligned),
            "sanitized": _marker_frequencies(san_aligned),
        },
        "root_cause_reassessment": root_cause_update,
        "policy": {
            "historical_evaluation_results_preserved": True,
            "juliet_not_used_for_threshold_tuning": True,
            "difficult_examples_not_deleted": True,
            "training_data_unchanged": True,
        },
        "runtime_seconds_total": elapsed,
        "peak_cuda_memory_mb": _peak_memory_mb(),
    }

    # Preserve prior raw-vs-sanitized reports if present.
    prior = out_dir / "juliet_raw_vs_sanitized.json"
    if prior.is_file():
        hist_dir = out_dir / "history"
        hist_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        prior.replace(hist_dir / f"juliet_raw_vs_sanitized_{stamp}.json")

    write_json(out_dir / "juliet_raw_vs_sanitized.json", report)
    (out_dir / "juliet_raw_vs_sanitized.md").write_text(_raw_vs_san_md(report), encoding="utf-8")
    write_json(out_dir / "juliet_window_comparison.json", window_block)
    (out_dir / "juliet_window_comparison.md").write_text(_window_md(window_block), encoding="utf-8")

    # Update root-cause reassessment file without deleting prior root-cause analysis.
    write_json(out_dir / "juliet_root_cause_reassessment.json", root_cause_update)

    assessment = {
        "status": "completed",
        "publication_ready": False,
        "executed": {
            "sanitized_dataset_build": True,
            "raw_vs_sanitized_full_context": report["status"] == "completed",
            "full_window_comparison": window_block.get("status") == "scored",
        },
        "not_executed_or_out_of_scope": [
            "Retraining on sanitized Juliet",
            "Threshold tuning on Juliet",
            "Deleting difficult Juliet samples",
        ],
        "key_metrics": {
            "raw_roc_auc": (report.get("raw_full_context") or {}).get("roc_auc"),
            "sanitized_roc_auc": (report.get("sanitized_full_context") or {}).get("roc_auc"),
            "raw_macro_f1": (report.get("raw_full_context") or {}).get("macro_f1"),
            "sanitized_macro_f1": (report.get("sanitized_full_context") or {}).get("macro_f1"),
        },
        "integrity": report["policy"],
        "conclusion": (
            "Juliet evaluation now has a sanitized track that removes labeling artifacts from model inputs. "
            "Compare raw vs sanitized ROC-AUC/macro-F1 to measure cue leakage impact. "
            "This codebase remains research-grade; it is not publication-ready as a claim of robust detection."
        ),
    }
    write_json(REPORTS_DIR / "quality_assurance" / "final_research_assessment.json", assessment)
    (REPORTS_DIR / "quality_assurance" / "final_research_assessment.md").write_text(_assessment_md(assessment, report, window_block), encoding="utf-8")
    return report


def _fp_delta(full: dict[str, Any], window_metrics: dict[str, Any]) -> int | None:
    if full.get("false_positive") is None or window_metrics.get("false_positive") is None:
        return None
    return int(window_metrics["false_positive"]) - int(full["false_positive"])


def _fn_delta(full: dict[str, Any], window_metrics: dict[str, Any]) -> int | None:
    if full.get("false_negative") is None or window_metrics.get("false_negative") is None:
        return None
    return int(window_metrics["false_negative"]) - int(full["false_negative"])


def _raw_vs_san_md(report: dict[str, Any]) -> str:
    if report.get("status") == "NOT_RUN":
        return f"# Juliet raw vs sanitized\n\nNOT_RUN: {report.get('reason')}\n"
    raw = report.get("raw_full_context") or {}
    san = report.get("sanitized_full_context") or {}
    tok = report.get("token_stats") or {}
    return f"""# Juliet raw vs sanitized

Same checkpoint, tokenizer, configuration, and validation-selected threshold ({report.get('threshold')}).
Juliet was **not** used for threshold tuning. Historical `evaluation_results.json` is preserved.

| metric | raw | sanitized |
| --- | --- | --- |
| samples | {raw.get('samples')} | {san.get('samples')} |
| accuracy | {raw.get('accuracy')} | {san.get('accuracy')} |
| precision | {raw.get('precision')} | {san.get('precision')} |
| vulnerable recall | {raw.get('vulnerable_recall')} | {san.get('vulnerable_recall')} |
| secure recall | {raw.get('secure_recall')} | {san.get('secure_recall')} |
| macro F1 | {raw.get('macro_f1')} | {san.get('macro_f1')} |
| ROC-AUC | {raw.get('roc_auc')} | {san.get('roc_auc')} |
| PR-AUC | {raw.get('pr_auc')} | {san.get('pr_auc')} |
| FPR | {raw.get('false_positive_rate')} | {san.get('false_positive_rate')} |
| FNR | {raw.get('false_negative_rate')} | {san.get('false_negative_rate')} |
| TN/FP/FN/TP | {raw.get('true_negative')}/{raw.get('false_positive')}/{raw.get('false_negative')}/{raw.get('true_positive')} | {san.get('true_negative')}/{san.get('false_positive')}/{san.get('false_negative')}/{san.get('true_positive')} |
| mean p_vuln secure | {raw.get('mean_p_vulnerable_secure')} | {san.get('mean_p_vulnerable_secure')} |
| mean p_vuln vulnerable | {raw.get('mean_p_vulnerable_vulnerable')} | {san.get('mean_p_vulnerable_vulnerable')} |

## Token lengths

- Raw: `{tok.get('raw')}`
- Sanitized: `{tok.get('sanitized')}`

## Checkpoint

- Path: `{report.get('checkpoint')}`
- SHA-256: `{report.get('checkpoint_sha256')}`
"""


def _window_md(block: dict[str, Any]) -> str:
    if block.get("status") != "scored":
        return f"# Juliet window comparison\n\nStatus: {block.get('status')}\n\n{block.get('reason') or ''}\n"
    raw = block.get("raw") or {}
    san = block.get("sanitized") or {}
    return f"""# Juliet window comparison

Full overlapping-window evaluation on all aligned Juliet records (not an 8-sample probe).

| item | raw | sanitized |
| --- | --- | --- |
| full↔window agreement | {raw.get('agreement')} | {san.get('agreement')} |
| window macro F1 | {(raw.get('overlapping_windows') or {}).get('macro_f1')} | {(san.get('overlapping_windows') or {}).get('macro_f1')} |
| localization recall | {(raw.get('localization') or {}).get('recall')} | {(san.get('localization') or {}).get('recall')} |

- ΔFP raw full→window: {block.get('delta_false_positives_raw_full_vs_window')}
- ΔFN raw full→window: {block.get('delta_false_negatives_raw_full_vs_window')}
- ΔFP sanitized full→window: {block.get('delta_false_positives_sanitized_full_vs_window')}
- ΔFN sanitized full→window: {block.get('delta_false_negatives_sanitized_full_vs_window')}
- Runtime seconds: {block.get('runtime_seconds')}
- Peak CUDA memory MB: {block.get('peak_cuda_memory_mb')}
"""


def _assessment_md(assessment: dict[str, Any], report: dict[str, Any], window_block: dict[str, Any]) -> str:
    return f"""# Final research assessment

Publication ready: **{assessment.get('publication_ready')}**

## Executed

- Sanitized Juliet dataset build: {assessment['executed']['sanitized_dataset_build']}
- Raw vs sanitized full-context eval: {assessment['executed']['raw_vs_sanitized_full_context']}
- Full overlapping-window comparison: {assessment['executed']['full_window_comparison']}

## Key metrics

`{json.dumps(assessment.get('key_metrics'), indent=2)}`

## Conclusion

{assessment.get('conclusion')}

## Integrity

`{json.dumps(assessment.get('integrity'), indent=2)}`

See also:

- `reports/evaluation/juliet_sanitization_report.md`
- `reports/evaluation/juliet_raw_vs_sanitized.md`
- `reports/evaluation/juliet_window_comparison.md`
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Run raw vs sanitized Juliet evaluation.")
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--skip-windows", action="store_true")
    args = parser.parse_args()
    report = run_juliet_sanitized_benchmark(
        checkpoint=args.checkpoint,
        device_preference=args.device,
        skip_windows=args.skip_windows,
    )
    print(
        json.dumps(
            {
                "status": report.get("status"),
                "samples": report.get("samples_aligned"),
                "raw_roc_auc": (report.get("raw_full_context") or {}).get("roc_auc"),
                "sanitized_roc_auc": (report.get("sanitized_full_context") or {}).get("roc_auc"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
