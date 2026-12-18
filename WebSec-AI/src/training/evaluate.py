"""Evaluate baselines and checkpoints on separate protocols.

The in-domain test, the cross-project hold-out, each language slice, and
Juliet are scored apart. Juliet is never averaged into the in-domain result.
A missing checkpoint is reported as not run. This module does not train.
"""

from __future__ import annotations

import argparse
import json
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import CONFIG_DIR, load_config
from src.dataset.coverage import slice_assessment
from src.device import detect_device
from src.io_utils import iter_jsonl, write_json
from src.logging_utils import get_logger
from src.model.windows import iter_line_windows, localization_from_windows
from src.model.labels import LABEL_NAMES, classify_vulnerable
from src.paths import DATA_DIR, REPORTS_DIR, ROOT, ensure_dirs
from src.training.lineage import dataset_manifest_sha256, read_bound_split, resolve_detection_threshold
from src.training.metrics import (
    binary_metrics,
    bootstrap_confidence_interval,
    expected_calibration_error,
    grouped_metrics,
    majority_label,
    mcnemar_test,
    probability_curves,
)

LOGGER = get_logger("websec.evaluate")

PROTOCOL_ROLES = {
    "in_domain": "in_domain_held_out_test",
    "cross_project": "cross_project_holdout",
    "external_juliet": "external_benchmark",
    "language_slice": "in_domain_language_slice",
    "cross_language": "alias_of_language_slice",
    "leave_one_language_out": "planned_cross_language",
}


_IDENTITY_CACHE: dict[str, tuple[float, int, dict[str, Any]]] = {}


def checkpoint_identity(path: Path, *, include_torch_meta: bool = True) -> dict[str, Any]:
    """Describe a checkpoint file without claiming evaluation was run.

    SHA-256 and torch metadata are cached by (mtime, size) so dashboards can
    poll without re-hashing multi-hundred-megabyte checkpoints every request.
    """
    if not path.is_file():
        return {"present": False, "path": str(path.as_posix()), "sha256": None, "checkpoint_metadata": None}
    stat = path.stat()
    cache_key = str(path.resolve())
    cached = _IDENTITY_CACHE.get(cache_key)
    if cached and cached[0] == stat.st_mtime and cached[1] == stat.st_size:
        return dict(cached[2])
    from src.training.checkpoint_load import CheckpointRejected, cached_sha256, is_trusted_checkpoint, load_checkpoint_payload

    digest = cached_sha256(path)
    meta = None
    if include_torch_meta:

        if not is_trusted_checkpoint(path):
            meta = {"load_error": "untrusted_path"}
        else:
            try:
                payload = load_checkpoint_payload(path, expected_sha256=digest)
                meta = {
                    "epoch": payload.get("epoch"),
                    "validation_macro_f1": payload.get("validation_macro_f1"),
                    "device": payload.get("device"),
                    "model_config": payload.get("model_config"),
                    "pooling": payload.get("pooling"),
                    "job_id": payload.get("job_id"),
                    "format": payload.get("_format"),
                }
            except CheckpointRejected as exc:
                meta = {"load_error": exc.code}
            except Exception:  # noqa: BLE001
                meta = {"load_error": "unreadable_checkpoint"}
    identity = {
        "present": True,
        "path": str(path.as_posix()),
        "size_bytes": int(stat.st_size),
        "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        "sha256": digest,
        "checkpoint_metadata": meta,
    }
    _IDENTITY_CACHE[cache_key] = (stat.st_mtime, int(stat.st_size), identity)
    return dict(identity)


def dataset_manifest_hash() -> str | None:
    return dataset_manifest_sha256()


def _runtime_config(config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge configs/train.yaml training overrides the same way training does."""
    payload = dict(config or load_config())
    train_path = CONFIG_DIR / "train.yaml"
    if train_path.is_file():
        import yaml

        overlay = yaml.safe_load(train_path.read_text(encoding="utf-8"))
        if isinstance(overlay, dict):
            payload.setdefault("training", {}).update(overlay)
    training = payload.setdefault("training", {})
    training.setdefault("max_sequence_length", 256)
    training.setdefault("window_stride_lines", 20)
    return payload


def evaluate(
    config: dict | None = None,
    include_untrained_head: bool = False,
    device_preference: str = "auto",
    *,
    checkpoint: Path | str | None = None,
    protocols_filter: list[str] | None = None,
    threshold: float | None = None,
    skip_windows: bool = False,
    require_checkpoint: bool = False,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    ensure_dirs()
    config = _runtime_config(config)
    if expected_sha256 and (protocols_filter != ["in_domain"] or threshold is not None):
        raise ValueError("A pinned evaluation requires --protocol in_domain and a bound threshold (no --threshold override).")
    min_records = int(config.get("splits", {}).get("min_score_records", 20))
    train_records = _read("train")
    all_protocols = {
        "in_domain": [] if expected_sha256 else _read("test"),
        "cross_project": _read_optional("cross_project_test"),
        "external_juliet": _read_optional("external_juliet"),
    }
    if protocols_filter:
        allowed = set(protocols_filter)
        protocols = {name: rows for name, rows in all_protocols.items() if name in allowed}
    else:
        protocols = all_protocols
    language_records = {
        language: _read_optional(f"cross_language/{language}")
        for language in ("php", "python", "javascript", "java")
    }
    majority = majority_label([int(record["label"]) for record in train_records]) if train_records else None
    training_cfg = config.get("training", {})
    output_dir = ROOT / (training_cfg.get("output_dir") or "models/finetuned/_retired_codebert_vuln")
    tuned_path = Path(checkpoint) if checkpoint else (output_dir / "best.pt")

    from src.training.checkpoint_verify import verify_checkpoint

    verification = (verify_checkpoint(tuned_path, config=config, expected_sha256=expected_sha256)
                    if expected_sha256 else verify_checkpoint(tuned_path, config=config))
    if (require_checkpoint or expected_sha256) and not verification.get("ok"):
        raise FileNotFoundError("; ".join(verification.get("errors") or ["checkpoint invalid"]))
    ckpt = verification.get("identity") or checkpoint_identity(tuned_path)
    selected_threshold = _resolve_threshold(
        threshold,
        checkpoint_sha256=verification.get("sha256"),
        config=config,
        checkpoint=tuned_path,
    )
    threshold_accepted = bool(selected_threshold.get("accepted")) and selected_threshold.get("threshold") is not None
    test_digest = None
    dataset_version = None
    if expected_sha256:
        if not threshold_accepted:
            raise ValueError(f"Pinned evaluation requires a matching validation threshold: {selected_threshold.get('errors')}")
        protocols["in_domain"], test_digest, manifest = read_bound_split(
            "test", manifest_sha256=verification["dataset_manifest_sha256"],
        )
        dataset_version = manifest.get("dataset_version")
    evaluation_id = f"eval-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    results: dict[str, Any] = {
        "evaluation_id": evaluation_id,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "model_selection": "Validation macro F1 selects checkpoints. None of these test protocols is read by training or threshold tuning.",
        "model_identity": {
            "kind": "finetuned_checkpoint" if verification.get("ok") else "missing_or_invalid_checkpoint",
            "checkpoint": ckpt,
            "verification": {
                "status": verification.get("status"),
                "ok": verification.get("ok"),
                "errors": verification.get("errors"),
                "warnings": verification.get("warnings"),
            },
            "base_model_dir": verification.get("base_model_dir"),
            "model_config": verification.get("model_config"),
            "base_input_sha256": verification.get("base_input_sha256"),
            "training_job_id": verification.get("job_id"),
            "tokenizer_identifier": str((ROOT / (training_cfg.get("base_model_dir") or "models/base/_retired_codebert_base")).as_posix()),
            "label_mapping": dict(LABEL_NAMES),
        },
        "protocol_roles": dict(PROTOCOL_ROLES),
        "classification_threshold": selected_threshold,
        "dataset_manifest_sha256": verification["dataset_manifest_sha256"] if expected_sha256 else dataset_manifest_hash(),
        "dataset_version": dataset_version,
        "test_split_sha256": test_digest,
        "checkpoint_sha256": verification.get("sha256") or ckpt.get("sha256"),
        "device_preference": device_preference,
        "protocols": {},
        "comparisons": [],
        "artifacts": {},
        "cross_language_note": (
            "protocols.language_slice scores a multilingual-trained checkpoint on language-filtered "
            "test rows. It is not leave-one-language-out. See protocols.leave_one_language_out."
        ),
    }
    if not verification.get("ok"):
        LOGGER.warning("Fine-tuned checkpoint unavailable/invalid at %s; finetuned protocols will be not_run.", tuned_path)
        if require_checkpoint:
            raise FileNotFoundError("; ".join(verification.get("errors") or ["checkpoint invalid"]))
    scored_predictions: dict[str, dict[str, list[int]]] = {}
    prediction_store: dict[str, Any] = {}
    for name, records in protocols.items():
        block, predictions = _protocol_block(
            name,
            records,
            train_records,
            majority,
            config,
            device_preference,
            include_untrained_head,
            min_records,
            require_independent=name != "external_juliet",
            checkpoint_path=tuned_path if verification.get("ok") and threshold_accepted else None,
            threshold=float(selected_threshold["threshold"]) if threshold_accepted else 0.5,
            skip_windows=skip_windows,
        )
        results["protocols"][name] = block
        if predictions:
            scored_predictions[name] = predictions
        finetuned = block.get("codebert_finetuned") or {}
        if finetuned.get("status") == "scored" and finetuned.get("prediction_arrays"):
            prediction_store[name] = {
                "model": "codebert_finetuned",
                "checkpoint_sha256": results["checkpoint_sha256"],
                "threshold": selected_threshold["threshold"],
                **finetuned["prediction_arrays"],
            }
    run_language_slice = (not protocols_filter) or ("language_slice" in protocols_filter) or ("cross_language" in protocols_filter)
    if run_language_slice:
        language_blocks = {
            language: _language_block(
                records,
                majority,
                min_records,
                config=config,
                device_preference=device_preference,
                checkpoint_path=tuned_path if verification.get("ok") and threshold_accepted else None,
                threshold=float(selected_threshold["threshold"]) if threshold_accepted else 0.5,
                skip_windows=skip_windows,
            )
            for language, records in language_records.items()
        }
        results["protocols"]["language_slice"] = language_blocks
        # Backward-compatible alias with explicit disclaimer.
        results["protocols"]["cross_language"] = {
            language: {**block, "protocol_kind": "language_slice_not_lolo"}
            for language, block in language_blocks.items()
        }
        for language, block in language_blocks.items():
            finetuned = block.get("codebert_finetuned") or {}
            if finetuned.get("status") == "scored" and finetuned.get("prediction_arrays"):
                prediction_store[f"language_slice/{language}"] = {
                    "model": "codebert_finetuned",
                    "checkpoint_sha256": results["checkpoint_sha256"],
                    "threshold": selected_threshold["threshold"],
                    **finetuned["prediction_arrays"],
                }
    from src.training.cross_language_lolo import plan_lolo_experiments

    results["protocols"]["leave_one_language_out"] = plan_lolo_experiments(min_records=min_records)
    results["comparisons"] = _comparisons(scored_predictions, protocols)
    results["future_static_analysis"] = {
        "semgrep": "not_implemented",
        "codeql": "not_implemented",
        "hybrid": "not_implemented",
    }
    if expected_sha256:
        actual = ((results["protocols"].get("in_domain") or {}).get("codebert_finetuned") or {})
        if actual.get("status") != "scored" or actual.get("checkpoint_sha256") != expected_sha256.lower():
            raise RuntimeError(f"Pinned evaluation did not score the expected checkpoint: {actual.get('reason') or actual.get('status')}")
        if _resolve_threshold(None, checkpoint_sha256=verification["sha256"], config=config,
                              checkpoint=tuned_path) != selected_threshold:
            raise RuntimeError("The validation threshold changed while the held-out evaluation was running.")
    artifact_paths = _persist_evaluation_artifacts(evaluation_id, results, prediction_store)
    results["artifacts"] = artifact_paths
    _preserve_previous_evaluation()
    write_json(REPORTS_DIR / "evaluation_results.json", results)
    _write_markdown(results)
    LOGGER.info("Wrote evaluation reports evaluation_id=%s checkpoint_sha256=%s", evaluation_id, results.get("checkpoint_sha256"))
    return results


def _resolve_threshold(
    threshold: float | None, *, checkpoint_sha256: str | None = None, config: dict[str, Any] | None = None,
    checkpoint: Path | None = None,
) -> dict[str, Any]:
    if threshold is not None:
        return {"threshold": float(threshold), "source": "cli", "criterion": "explicit", "accepted": True}
    binding = resolve_detection_threshold(checkpoint_sha256=checkpoint_sha256, config=config, checkpoint=checkpoint)
    if binding.get("accepted"):
        return {
            "threshold": float(binding["threshold"]),
            "source": "selected_threshold.json",
            "criterion": binding.get("criterion") or binding.get("name"),
            "name": binding.get("name"),
            "accepted": True,
            "validation_sha256": binding.get("validation_sha256"),
            "config_sha256": binding.get("config_sha256"),
            "dataset_manifest_sha256": binding.get("dataset_manifest_sha256"),
            "checkpoint_sha256": binding.get("checkpoint_sha256"),
            "model_version": binding.get("model_version"),
            "input_policy": binding.get("input_policy"),
            "label_mapping": binding.get("label_mapping") or dict(LABEL_NAMES),
        }
    return {
        "threshold": None,
        "source": "selected_threshold.json",
        "criterion": "rejected",
        "accepted": False,
        "errors": binding.get("errors") or ["threshold_rejected"],
    }


def _preserve_previous_evaluation() -> Path | None:
    current = REPORTS_DIR / "evaluation_results.json"
    if not current.is_file():
        return None
    history_dir = REPORTS_DIR / "evaluation_history"
    history_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = history_dir / f"evaluation_results-{stamp}.json"
    shutil.copy2(current, dest)
    return dest


def _persist_evaluation_artifacts(evaluation_id: str, results: dict[str, Any], prediction_store: dict[str, Any]) -> dict[str, str]:
    out_dir = REPORTS_DIR / "web" / "evaluations" / evaluation_id
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "report.json"
    preds_path = out_dir / "predictions.json"
    meta_path = out_dir / "metadata.json"
    write_json(report_path, results)
    write_json(preds_path, prediction_store)
    write_json(
        meta_path,
        {
            "evaluation_id": evaluation_id,
            "evaluated_at": results.get("evaluated_at"),
            "checkpoint_sha256": results.get("checkpoint_sha256"),
            "dataset_manifest_sha256": results.get("dataset_manifest_sha256"),
            "model_identity": results.get("model_identity"),
            "protocols": sorted((results.get("protocols") or {}).keys()),
        },
    )
    return {
        "report": str(report_path.as_posix()),
        "predictions": str(preds_path.as_posix()),
        "metadata": str(meta_path.as_posix()),
    }


def _protocol_block(
    name: str,
    records: list[dict[str, Any]],
    train_records: list[dict[str, Any]],
    majority: int | None,
    config: dict[str, Any],
    device_preference: str,
    include_untrained_head: bool,
    min_records: int,
    require_independent: bool,
    *,
    checkpoint_path: Path | None = None,
    threshold: float = 0.5,
    skip_windows: bool = False,
) -> tuple[dict[str, Any], dict[str, list[int]]]:
    assessment = slice_assessment(records, min_records=min_records, require_independent=require_independent)
    block: dict[str, Any] = {
        "samples": len(records),
        "assessment": assessment,
        "per_language": _slices(records, "language", min_records),
        "per_cwe": _slices(records, "cwe_id", min_records),
        "dashboard_status": "INSUFFICIENT_DATA",
    }
    predictions: dict[str, list[int]] = {}
    if not assessment["scoreable"] or majority is None:
        block["status"] = "insufficient_data"
        block["majority_class_baseline"] = _not_run("This protocol does not have enough independent labeled records to score.")
        block["codebert_trained_head"] = _not_run("Not scored. The protocol is insufficient, or the frozen-encoder head checkpoint is absent.")
        block["codebert_finetuned"] = _not_run("Not scored. The protocol is insufficient, or no fine-tuned checkpoint exists.")
        return block, predictions
    truth = [int(record["label"]) for record in records]
    majority_pred = [majority for _ in records]
    majority_confidence = [1.0 for _ in records]
    block["status"] = "scored"
    block["majority_class_baseline"] = _pack_metrics(
        truth,
        majority_pred,
        majority_confidence,
        records,
        {
            "predicted_label": majority,
            "description": "Predicts the majority label of the in-domain training split. The test split was not used to choose it.",
            "mean_latency_ms": 0.0,
        },
    )
    predictions["majority_class_baseline"] = majority_pred
    training_cfg = config.get("training", {})
    output_dir = ROOT / (training_cfg.get("output_dir") or "models/finetuned/_retired_codebert_vuln")
    base_dir = ROOT / (training_cfg.get("base_model_dir") or "models/base/_retired_codebert_base")
    head_path = output_dir / "classification_head" / "head.pt"
    tuned_path = Path(checkpoint_path) if checkpoint_path else None
    if include_untrained_head:
        block["codebert_untrained_head"] = _not_run(
            "An untrained head is not the trained-head baseline. Train with --freeze-encoder to write head.pt."
        )
    if head_path.is_file() and (base_dir / "config.json").is_file():
        scored, predicted = _try_score(
            base_dir,
            head_path,
            records,
            config,
            device_preference,
            "trained_classification_head",
            threshold=threshold,
            skip_windows=skip_windows,
        )
        block["codebert_trained_head"] = scored
        if predicted is not None:
            predictions["codebert_trained_head"] = predicted
    else:
        block["codebert_trained_head"] = _not_run(
            "No frozen-encoder checkpoint was found at classification_head/head.pt. Training was not started by evaluation."
        )
    if tuned_path is not None and tuned_path.is_file() and (base_dir / "config.json").is_file():
        scored, predicted = _try_score(
            base_dir,
            tuned_path,
            records,
            config,
            device_preference,
            "finetuned_checkpoint",
            threshold=threshold,
            skip_windows=skip_windows,
        )
        block["codebert_finetuned"] = scored
        if predicted is not None:
            predictions["codebert_finetuned"] = predicted
            block["dashboard_status"] = "EVALUATED"
    else:
        block["codebert_finetuned"] = _not_run(
            "No fine-tuned checkpoint was found or verification failed. Refusing to substitute another model."
        )
        block["dashboard_status"] = "NOT_EVALUATED"
    if name == "external_juliet":
        block["merge_policy"] = "These figures are not merged with the in-domain test."
        block["external_dataset"] = {
            "origin": "NIST SARD / Juliet Java test suite subset",
            "language": "java",
            "used_in_training": False,
            "limitations": "Java-only external probe; label mapping follows project Juliet ingestion.",
        }
    return block, predictions


def _language_block(
    records: list[dict[str, Any]],
    majority: int | None,
    min_records: int,
    *,
    config: dict[str, Any] | None = None,
    device_preference: str = "auto",
    checkpoint_path: Path | None = None,
    threshold: float = 0.5,
    skip_windows: bool = False,
) -> dict[str, Any]:
    assessment = slice_assessment(records, min_records=min_records, require_independent=True)
    synthetic = sum(
        1
        for r in records
        if str(r.get("source", "")).startswith("synthetic")
        or r.get("synthetic") is True
        or str(r.get("provenance_type")) == "synthetic"
    )
    vulnerable = sum(1 for r in records if int(r.get("label", 0)) == 1)
    block: dict[str, Any] = {
        "samples": len(records),
        "vulnerable_samples": vulnerable,
        "secure_samples": len(records) - vulnerable,
        "synthetic_samples": synthetic,
        "non_synthetic_samples": len(records) - synthetic,
        "assessment": assessment,
        "protocol_kind": "language_slice_not_lolo",
        "dashboard_status": "INSUFFICIENT_DATA",
    }
    if not assessment["scoreable"] or majority is None:
        block["status"] = "insufficient_data"
        block["metrics"] = None
        block["codebert_finetuned"] = _not_run("Language slice is not eligible for scoring.")
        block["assessment_reason"] = "; ".join(assessment.get("reasons") or []) or "insufficient_data"
        return block
    truth = [int(record["label"]) for record in records]
    predicted = [majority for _ in records]
    block["status"] = "scored"
    block["metrics"] = _pack_metrics(
        truth,
        predicted,
        [1.0 for _ in records],
        records,
        {"predicted_label": majority, "model": "majority_class_baseline"},
    )
    block["majority_class_baseline"] = block["metrics"]
    config = config or {}
    training_cfg = config.get("training", {})
    output_dir = ROOT / (training_cfg.get("output_dir") or "models/finetuned/_retired_codebert_vuln")
    base_dir = ROOT / (training_cfg.get("base_model_dir") or "models/base/_retired_codebert_base")
    tuned_path = Path(checkpoint_path) if checkpoint_path else None
    if tuned_path is not None and tuned_path.is_file() and (base_dir / "config.json").is_file():
        scored, predicted = _try_score(
            base_dir,
            tuned_path,
            records,
            config,
            device_preference,
            "finetuned_checkpoint",
            threshold=threshold,
            skip_windows=skip_windows,
        )
        block["codebert_finetuned"] = scored
        if predicted is None:
            block["dashboard_status"] = "NOT_EVALUATED"
            block["assessment_reason"] = scored.get("reason") or "checkpoint_rejected"
        else:
            block["dashboard_status"] = "EVALUATED"
            block["assessment_reason"] = "language_slice_scored"
    else:
        block["codebert_finetuned"] = _not_run(
            "No fine-tuned checkpoint was found for this eligible language slice."
        )
        block["dashboard_status"] = "NOT_EVALUATED"
        block["assessment_reason"] = "missing_checkpoint"
    return block


def _slices(records: list[dict[str, Any]], field: str, min_records: int) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        grouped.setdefault(str(record[field]), []).append(record)
    report = {}
    for key, rows in sorted(grouped.items()):
        assessment = slice_assessment(rows, min_records=min_records, require_independent=True)
        report[key] = {"assessment": assessment}
    return report


def _pack_metrics(
    truth: list[int],
    predicted: list[int],
    confidences: list[float],
    records: list[dict[str, Any]],
    extra: dict[str, Any],
    *,
    positive_probabilities: list[float] | None = None,
) -> dict[str, Any]:
    metrics = binary_metrics(truth, predicted)
    metrics.update(extra)
    metrics["secure_recall"] = metrics.get("specificity")
    metrics["vulnerable_recall"] = metrics.get("recall")
    pred_classes = sorted({int(v) for v in predicted}) if predicted else []
    metrics["predicted_label_counts"] = {
        "secure": sum(1 for value in predicted if int(value) == 0),
        "vulnerable": sum(1 for value in predicted if int(value) == 1),
    }
    metrics["one_class_prediction"] = len(pred_classes) <= 1
    metrics["per_language"] = grouped_metrics(records, predicted, "language", min_samples=20)
    metrics["per_cwe"] = grouped_metrics(records, predicted, "cwe_id", min_samples=20)
    metrics["calibration"] = expected_calibration_error(truth, predicted, confidences)
    metrics["bootstrap_macro_f1"] = bootstrap_confidence_interval(truth, predicted, metric="macro_f1", seed=42)
    if positive_probabilities is not None and len(positive_probabilities) == len(truth):
        curves = probability_curves(truth, positive_probabilities)
        metrics["roc_auc"] = curves.get("roc_auc")
        metrics["average_precision"] = curves.get("average_precision")
        metrics["pr_auc"] = curves.get("average_precision")
        metrics["probability_curves"] = curves
        metrics["label_counts"] = {
            "secure": sum(1 for value in truth if int(value) == 0),
            "vulnerable": sum(1 for value in truth if int(value) == 1),
        }
        # Keep arrays for UI without source code.
        metrics["prediction_arrays"] = {
            "sample_ids": [str(record.get("sample_id")) for record in records],
            "y_true": [int(v) for v in truth],
            "y_pred": [int(v) for v in predicted],
            "p_vulnerable": [float(v) for v in positive_probabilities],
            "p_secure": [float(1.0 - v) for v in positive_probabilities],
            "confidence_predicted_class": [float(v) for v in confidences],
        }
    else:
        metrics["roc_auc"] = None
        metrics["average_precision"] = None
        metrics["pr_auc"] = None
        metrics["probability_curves"] = {
            "status": "unavailable",
            "reason": "Vulnerable-class probabilities were not supplied.",
        }
    return metrics


def _try_score(
    base_dir: Path,
    checkpoint: Path,
    records: list[dict[str, Any]],
    config: dict[str, Any],
    device_preference: str,
    kind: str,
    *,
    threshold: float = 0.5,
    skip_windows: bool = False,
) -> tuple[dict[str, Any], list[int] | None]:
    """Score a checkpoint, or record a rejection without aborting the other models."""
    from src.training.checkpoint_load import CheckpointRejected

    try:
        return _score_model(
            base_dir,
            checkpoint,
            records,
            config,
            device_preference,
            kind,
            threshold=threshold,
            skip_windows=skip_windows,
        )
    except CheckpointRejected as exc:
        return _not_run("; ".join(exc.errors)), None


def _score_model(
    base_dir: Path,
    checkpoint: Path,
    records: list[dict[str, Any]],
    config: dict[str, Any],
    device_preference: str,
    kind: str,
    *,
    threshold: float = 0.5,
    skip_windows: bool = False,
) -> tuple[dict[str, Any], list[int]]:
    import torch
    from transformers import AutoModel

    from src.model.classifier import build_classifier
    from src.model.tokenizer import CodeTokenizer

    device_info = detect_device(device_preference)
    device = torch.device(device_info["device"])
    max_length = int(config["training"]["max_sequence_length"])
    stride = int(config["training"].get("window_stride_lines", 20))
    from src.training.checkpoint_load import CheckpointRejected, cached_sha256, get_cached_payload

    scored_digest = cached_sha256(checkpoint)
    payload = get_cached_payload(scored_digest)
    if payload is None:
        from src.training.checkpoint_verify import verify_checkpoint

        report = verify_checkpoint(checkpoint, config=config, expected_sha256=scored_digest)
        if not report.get("ok"):
            raise CheckpointRejected(list(report.get("errors") or ["checkpoint verification failed"]), code="invalid")
        payload = get_cached_payload(str(report.get("sha256")))
    if not payload or "model_state" not in payload:
        raise CheckpointRejected(["Verified checkpoint weights were not available."], code="invalid")
    tokenizer = CodeTokenizer(str(base_dir), max_length=max_length, local_files_only=True)
    model = build_classifier(AutoModel.from_pretrained(base_dir, local_files_only=True), dropout=0.0)
    model.load_state_dict(payload["model_state"])
    model.to(device)
    model.eval()
    predictions: list[int] = []
    confidences: list[float] = []
    positive_probabilities: list[float] = []
    window_predictions: list[int] = []
    localized = 0
    vulnerable = 0
    latencies: list[float] = []
    with torch.no_grad():
        for record in records:
            encoded = tokenizer.encode(record["source_code"], max_length=max_length)
            input_ids = torch.tensor([encoded.input_ids], device=device)
            attention = torch.tensor([encoded.attention_mask], device=device)
            started = time.perf_counter()
            logits = model(input_ids=input_ids, attention_mask=attention)
            probabilities = torch.softmax(logits, dim=-1)[0]
            p_vuln = float(probabilities[1].item())
            choice = classify_vulnerable(p_vuln, threshold)
            latencies.append((time.perf_counter() - started) * 1000)
            predictions.append(choice)
            confidences.append(float(probabilities[choice].item()))
            positive_probabilities.append(p_vuln)
            if skip_windows:
                window_predictions.append(choice)
                continue
            windows = iter_line_windows(record["source_code"], tokenizer, max_length, stride)
            window_scores: list[tuple[int, float]] = []
            for window in windows:
                window_encoded = tokenizer.encode(window["text"], None, max_length, pad=True)
                window_logits = model(
                    input_ids=torch.tensor([window_encoded.input_ids], device=device),
                    attention_mask=torch.tensor([window_encoded.attention_mask], device=device),
                )
                window_probability = torch.softmax(window_logits, dim=-1)[0]
                p_window = float(window_probability[1].item())
                window_scores.append((classify_vulnerable(p_window, threshold), p_window))
            if window_scores:
                best = max(range(len(window_scores)), key=lambda index: window_scores[index][1])
                window_predictions.append(window_scores[best][0])
                positive = [index for index, (label, _score) in enumerate(window_scores) if label == 1]
            else:
                window_predictions.append(choice)
                positive = []
            if int(record["label"]) == 1:
                vulnerable += 1
                if localization_from_windows(windows, record.get("code_location"), positive):
                    localized += 1
    truth = [int(record["label"]) for record in records]
    scored_identity = checkpoint_identity(checkpoint)
    if scored_identity.get("sha256") != scored_digest:
        raise CheckpointRejected(["The checkpoint changed during scoring."], code="hash_mismatch")
    metrics = _pack_metrics(
        truth,
        predictions,
        confidences,
        records,
        {
            "status": "scored",
            "kind": kind,
            "device": device_info,
            "pooling": model.pooling,
            "classification_threshold": float(threshold),
            "mean_latency_ms": sum(latencies) / len(latencies) if latencies else None,
            "checkpoint": str(checkpoint),
            "checkpoint_sha256": scored_digest,
            "checkpoint_identity": scored_identity,
            "full_context": binary_metrics(truth, predictions),
            "overlapping_windows": (
                {"status": "skipped"} if skip_windows else binary_metrics(truth, window_predictions)
            ),
            "full_context_window_agreement": (
                None
                if skip_windows
                else (
                    sum(int(left == right) for left, right in zip(predictions, window_predictions)) / len(predictions)
                    if predictions
                    else None
                )
            ),
            "localization": {
                "vulnerable_records": vulnerable,
                "hits": localized,
                "recall": (localized / vulnerable) if vulnerable else None,
                "skipped": skip_windows,
            },
        },
        positive_probabilities=positive_probabilities,
    )
    return metrics, predictions


def _comparisons(scored: dict[str, dict[str, list[int]]], protocols: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    rows = []
    for name, predictions in scored.items():
        truth = [int(record["label"]) for record in protocols[name]]
        names = [key for key in ("majority_class_baseline", "codebert_trained_head", "codebert_finetuned") if key in predictions]
        for index, left_name in enumerate(names):
            for right_name in names[index + 1 :]:
                rows.append(
                    {
                        "protocol": name,
                        "first": left_name,
                        "second": right_name,
                        **mcnemar_test(truth, predictions[left_name], predictions[right_name]),
                    }
                )
    if not rows:
        rows.append({"status": "not_run", "reason": "Fewer than two scored predictors are available, so no paired comparison was computed."})
    return rows


def _not_run(reason: str) -> dict[str, Any]:
    return {"status": "not_run", "reason": reason}


def _read(name: str) -> list[dict[str, Any]]:
    path = DATA_DIR / "splits" / f"{name}.jsonl"
    if not path.is_file():
        raise FileNotFoundError(f"Missing {path}. Run python -m src.dataset.split first.")
    return [record for _, record, error in iter_jsonl(path) if record and not error]


def _read_optional(name: str) -> list[dict[str, Any]]:
    path = DATA_DIR / "splits" / f"{name}.jsonl"
    if not path.is_file():
        return []
    return [record for _, record, error in iter_jsonl(path) if record and not error]


def _write_markdown(results: dict[str, Any]) -> None:
    lines = [
        "# Evaluation report",
        "",
        results["model_selection"],
        "",
        "In-domain, cross-project, cross-language, and Juliet results are separate. They are not averaged.",
        "A protocol with too little independent data is marked insufficient and is not given a headline score.",
        "No result here claims that a model outperforms Semgrep, CodeQL, or any other tool.",
        "",
    ]
    for name in ("in_domain", "cross_project", "external_juliet"):
        block = results["protocols"].get(name)
        lines.extend([f"## {name.replace('_', ' ').title()}", ""])
        if not isinstance(block, dict):
            lines.append("Not included in this evaluation run.")
        else:
            lines.extend(_block_lines(block))
        lines.append("")
    lines.extend(["## Cross-language slices", ""])
    cross_language = results["protocols"].get("cross_language")
    if not isinstance(cross_language, dict):
        lines.append("Language slices were not included in this evaluation run.")
    else:
        for language, block in cross_language.items():
            status = block["status"]
            reasons = "; ".join(block["assessment"]["reasons"]) or "scoreable"
            lines.append(f"- {language}: {status}. Records {block['samples']}. {reasons}")
    lines.extend(["", "## Paired comparisons", ""])
    for row in results["comparisons"]:
        if row.get("status") != "computed":
            lines.append(f"- Not computed. {row.get('reason', '')}")
        else:
            lines.append(
                f"- {row['protocol']}: {row['first']} versus {row['second']}. "
                f"McNemar p-value {row['p_value']:.4f}."
            )
    lines.extend(
        [
            "",
            "## Future comparisons",
            "",
            "Semgrep, CodeQL, and a hybrid comparison are not implemented. No superiority claim is made.",
            "",
        ]
    )
    (REPORTS_DIR / "evaluation_report.md").write_text("\n".join(lines), encoding="utf-8")


def _block_lines(block: dict[str, Any]) -> list[str]:
    if block.get("status") != "scored":
        reasons = "; ".join(block.get("assessment", {}).get("reasons", []))
        return [f"Not scored. {reasons or block.get('majority_class_baseline', {}).get('reason', '')}"]
    majority = block["majority_class_baseline"]
    interval = majority.get("bootstrap_macro_f1") or {}
    lines = [
        f"- Majority label: {majority.get('predicted_label')}",
        f"- Accuracy: {majority['accuracy']:.4f}",
        f"- Precision: {majority['precision']:.4f}",
        f"- Recall: {majority['recall']:.4f}",
        f"- Macro F1: {majority['macro_f1']:.4f}",
        f"- Macro F1 95% bootstrap interval: {interval.get('low')} to {interval.get('high')}",
        f"- Calibration ECE: {majority['calibration']['ece']}",
        f"- Confusion matrix: {majority['confusion_matrix']['matrix']}",
    ]
    for model_name in ("codebert_trained_head", "codebert_finetuned"):
        model = block[model_name]
        if model.get("status") != "scored":
            lines.append(f"- {model_name}: not run. {model.get('reason', '')}")
        else:
            lines.append(
                f"- {model_name}: macro F1 {model['macro_f1']:.4f}. "
                f"Window agreement {model.get('full_context_window_agreement')}. "
                f"Localization recall {model.get('localization', {}).get('recall')}."
            )
    return lines


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate WebSec-AI baselines and trained checkpoints.")
    parser.add_argument("--config", default=None)
    parser.add_argument("--include-untrained-head", action="store_true")
    parser.add_argument("--device", default="auto")
    parser.add_argument("--checkpoint", default=None, help="Path to fine-tuned checkpoint (.pt).")
    parser.add_argument(
        "--protocol",
        action="append",
        default=None,
        help="Protocol to run (repeatable): in_domain, cross_project, external_juliet, language_slice.",
    )
    parser.add_argument("--threshold", type=float, default=None, help="Vulnerable-class probability threshold.")
    parser.add_argument("--skip-windows", action="store_true", help="Skip overlapping-window localization scoring.")
    parser.add_argument("--require-checkpoint", action="store_true", help="Fail if checkpoint verification fails.")
    parser.add_argument("--expected-sha256", help="Pin an in-domain evaluation to a checkpoint and its bound test split.")
    args = parser.parse_args()
    config = _runtime_config(load_config(Path(args.config)) if args.config else None)
    results = evaluate(
        config,
        include_untrained_head=args.include_untrained_head,
        device_preference=args.device,
        checkpoint=args.checkpoint,
        protocols_filter=args.protocol,
        threshold=args.threshold,
        skip_windows=args.skip_windows,
        require_checkpoint=args.require_checkpoint,
        expected_sha256=args.expected_sha256,
    )
    in_domain = (results.get("protocols") or {}).get("in_domain") or {}
    finetuned = in_domain.get("codebert_finetuned") or {}
    print(
        json.dumps(
            {
                "evaluation_id": results.get("evaluation_id"),
                "checkpoint_sha256": results.get("checkpoint_sha256"),
                "threshold": (results.get("classification_threshold") or {}).get("threshold"),
                "in_domain_status": in_domain.get("status"),
                "finetuned_status": finetuned.get("status"),
                "finetuned_macro_f1": finetuned.get("macro_f1"),
                "finetuned_recall": finetuned.get("recall"),
                "false_negative": finetuned.get("false_negative"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
