"""Read-only aggregations for the research console."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import CONFIG_DIR, default_training_epochs, load_config
from src.paths import DATA_DIR, REPORTS_DIR, ROOT
from src.web.redact import to_public_path
from src.training.evaluate import checkpoint_identity, dataset_manifest_hash
from src.training.readiness import write_readiness_report


def status_payload() -> dict[str, Any]:
    config = load_config()
    readiness = write_readiness_report(config, persist=False)
    completion = _read_json(REPORTS_DIR / "dataset_completion_report.json")
    train_summary = _read_json(REPORTS_DIR / "training_summary.json")
    base_dir = ROOT / config["training"]["base_model_dir"]
    output_dir = ROOT / config["training"]["output_dir"]
    best_pt = output_dir / "best.pt"
    head_pt = output_dir / "classification_head" / "head.pt"
    return {
        "readiness": readiness,
        "completion": {
            "initial_finetune_ready": (completion.get("acceptance") or {}).get("initial_finetune_ready"),
            "multilingual_claim_ready": (completion.get("acceptance") or {}).get("multilingual_claim_ready"),
            "validated_records": completion.get("validated_records"),
            "split_counts": completion.get("split_counts"),
            "train_language_counts": completion.get("train_language_counts"),
            "train_verified_non_synthetic_by_language": completion.get("train_verified_non_synthetic_by_language"),
            "remaining_note": "See reports/dataset_completion_verdict.md for cell-level gaps.",
        }
        if completion
        else None,
        "checkpoints": {
            "pretrained_present": (base_dir / "config.json").is_file(),
            "pretrained_dir": to_public_path(base_dir),
            "finetuned_best_present": best_pt.is_file(),
            "finetuned_best_path": to_public_path(best_pt),
            "frozen_head_present": head_pt.is_file(),
            "frozen_head_path": to_public_path(head_pt),
            "output_dir": to_public_path(output_dir),
        },
        "last_training_summary": train_summary,
        "train_config": _train_config_view(config),
        "evaluation_freshness": evaluation_freshness(config),
        "gpu_inventory": _gpu_inventory(),
        "sft_training": _sft_training_view(),
    }


def dataset_summary() -> dict[str, Any]:
    completion = _read_json(REPORTS_DIR / "dataset_completion_report.json") or {}
    matrix_path = REPORTS_DIR / "language_cwe_coverage_matrix.csv"
    source_path = REPORTS_DIR / "source_split_matrix.csv"
    verdict = ""
    verdict_path = REPORTS_DIR / "dataset_completion_verdict.md"
    if verdict_path.is_file():
        verdict = verdict_path.read_text(encoding="utf-8")
    return {
        "validated_records": completion.get("validated_records"),
        "split_counts": completion.get("split_counts"),
        "train_language_counts": completion.get("train_language_counts"),
        "train_cwe_counts": completion.get("train_cwe_counts"),
        "train_verified_non_synthetic_by_language": completion.get("train_verified_non_synthetic_by_language"),
        "language_cwe_matrix": _read_csv(matrix_path),
        "source_split_matrix": _read_csv(source_path),
        "acceptance": completion.get("acceptance"),
        "verdict_markdown": verdict,
        "source_collection": _read_json(REPORTS_DIR / "source_collection_summary.json"),
    }


def evaluation_freshness(config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compare on-disk checkpoint identity against the latest evaluation report."""
    config = config or load_config()
    output_dir = ROOT / config["training"]["output_dir"]
    best = output_dir / "best.pt"
    train_summary = _read_json(REPORTS_DIR / "training_summary.json") or {}
    eval_path = REPORTS_DIR / "evaluation_results.json"
    results = _read_json(eval_path) if eval_path.is_file() else None
    report_sha = None
    evaluation_id = None
    evaluated_at = None
    report_manifest = None
    finetuned_status = None
    report_ckpt = {}
    if results:
        evaluation_id = results.get("evaluation_id")
        evaluated_at = results.get("evaluated_at")
        report_ckpt = ((results.get("model_identity") or {}).get("checkpoint") or {})
        report_sha = results.get("checkpoint_sha256") or report_ckpt.get("sha256")
        report_manifest = results.get("dataset_manifest_sha256")
        in_domain = (results.get("protocols") or {}).get("in_domain") or {}
        finetuned_status = (in_domain.get("codebert_finetuned") or {}).get("status")

    present = best.is_file()
    current_sha = None
    ckpt_meta = None
    ckpt_path = to_public_path(best) if present else None
    if present:
        stat = best.stat()
        # Fast path: reuse report hash when size/mtime still match the evaluated file.
        same_file = (
            report_sha
            and report_ckpt.get("size_bytes") == int(stat.st_size)
            and report_ckpt.get("modified_at")
            == datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        )
        if same_file:
            current_sha = report_sha
            ckpt_meta = report_ckpt.get("checkpoint_metadata")
        else:
            ckpt = checkpoint_identity(best)
            current_sha = ckpt.get("sha256")
            ckpt_meta = ckpt.get("checkpoint_metadata")
            ckpt_path = to_public_path(ckpt.get("path"))

    current_job = train_summary.get("job_id") or (ckpt_meta or {}).get("job_id")
    current_manifest = dataset_manifest_hash()
    stale = False
    reasons: list[str] = []
    if not present:
        reasons.append("Fine-tuned checkpoint is missing.")
    elif results is None:
        stale = True
        reasons.append("No evaluation report exists for the current checkpoint.")
    else:
        if current_sha and report_sha and current_sha != report_sha:
            stale = True
            reasons.append("Evaluation required — model or dataset changed.")
        if current_sha and not report_sha:
            stale = True
            reasons.append("Evaluation required — model or dataset changed.")
        if finetuned_status != "scored" and present:
            stale = True
            reasons.append("Evaluation required — model or dataset changed.")
        if current_manifest and report_manifest and current_manifest != report_manifest:
            stale = True
            reasons.append("Evaluation required — model or dataset changed.")
    message = reasons[0] if reasons else "Evaluation report matches the current checkpoint."
    return {
        "latest_training_job_id": current_job,
        "latest_checkpoint_sha256": current_sha,
        "latest_checkpoint_path": ckpt_path,
        "checkpoint_present": present,
        "latest_evaluation_id": evaluation_id,
        "evaluated_at": evaluated_at,
        "evaluation_checkpoint_sha256": report_sha,
        "dataset_manifest_sha256": current_manifest,
        "evaluation_dataset_manifest_sha256": report_manifest,
        "finetuned_status": finetuned_status,
        "stale": stale,
        "message": message,
        "reasons": reasons,
        "checkpoint_metadata": ckpt_meta,
    }


def latest_evaluation() -> dict[str, Any]:
    path = REPORTS_DIR / "evaluation_results.json"
    freshness = evaluation_freshness()
    if not path.is_file():
        return {
            "present": False,
            "message": "No evaluation_results.json yet. Run evaluation from the Evaluate page.",
            "freshness": freshness,
        }
    payload = _read_json(path) or {}
    lolo_plan = _read_json(REPORTS_DIR / "evaluation" / "cross_language_lolo_plan.json")
    juliet_diag = _read_json(REPORTS_DIR / "evaluation" / "juliet_external_diagnostics.json")
    leakage = _read_json(REPORTS_DIR / "evaluation" / "cross_project_leakage_audit.json")
    return {
        "present": True,
        "path": to_public_path(path),
        "results": payload,
        "freshness": freshness,
        "evaluation_id": payload.get("evaluation_id"),
        "checkpoint_sha256": payload.get("checkpoint_sha256"),
        "model_identity": payload.get("model_identity"),
        "lolo_plan": lolo_plan,
        "juliet_diagnostics": juliet_diag,
        "cross_project_leakage_audit": leakage,
    }


def detect_checkpoint_choice(config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = config or load_config()
    base_dir = ROOT / config["training"]["base_model_dir"]
    output_dir = ROOT / config["training"]["output_dir"]
    best = output_dir / "best.pt"
    head = output_dir / "classification_head" / "head.pt"
    if best.is_file():
        identity = checkpoint_identity(best)
        return {
            "mode": "finetuned",
            "base_dir": str(base_dir),
            "checkpoint": str(best),
            "checkpoint_sha256": identity.get("sha256"),
            "message": "Using fine-tuned checkpoint best.pt.",
        }
    if head.is_file():
        return {
            "mode": "frozen_head",
            "base_dir": str(base_dir),
            "checkpoint": str(head),
            "message": "Using frozen-encoder classification head. Full fine-tune checkpoint is absent.",
        }
    return {
        "mode": "unavailable",
        "base_dir": str(base_dir),
        "checkpoint": None,
        "message": (
            "No fine-tuned checkpoint found. Detect is disabled until training produces "
            "models/finetuned/codebert-vuln/best.pt (or classification_head/head.pt). "
            "The pretrained base alone is not treated as a security classifier."
        ),
    }


def _train_config_view(config: dict[str, Any]) -> dict[str, Any]:
    training = dict(config.get("training") or {})
    train_path = CONFIG_DIR / "train.yaml"
    if train_path.is_file():
        import yaml

        overlay = yaml.safe_load(train_path.read_text(encoding="utf-8"))
        if isinstance(overlay, dict):
            training.update(overlay)
    if (epochs := default_training_epochs(config)) is not None:
        training["epochs"] = epochs
    keys = [
        "learning_rate",
        "epochs",
        "batch_size",
        "weight_decay",
        "early_stopping_patience",
        "early_stopping_metric",
        "max_sequence_length",
        "freeze_encoder",
        "seed",
        "base_model_dir",
        "output_dir",
    ]
    return {key: training.get(key) for key in keys}


def _gpu_inventory() -> dict[str, Any]:
    try:
        from src.web.resources import sample_resources

        sample = sample_resources("auto")
        return {
            "cuda_available": bool((sample.get("gpu") or {}).get("available")),
            "gpus": sample.get("gpus") or [],
            "primary": sample.get("gpu"),
        }
    except Exception as exc:
        return {"cuda_available": False, "gpus": [], "primary": None, "error": str(exc)}


def _sft_training_view() -> dict[str, Any]:
    experiments_dir = ROOT / "research" / "configs" / "experiments"
    defaults = [
        "qwen35_9b_combined_sft_h200.yaml",
        "qwen35_9b_knowledge_sft_h200.yaml",
        "qwen35_9b_expansion_sft_h200.yaml",
        "qwen35_9b_combined_sft_pilot_5080.yaml",
    ]
    options: list[dict[str, Any]] = []
    for name in defaults:
        path = experiments_dir / name
        rel = f"research/configs/experiments/{name}"
        options.append({"id": name, "path": rel, "present": path.is_file()})
    if experiments_dir.is_dir():
        for path in sorted(experiments_dir.glob("qwen35_*_h200.yaml")):
            rel = f"research/configs/experiments/{path.name}"
            if not any(opt["path"] == rel for opt in options):
                options.append({"id": path.name, "path": rel, "present": True})
    model_dir = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
    default_epochs = 2
    default_cfg = ROOT / "research" / "configs" / "experiments" / "qwen35_9b_combined_sft_h200.yaml"
    if default_cfg.is_file():
        try:
            import yaml

            loaded = yaml.safe_load(default_cfg.read_text(encoding="utf-8")) or {}
            default_epochs = int(((loaded.get("training") or {}).get("num_train_epochs")) or default_epochs)
        except Exception:
            pass
    return {
        "default_pipeline": "qwen_sft",
        "default_config": "research/configs/experiments/qwen35_9b_combined_sft_h200.yaml",
        "default_epochs": default_epochs,
        "configs": options,
        "base_model_present": (model_dir / "config.json").is_file(),
        "base_model_dir": to_public_path(model_dir),
        "launch": "torchrun --nproc_per_node=2 (when 2+ CUDA devices)",
    }


def model_detail() -> dict[str, Any]:
    """Fine-tune identity, validation metrics, and current threshold binding."""
    from src.web.jobs import checkpoint_metadata

    files = checkpoint_metadata()
    summary = _read_json(REPORTS_DIR / "training_summary.json") or {}
    best_epoch = summary.get("best_epoch")
    epochs = []
    for item in summary.get("history") or []:
        if not isinstance(item, dict) or item.get("kind") != "epoch":
            continue
        validation = item.get("validation") if isinstance(item.get("validation"), dict) else {}
        epoch = item.get("epoch")
        epochs.append({
            "epoch": epoch,
            "selected": epoch == best_epoch,
            "train_loss": item.get("epoch_mean_train_loss"),
            "validation_loss": item.get("validation_loss"),
            "accuracy": validation.get("accuracy"),
            "precision": validation.get("precision"),
            "recall": validation.get("recall"),
            "f1": validation.get("f1"),
            "macro_f1": validation.get("macro_f1"),
            "samples": validation.get("samples"),
            "true_negative": validation.get("true_negative"),
            "false_positive": validation.get("false_positive"),
            "false_negative": validation.get("false_negative"),
            "true_positive": validation.get("true_positive"),
        })
    device = summary.get("device") if isinstance(summary.get("device"), dict) else {}
    peak = summary.get("peak_memory") if isinstance(summary.get("peak_memory"), dict) else {}
    truncation = summary.get("truncation_summary") if isinstance(summary.get("truncation_summary"), dict) else {}
    return {
        "present": bool((files.get("best") or {}).get("present")),
        "checkpoint": files.get("best"),
        "last_checkpoint": files.get("last"),
        "pretrained_present": files.get("pretrained_present"),
        "threshold": _threshold_record(),
        "run": {
            "job_id": summary.get("job_id"),
            "status": summary.get("status"),
            "mode": summary.get("mode"),
            "best_epoch": best_epoch,
            "best_validation_macro_f1": summary.get("best_validation_macro_f1"),
            "duration_seconds": summary.get("duration_seconds"),
            "device": device.get("device"),
            "gpu_name": device.get("gpu_name"),
            "freeze_encoder": summary.get("freeze_encoder"),
            "pooling": summary.get("pooling"),
            "train_records": summary.get("train_records"),
            "validation_records": summary.get("validation_records"),
            "optimizer_steps": summary.get("optimizer_steps"),
            "early_stopped": summary.get("early_stopped"),
            "pretrained_checkpoint_unchanged": summary.get("pretrained_checkpoint_unchanged"),
            "peak_allocated_bytes": peak.get("peak_allocated_bytes"),
            "max_sequence_length": truncation.get("max_length"),
            "truncated_records": summary.get("truncated_records"),
            "note": summary.get("note"),
        } if summary else None,
        "epochs": epochs,
        "config": _train_config_view(load_config()),
        "limitations": [
            "Validation macro F1 selected the checkpoint. The test split was not used for that choice.",
            "The recorded threshold is usable only when its binding matches the current checkpoint and validation inputs.",
            "The training history is a separate record; an older checkpoint may not embed a training job ID.",
            "A model score does not confirm a vulnerability.",
        ],
    }


def _threshold_record() -> dict[str, Any]:
    from src.training.checkpoint_load import cached_sha256
    from src.training.lineage import resolve_detection_threshold

    path = REPORTS_DIR / "selected_threshold.json"
    if not path.is_file():
        return {"present": False, "message": "No bound threshold file is recorded."}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"present": False, "message": "selected_threshold.json is corrupt."}
    if not isinstance(raw, dict):
        return {"present": False, "message": "selected_threshold.json is not an object."}
    keys = (
        "name",
        "threshold",
        "criterion",
        "checkpoint_sha256",
        "split",
        "validation_sample_count",
        "validation_sha256",
        "model_version",
        "calibrated_at",
        "input_policy",
        "label_mapping",
        "binding_note",
    )
    checkpoint = ROOT / load_config()["training"]["output_dir"] / "best.pt"
    current_sha = None
    errors = ["checkpoint_missing"]
    if checkpoint.is_file():
        try:
            current_sha = cached_sha256(checkpoint)
            binding = resolve_detection_threshold(checkpoint_sha256=current_sha, artifact_path=path)
            errors = binding["errors"]
        except (OSError, ValueError):
            errors = ["binding_unreadable"]
    return {
        "present": True, **{key: raw.get(key) for key in keys},
        "accepted": not errors, "errors": errors, "current_checkpoint_sha256": current_sha,
    }


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))
