"""Fine-tune CodeBERT or train only its classification head.

Running this module is explicit. Setup and dataset preparation do not call it.
The original pretrained checkpoint under models/base is never overwritten.
Checkpoint selection reads the validation split and does not read the test split.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path
from typing import Any

import numpy as np

from src.config import CONFIG_DIR, default_training_epochs, load_config
from src.device import configure_training_device, select_training_device
from src.io_utils import iter_jsonl, write_json, write_jsonl
from src.logging_utils import get_logger
from src.model.classifier import build_classifier
from src.model.tokenizer import CodeTokenizer
from src.model.windows import preserve_region
from src.paths import DATA_DIR, REPORTS_DIR, ROOT, ensure_dirs
from src.training.metrics import binary_metrics, class_weights
from src.training.optim import finalize_accumulated_window, optimizer_step_count
from src.training.progress import (
    append_event,
    append_history,
    archive_experiment,
    compute_progress,
    empty_progress,
    estimate_remaining,
    write_progress,
)
from src.training.reproducibility import build_reproducibility, file_hashes

LOGGER = get_logger("websec.train")


def train(
    config: dict | None = None,
    max_steps: int | None = None,
    device_preference: str | None = None,
    job_id: str | None = None,
    progress_every_steps: int = 1,
) -> dict[str, Any]:
    import torch
    from torch.utils.data import DataLoader
    from transformers import AutoModel, get_linear_schedule_with_warmup

    ensure_dirs()
    if config is None:
        config = _with_epoch_limit(_runtime_config())
    train_cfg = config["training"]
    job = job_id or f"local-{int(time.time())}"
    mode = "smoke" if max_steps is not None else ("frozen_encoder" if train_cfg.get("freeze_encoder") else "full_finetune")
    progress = empty_progress(
        job,
        status="preparing",
        phase="preparing",
        mode=mode,
        freeze_encoder=bool(train_cfg.get("freeze_encoder", False)),
        total_epochs=int(train_cfg["epochs"]),
        batch_size=int(train_cfg["batch_size"]),
        max_sequence_length=int(train_cfg["max_sequence_length"]),
        message="Preparing training run",
    )
    write_progress(progress)
    append_event(job, "job_created", mode=mode)

    try:
        return _train_body(
            config=config,
            train_cfg=train_cfg,
            max_steps=max_steps,
            device_info=select_training_device(device_preference),
            job=job,
            mode=mode,
            progress=progress,
            progress_every_steps=max(1, int(progress_every_steps)),
        )
    except Exception as exc:
        progress.update(
            {
                "status": "failed",
                "phase": "failed",
                "message": str(exc),
                "elapsed_seconds": progress.get("elapsed_seconds"),
            }
        )
        write_progress(progress)
        append_event(job, "training_failed", error=str(exc))
        archive_experiment(job, {"status": "failed", "error": str(exc), "best_validation_macro_f1": progress.get("best_validation_macro_f1")})
        raise


def _train_body(
    *,
    config: dict[str, Any],
    train_cfg: dict[str, Any],
    max_steps: int | None,
    device_info: dict[str, Any],
    job: str,
    mode: str,
    progress: dict[str, Any],
    progress_every_steps: int,
) -> dict[str, Any]:
    import torch
    from torch.utils.data import DataLoader
    from transformers import AutoModel, get_linear_schedule_with_warmup

    seed = int(train_cfg["seed"])
    _seed(seed)
    base_dir = ROOT / train_cfg["base_model_dir"] if not Path(train_cfg["base_model_dir"]).is_absolute() else Path(train_cfg["base_model_dir"])
    if not (base_dir / "config.json").is_file():
        raise FileNotFoundError(
            f"Pretrained model files were not found in {base_dir}. "
            "Run python -m src.model.download_model first. Training was not started."
        )
    output_dir = ROOT / train_cfg["output_dir"]
    if train_cfg.get("freeze_encoder"):
        output_dir = output_dir / "classification_head"
    if output_dir.resolve() == base_dir.resolve() or base_dir.resolve() in output_dir.resolve().parents:
        raise RuntimeError("Refusing to write a trained checkpoint over the pretrained model directory.")
    output_dir.mkdir(parents=True, exist_ok=True)
    base_before = file_hashes(base_dir)

    progress.update({"phase": "tokenizing_data", "status": "preparing", "message": "Loading and tokenizing splits"})
    write_progress(progress)
    append_event(job, "dataset_prepare_started")

    split_dir = train_cfg.get("split_dir")
    train_records = _read_split("train", split_dir=split_dir)
    val_records = _read_split("validation", split_dir=split_dir)
    max_length = int(train_cfg["max_sequence_length"])
    tokenizer = CodeTokenizer(str(base_dir), max_length=max_length, local_files_only=True)
    if not train_records:
        raise RuntimeError("The training split is empty, so training was not started.")
    preserve = bool(train_cfg.get("preserve_vulnerable_region", True))
    train_model_records, train_truncation = _prepare(train_records, tokenizer, max_length, preserve, "train")
    val_model_records, val_truncation = _prepare(val_records, tokenizer, max_length, preserve, "validation")
    truncation_rows = train_truncation + val_truncation
    write_jsonl(REPORTS_DIR / "truncation_report.jsonl", truncation_rows)
    truncation_summary = _truncation_summary(truncation_rows, max_length)
    write_json(REPORTS_DIR / "truncation_summary.json", truncation_summary)
    LOGGER.info("Truncation report contains %s records", len(truncation_rows))
    if train_cfg.get("drop_region_truncated"):
        dropped = {row["sample_id"] for row in truncation_rows if row["region_truncated_after_focus"]}
        train_model_records = [record for record in train_model_records if record["sample_id"] not in dropped]
        val_model_records = [record for record in val_model_records if record["sample_id"] not in dropped]
        LOGGER.info("Dropped %s records whose labeled region was still outside the window", len(dropped))
    append_event(job, "dataset_prepared", train_samples=len(train_model_records), validation_samples=len(val_model_records))

    progress.update({"phase": "loading_model", "status": "preparing", "message": "Loading CodeBERT"})
    write_progress(progress)
    device = torch.device(device_info["device"])
    device_runtime = configure_training_device(device_info["device"])
    device_info.update({key: value for key, value in device_runtime.items() if key != "device"})
    if device.type == "cuda":
        torch.cuda.reset_peak_memory_stats()
        LOGGER.info(
            "Using CUDA device %s (%s)",
            torch.cuda.get_device_name(0),
            device_info.get("gpu_capability"),
        )
    encoder = AutoModel.from_pretrained(base_dir, local_files_only=True)
    model = build_classifier(encoder, dropout=float(config["model"]["dropout"]), num_labels=2)
    if train_cfg.get("freeze_encoder"):
        for parameter in model.encoder.parameters():
            parameter.requires_grad = False
    model.to(device)
    append_event(
        job,
        "model_loaded",
        device=device_info["device"],
        gpu_name=device_info.get("gpu_name"),
        torch_version=device_info.get("torch_version"),
    )

    labels = [int(record["label"]) for record in train_model_records]
    loss_fn, sampler = _training_objective(labels, device, train_cfg, seed)
    optimizer = torch.optim.AdamW(
        (parameter for parameter in model.parameters() if parameter.requires_grad),
        lr=float(train_cfg["learning_rate"]),
        weight_decay=float(train_cfg["weight_decay"]),
    )
    batch_size = int(train_cfg["batch_size"])
    accum = int(train_cfg["gradient_accumulation_steps"])
    pin_memory = device.type == "cuda"
    train_loader = DataLoader(
        _EncodedDataset(train_model_records, tokenizer, max_length),
        batch_size=batch_size,
        shuffle=sampler is None,
        sampler=sampler,
        pin_memory=pin_memory,
    )
    val_loader = (
        DataLoader(
            _EncodedDataset(val_model_records, tokenizer, max_length),
            batch_size=batch_size,
            pin_memory=pin_memory,
        )
        if val_model_records
        else None
    )
    steps_per_epoch = optimizer_step_count(len(train_loader), accum)
    scheduled_total = max(1, steps_per_epoch * int(train_cfg["epochs"]))
    total_steps = min(scheduled_total, int(max_steps)) if max_steps is not None else scheduled_total
    scheduler = get_linear_schedule_with_warmup(
        optimizer,
        num_warmup_steps=int(scheduled_total * float(train_cfg["warmup_ratio"])),
        num_training_steps=scheduled_total,
    )
    best_f1 = -1.0
    best_path = output_dir / ("head.pt" if train_cfg.get("freeze_encoder") else "best.pt")
    best_epoch = None
    patience = int(train_cfg["early_stopping_patience"])
    stale = 0
    history: list[dict[str, Any]] = []
    optimizer_steps = 0
    stop = False
    early_stopped = False
    train_loss_sum = 0.0
    train_loss_count = 0
    started = time.perf_counter()
    progress.update(
        {
            "status": "training",
            "phase": "training",
            "device": device_info["device"],
            "total_epochs": int(train_cfg["epochs"]),
            "total_batches": len(train_loader),
            "total_optimizer_steps": total_steps,
            "train_samples": len(train_model_records),
            "validation_samples": len(val_model_records),
            "batch_size": batch_size,
            "max_sequence_length": max_length,
            "message": "Training started",
            "overall_progress": 0.0,
            "epoch_progress": 0.0,
        }
    )
    write_progress(progress)

    for epoch in range(int(train_cfg["epochs"])):
        append_event(job, "epoch_started", epoch=epoch + 1)
        model.train()
        optimizer.zero_grad()
        window = 0
        window_loss_sum = 0.0
        window_loss_count = 0
        epoch_loss_sum = 0.0
        epoch_loss_count = 0
        for batch_index, batch in enumerate(train_loader, start=1):
            non_blocking = device.type == "cuda"
            input_ids = batch["input_ids"].to(device, non_blocking=non_blocking)
            attention = batch["attention_mask"].to(device, non_blocking=non_blocking)
            batch_labels = batch["labels"].to(device, non_blocking=non_blocking)
            logits = model(input_ids=input_ids, attention_mask=attention)
            loss = loss_fn(logits, batch_labels)
            loss_value = float(loss.detach().item())
            epoch_loss_sum += loss_value
            epoch_loss_count += 1
            train_loss_sum += loss_value
            train_loss_count += 1
            window_loss_sum += loss_value
            window_loss_count += 1
            loss.backward()
            window += 1
            if window == accum:
                finalize_accumulated_window(model, optimizer, scheduler, window, float(train_cfg["max_grad_norm"]))
                step_loss = window_loss_sum / max(1, window_loss_count)
                window = 0
                window_loss_sum = 0.0
                window_loss_count = 0
                optimizer_steps += 1
                _emit_step_progress(
                    progress,
                    job=job,
                    started=started,
                    epoch=epoch + 1,
                    batch=batch_index,
                    total_batches=len(train_loader),
                    optimizer_steps=optimizer_steps,
                    total_steps=total_steps,
                    train_loss=step_loss,
                    learning_rate=_current_lr(optimizer),
                    every=progress_every_steps,
                    loss_scope="accumulation_window",
                    epoch_mean_train_loss=epoch_loss_sum / max(1, epoch_loss_count),
                )
                if max_steps is not None and optimizer_steps >= max_steps:
                    stop = True
                    break
        if window and not stop:
            finalize_accumulated_window(model, optimizer, scheduler, window, float(train_cfg["max_grad_norm"]))
            step_loss = window_loss_sum / max(1, window_loss_count)
            window_loss_sum = 0.0
            window_loss_count = 0
            optimizer_steps += 1
            _emit_step_progress(
                progress,
                job=job,
                started=started,
                epoch=epoch + 1,
                batch=len(train_loader),
                total_batches=len(train_loader),
                optimizer_steps=optimizer_steps,
                total_steps=total_steps,
                train_loss=step_loss,
                learning_rate=_current_lr(optimizer),
                every=1,
                loss_scope="accumulation_window_final",
                epoch_mean_train_loss=epoch_loss_sum / max(1, epoch_loss_count),
            )
            if max_steps is not None and optimizer_steps >= max_steps:
                stop = True

        progress.update({"phase": "validating", "status": "validating", "message": f"Validating epoch {epoch + 1}"})
        write_progress(progress)
        metrics = (
            _evaluate_loader(model, val_loader, device, loss_fn)
            if val_loader is not None
            else {"macro_f1": None, "loss": None}
        )
        epoch_train_loss = epoch_loss_sum / max(1, epoch_loss_count)
        history_row = {
            "kind": "epoch",
            "job_id": job,
            "epoch": epoch + 1,
            "train_loss": epoch_train_loss,
            "epoch_mean_train_loss": epoch_train_loss,
            "validation_loss": metrics.get("loss"),
            "validation": metrics,
            "optimizer_steps": optimizer_steps,
            "learning_rate": _current_lr(optimizer),
            "loss_scope": "epoch_mean",
        }
        history.append(history_row)
        append_history(history_row)
        append_event(job, "epoch_completed", epoch=epoch + 1, validation_macro_f1=metrics.get("macro_f1"))
        append_event(job, "validation_completed", epoch=epoch + 1, metrics=metrics)
        score = metrics.get("macro_f1")
        LOGGER.info("Epoch %s validation macro F1 %s", epoch + 1, score)
        elapsed = time.perf_counter() - started
        overall, epoch_pct = compute_progress(
            optimizer_step=optimizer_steps,
            total_optimizer_steps=total_steps,
            batch=len(train_loader),
            total_batches=len(train_loader),
        )
        progress.update(
            {
                "status": "training",
                "phase": "training",
                "epoch": epoch + 1,
                "batch": len(train_loader),
                "optimizer_step": optimizer_steps,
                "train_loss": epoch_train_loss,
                "validation_loss": metrics.get("loss"),
                "validation_accuracy": metrics.get("accuracy"),
                "validation_precision": metrics.get("precision"),
                "validation_recall": metrics.get("recall"),
                "validation_f1": metrics.get("f1"),
                "validation_macro_f1": metrics.get("macro_f1"),
                "validation_false_negatives": metrics.get("false_negative"),
                "epoch_mean_train_loss": epoch_train_loss,
                "learning_rate": _current_lr(optimizer),
                "overall_progress": overall,
                "epoch_progress": epoch_pct,
                "elapsed_seconds": round(elapsed, 2),
                "estimated_remaining_seconds": estimate_remaining(elapsed, overall),
                "message": f"Completed epoch {epoch + 1}",
            }
        )
        if score is not None and score > best_f1:
            best_f1 = score
            best_epoch = epoch + 1
            stale = 0
            progress.update({"phase": "saving_checkpoint", "status": "saving_checkpoint", "best_validation_macro_f1": best_f1})
            write_progress(progress)
            _save(model, best_path, config, device_info, epoch + 1, score, tokenizer, base_dir, job_id=job)
            append_event(job, "best_checkpoint_saved", epoch=epoch + 1, path=str(best_path), macro_f1=score)
        else:
            stale += 1
            progress["best_validation_macro_f1"] = None if best_f1 < 0 else best_f1
            write_progress(progress)
        if val_loader is not None and stale > patience:
            LOGGER.info("Early stopping after epoch %s", epoch + 1)
            append_event(job, "early_stopping", epoch=epoch + 1, patience=patience)
            early_stopped = True
            stop = True
        if stop:
            break

    duration = time.perf_counter() - started
    progress.update({"phase": "saving_checkpoint", "status": "saving_checkpoint", "message": "Saving last checkpoint"})
    write_progress(progress)
    saved_fallback = not best_path.is_file()
    if saved_fallback:
        _save(model, best_path, config, device_info, 0, None, tokenizer, base_dir, job_id=job)
    final_path = output_dir / "last.pt"
    _save(
        model,
        final_path,
        config,
        device_info,
        history[-1]["epoch"] if history else 0,
        best_f1 if best_f1 >= 0 else None,
        tokenizer,
        base_dir,
        job_id=job,
    )
    base_after = file_hashes(base_dir)
    if base_after != base_before:
        raise RuntimeError("The pretrained checkpoint changed during training. That write is not allowed.")
    reproducibility = build_reproducibility(
        seed=seed,
        config=config,
        tokenizer=tokenizer,
        model=model,
        base_dir=base_dir,
        split_manifest=DATA_DIR / "splits" / "split_manifest.json",
        device_info=device_info,
        duration_seconds=duration,
        optimizer_steps=optimizer_steps,
    )
    if config.get("training_epochs_override") is not None:
        from src.io_utils import sha256_file

        written = [final_path]
        if best_epoch is not None or saved_fallback:
            written.append(best_path)
        reproducibility["epoch_override"] = {
            "epochs": train_cfg["epochs"],
            "checkpoint_sha256": {path.name: sha256_file(path) for path in written},
        }
    write_json(output_dir / "reproducibility.json", reproducibility)
    summary = {
        "job_id": job,
        "status": "completed",
        "device": device_info,
        "pooling": model.pooling,
        "freeze_encoder": bool(train_cfg.get("freeze_encoder", False)),
        "mode": mode,
        "best_checkpoint": str(best_path),
        "last_checkpoint": str(final_path),
        "epochs": train_cfg["epochs"],
        "best_epoch": best_epoch,
        "best_validation_macro_f1": None if best_f1 < 0 else best_f1,
        "history": history,
        "optimizer_steps": optimizer_steps,
        "scheduled_steps_per_epoch": steps_per_epoch,
        "total_optimizer_steps_planned": total_steps,
        "early_stopped": early_stopped,
        "truncated_records": truncation_summary["truncated_before_focus"],
        "region_truncated_records": truncation_summary["region_truncated_after_focus"],
        "truncation_summary": truncation_summary,
        "train_records": len(train_model_records),
        "validation_records": len(val_model_records),
        "duration_seconds": duration,
        "peak_memory": reproducibility["peak_memory"],
        "pretrained_checkpoint_unchanged": True,
        "note": "Validation macro F1 was used for checkpoint selection. The test split was not read.",
    }
    write_json(REPORTS_DIR / "training_summary.json", summary)
    overall, _ = compute_progress(
        optimizer_step=optimizer_steps,
        total_optimizer_steps=total_steps,
        batch=None,
        total_batches=None,
    )
    progress.update(
        {
            "status": "completed",
            "phase": "completed",
            "optimizer_step": optimizer_steps,
            "overall_progress": overall if overall is not None else 100.0,
            "epoch_progress": 100.0,
            "best_validation_macro_f1": summary["best_validation_macro_f1"],
            "elapsed_seconds": round(duration, 2),
            "estimated_remaining_seconds": 0.0,
            "message": "Training completed",
        }
    )
    write_progress(progress)
    append_event(job, "training_completed", best_validation_macro_f1=summary["best_validation_macro_f1"])
    archive_experiment(job, summary)
    return summary


def _emit_step_progress(
    progress: dict[str, Any],
    *,
    job: str,
    started: float,
    epoch: int,
    batch: int,
    total_batches: int,
    optimizer_steps: int,
    total_steps: int,
    train_loss: float,
    learning_rate: float | None,
    every: int,
    loss_scope: str = "accumulation_window",
    epoch_mean_train_loss: float | None = None,
) -> None:
    if every > 1 and optimizer_steps % every != 0:
        return
    elapsed = time.perf_counter() - started
    overall, epoch_pct = compute_progress(
        optimizer_step=optimizer_steps,
        total_optimizer_steps=total_steps,
        batch=batch,
        total_batches=total_batches,
    )
    progress.update(
        {
            "status": "training",
            "phase": "training",
            "epoch": epoch,
            "batch": batch,
            "total_batches": total_batches,
            "optimizer_step": optimizer_steps,
            "total_optimizer_steps": total_steps,
            "train_loss": train_loss,
            "step_train_loss": train_loss,
            "epoch_mean_train_loss": epoch_mean_train_loss,
            "learning_rate": learning_rate,
            "overall_progress": overall,
            "epoch_progress": epoch_pct,
            "elapsed_seconds": round(elapsed, 2),
            "estimated_remaining_seconds": estimate_remaining(elapsed, overall),
            "message": f"Epoch {epoch} step {optimizer_steps}/{total_steps}",
        }
    )
    write_progress(progress)
    append_history(
        {
            "kind": "step",
            "job_id": job,
            "epoch": epoch,
            "batch": batch,
            "optimizer_step": optimizer_steps,
            "train_loss": train_loss,
            "step_train_loss": train_loss,
            "epoch_mean_train_loss": epoch_mean_train_loss,
            "loss_scope": loss_scope,
            "learning_rate": learning_rate,
            "overall_progress": overall,
        }
    )


def _current_lr(optimizer: Any) -> float | None:
    try:
        return float(optimizer.param_groups[0]["lr"])
    except Exception:
        return None


def _training_objective(labels: list[int], device: Any, config: dict, seed: int):
    """Keep the original objective as default; research arms change one method."""
    import torch

    mode = config.get("class_imbalance", "inverse_frequency")
    if mode == "inverse_frequency":
        return torch.nn.CrossEntropyLoss(weight=class_weights(labels).to(device)), None
    if mode == "unweighted":
        return torch.nn.CrossEntropyLoss(), None
    if mode == "weighted_sampling":
        class_weight = class_weights(labels)
        sampler = torch.utils.data.WeightedRandomSampler(
            [float(class_weight[label]) for label in labels], len(labels), replacement=True,
            generator=torch.Generator().manual_seed(seed),
        )
        return torch.nn.CrossEntropyLoss(), sampler
    if mode == "focal":
        gamma = float(config.get("focal_gamma", 2.0))
        if not np.isfinite(gamma) or gamma < 0:
            raise ValueError("focal_gamma must be finite and nonnegative.")

        def loss(logits, targets):
            per_row = torch.nn.functional.cross_entropy(logits, targets, reduction="none")
            return (((1 - torch.exp(-per_row)) ** gamma) * per_row).mean()

        return loss, None
    raise ValueError(f"Unknown class_imbalance objective: {mode}")


def _prepare(
    records: list[dict[str, Any]],
    tokenizer: CodeTokenizer,
    max_length: int,
    preserve: bool,
    split_name: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    prepared: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    for record in records:
        source = record["source_code"]
        location = record.get("code_location")
        model_source, model_location, focus = source, location, {"focused": False, "reason": "disabled"}
        if preserve:
            model_source, model_location, focus = preserve_region(source, location, tokenizer, max_length)
        before = tokenizer.encode(source, location, max_length)
        after = tokenizer.encode(model_source, model_location, max_length)
        if before.truncated or before.region_truncated or after.truncated or after.region_truncated or focus.get("focused"):
            rows.append(
                {
                    "sample_id": record["sample_id"],
                    "split": split_name,
                    "language": record.get("language"),
                    "cwe_id": record.get("cwe_id") or record.get("cwe") or None,
                    "truncated_before_focus": before.truncated,
                    "region_truncated_before_focus": before.region_truncated,
                    "truncated_after_focus": after.truncated,
                    "region_truncated_after_focus": after.region_truncated,
                    "tokens_untruncated": before.token_count_untruncated,
                    "max_length": max_length,
                    "focus": focus,
                }
            )
        copy = dict(record)
        copy["source_code"] = model_source
        copy["code_location"] = model_location
        prepared.append(copy)
    return prepared, rows


def _truncation_summary(rows: list[dict[str, Any]], max_length: int) -> dict[str, Any]:
    return {
        "max_length": max_length,
        "reported_records": len(rows),
        "truncated_before_focus": sum(1 for row in rows if row["truncated_before_focus"]),
        "region_truncated_before_focus": sum(1 for row in rows if row["region_truncated_before_focus"]),
        "truncated_after_focus": sum(1 for row in rows if row["truncated_after_focus"]),
        "region_truncated_after_focus": sum(1 for row in rows if row["region_truncated_after_focus"]),
        "focused_records": sum(1 for row in rows if row["focus"].get("focused")),
        "region_exceeds_window": sum(1 for row in rows if row["focus"].get("region_exceeds_window")),
    }


class _EncodedDataset:
    def __init__(self, records: list[dict[str, Any]], tokenizer: CodeTokenizer, max_length: int) -> None:
        import torch

        self.rows = []
        for record in records:
            encoded = tokenizer.encode(record["source_code"], record.get("code_location"), max_length, pad=True)
            self.rows.append(
                {
                    "input_ids": torch.tensor(encoded.input_ids, dtype=torch.long),
                    "attention_mask": torch.tensor(encoded.attention_mask, dtype=torch.long),
                    "labels": torch.tensor(int(record["label"]), dtype=torch.long),
                }
            )

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, index: int) -> dict[str, Any]:
        return self.rows[index]


def _evaluate_loader(model: Any, loader: Any, device: Any, loss_fn: Any | None = None) -> dict[str, Any]:
    import torch

    model.eval()
    truth: list[int] = []
    predicted: list[int] = []
    loss_sum = 0.0
    loss_count = 0
    non_blocking = getattr(device, "type", str(device)) == "cuda"
    with torch.no_grad():
        for batch in loader:
            logits = model(
                input_ids=batch["input_ids"].to(device, non_blocking=non_blocking),
                attention_mask=batch["attention_mask"].to(device, non_blocking=non_blocking),
            )
            labels = batch["labels"].to(device, non_blocking=non_blocking)
            if loss_fn is not None:
                loss = loss_fn(logits, labels)
                loss_sum += float(loss.detach().item())
                loss_count += 1
            prediction = torch.argmax(logits, dim=-1).cpu().tolist()
            predicted.extend(int(item) for item in prediction)
            truth.extend(int(item) for item in batch["labels"].tolist())
    metrics = binary_metrics(truth, predicted)
    metrics["loss"] = (loss_sum / loss_count) if loss_count else None
    return metrics


def _model_hidden_size(model: Any) -> int | None:
    encoder = getattr(model, "encoder", None)
    config = getattr(encoder, "config", None)
    hidden = getattr(config, "hidden_size", None)
    if hidden is not None:
        return int(hidden)
    for parameter in model.parameters():
        if getattr(parameter, "ndim", None) == 2:
            return int(parameter.shape[1])
    return None


def _save(
    model: Any,
    path: Path,
    config: dict[str, Any],
    device_info: dict[str, Any],
    epoch: int,
    score: float | None,
    tokenizer: CodeTokenizer,
    base_dir: Path,
    *,
    job_id: str | None = None,
) -> None:
    import torch

    from src.training.lineage import dataset_manifest_sha256, training_config_sha256

    path.parent.mkdir(parents=True, exist_ok=True)
    torch.save(
        {
            "model_state": model.state_dict(),
            "pooling": model.pooling,
            "job_id": job_id,
            "epoch": epoch,
            "validation_macro_f1": score,
            "device": device_info,
            "base_repository": config["model"]["repository"],
            "base_model_dir": str(base_dir),
            "tokenizer_path": str(base_dir),
            "tokenizer_max_length": tokenizer.max_length,
            "model_config": {
                "dropout": config["model"].get("dropout"),
                "num_labels": 2,
                "pooling": model.pooling,
                "hidden_size": _model_hidden_size(model),
                "freeze_encoder": bool(config.get("training", {}).get("freeze_encoder", False)),
            },
            "label_mapping": {"0": "secure", "1": "vulnerable"},
            "dataset_manifest_sha256": dataset_manifest_sha256(),
            "training_config_sha256": training_config_sha256(config),
        },
        path,
    )


def _read_split(name: str, split_dir: str | Path | None = None) -> list[dict[str, Any]]:
    if name == "test":
        raise RuntimeError("Training does not read the test split.")
    if split_dir:
        base = Path(split_dir)
        if not base.is_absolute():
            base = ROOT / base
        path = base / f"{name}.jsonl"
    else:
        path = DATA_DIR / "splits" / f"{name}.jsonl"
    if not path.is_file():
        raise FileNotFoundError(f"Missing {path}. Run python -m src.dataset.split first.")
    return [record for _, record, error in iter_jsonl(path) if record and not error]


def _runtime_config() -> dict[str, Any]:
    config = load_config()
    train_path = CONFIG_DIR / "train.yaml"
    if train_path.is_file():
        import yaml

        overlay = yaml.safe_load(train_path.read_text(encoding="utf-8"))
        if isinstance(overlay, dict):
            config.setdefault("training", {}).update(overlay)
    return config


def _seed(seed: int) -> None:
    import torch

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def _with_epoch_limit(config: dict[str, Any], epochs: int | None = None) -> dict[str, Any]:
    if epochs is None:
        epochs = default_training_epochs(config)
    if epochs is None:
        return config
    return {**config, "training": {**config["training"], "epochs": epochs},
            "training_epochs_override": epochs}


def main() -> None:
    import os

    parser = argparse.ArgumentParser(description="Fine-tune CodeBERT for binary vulnerability classification.")
    parser.add_argument("--config", default=None)
    parser.add_argument("--epochs", type=int, help="Override the configured epoch limit for this run.")
    parser.add_argument("--max-steps", type=int, default=None)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--job-id", default=None)
    parser.add_argument("--progress-every-steps", type=int, default=1)
    parser.add_argument("--freeze-encoder", action="store_true", help="Train the classification head and leave CodeBERT frozen.")
    args = parser.parse_args()
    if args.epochs is not None and args.epochs < 1:
        parser.error("--epochs must be a positive whole number")
    if args.config:
        config = load_config(Path(args.config))
    else:
        config = _runtime_config()
    if args.freeze_encoder:
        config.setdefault("training", {})["freeze_encoder"] = True
    config = _with_epoch_limit(config, args.epochs)
    summary = train(
        config,
        max_steps=args.max_steps,
        device_preference=args.device,
        job_id=args.job_id or os.environ.get("WEBSEC_TRAIN_JOB_ID"),
        progress_every_steps=args.progress_every_steps,
    )
    print(json.dumps({"best_validation_macro_f1": summary["best_validation_macro_f1"], "device": summary["device"]["device"], "job_id": summary.get("job_id")}, indent=2))


if __name__ == "__main__":
    main()
