#!/usr/bin/env python3
"""Qwen3.5 LoRA / QLoRA SFT trainer driven by experiment YAML.

Supports single-GPU QLoRA (e.g. RTX 5080 pilot) and multi-GPU LoRA bf16
(e.g. 2× H200 NVL via torchrun / accelerate).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import torch
import yaml
from datasets import Dataset
from peft import LoraConfig, PeftModel, prepare_model_for_kbit_training
from transformers import (
    AutoModelForCausalLM,
    AutoModelForImageTextToText,
    AutoTokenizer,
    BitsAndBytesConfig,
    TrainerCallback,
)
from trl import SFTConfig, SFTTrainer


def _load_auto_model(model_path: str, **kwargs):
    """Qwen3.5-Base ships as a multimodal Cond.Generation checkpoint, not CausalLM."""
    try:
        return AutoModelForImageTextToText.from_pretrained(model_path, **kwargs)
    except (ValueError, OSError, AttributeError):
        return AutoModelForCausalLM.from_pretrained(model_path, **kwargs)

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_jsonl_paths(paths: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for rel in paths:
        path = ROOT / rel
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    rows.append(json.loads(line))
    return rows


def resolve_dataset_paths(dataset_cfg: dict[str, Any], split: str) -> list[str]:
    """Accept train_sources list or singular train/validation/test path."""
    sources_key = f"{split}_sources"
    if sources_key in dataset_cfg:
        paths = dataset_cfg[sources_key]
        if isinstance(paths, str):
            return [paths]
        return list(paths)
    singular = dataset_cfg.get(split)
    if singular:
        return [singular] if isinstance(singular, str) else list(singular)
    raise KeyError(f"dataset missing '{sources_key}' or '{split}'")


def messages_to_text(tokenizer, messages: list[dict[str, str]], enable_thinking: bool) -> str:
    kwargs = {"tokenize": False, "add_generation_prompt": False}
    try:
        return tokenizer.apply_chat_template(
            messages,
            enable_thinking=enable_thinking,
            **kwargs,
        )
    except TypeError:
        return tokenizer.apply_chat_template(messages, **kwargs)


def _apply_chat(
    tokenizer,
    messages: list[dict[str, str]],
    *,
    enable_thinking: bool,
    add_generation_prompt: bool,
) -> str:
    kwargs = {"tokenize": False, "add_generation_prompt": add_generation_prompt}
    try:
        return tokenizer.apply_chat_template(
            messages,
            enable_thinking=enable_thinking,
            **kwargs,
        )
    except TypeError:
        return tokenizer.apply_chat_template(messages, **kwargs)


def build_text_dataset(rows: list[dict[str, Any]], tokenizer, enable_thinking: bool) -> Dataset:
    texts: list[str] = []
    ids: list[str] = []
    for row in rows:
        messages = row.get("messages") or []
        if not messages:
            continue
        text = messages_to_text(tokenizer, messages, enable_thinking=enable_thinking)
        if not text or not str(text).strip():
            continue
        texts.append(text)
        ids.append(str(row.get("example_id") or len(texts)))
    return Dataset.from_dict({"text": texts, "example_id": ids})


def build_prompt_completion_dataset(
    rows: list[dict[str, Any]], tokenizer, enable_thinking: bool
) -> Dataset:
    """Prompt/completion rows for TRL completion_only_loss (masks prompt tokens)."""
    prompts: list[str] = []
    completions: list[str] = []
    ids: list[str] = []
    for row in rows:
        messages = row.get("messages") or []
        if len(messages) < 2:
            continue
        # Last assistant turn is the completion; everything before is the prompt.
        if messages[-1].get("role") != "assistant":
            continue
        prompt_msgs = messages[:-1]
        completion_text = str(messages[-1].get("content") or "")
        if not completion_text.strip():
            continue
        prompt = _apply_chat(
            tokenizer,
            prompt_msgs,
            enable_thinking=enable_thinking,
            add_generation_prompt=True,
        )
        # Completion should be assistant content only; chat template already opened assistant turn.
        # Prefer full rendered completion via full template minus prompt when lengths align.
        full = _apply_chat(
            tokenizer,
            messages,
            enable_thinking=enable_thinking,
            add_generation_prompt=False,
        )
        if full.startswith(prompt):
            completion = full[len(prompt) :]
        else:
            completion = completion_text
        if not str(completion).strip():
            continue
        prompts.append(prompt)
        completions.append(completion)
        ids.append(str(row.get("example_id") or len(ids)))
    return Dataset.from_dict({"prompt": prompts, "completion": completions, "example_id": ids})


def resolve_path(p: str) -> str:
    path = Path(p)
    if not path.is_absolute():
        path = ROOT / path
    return str(path)


def local_rank() -> int:
    for key in ("LOCAL_RANK", "local_rank"):
        if key in os.environ:
            return int(os.environ[key])
    return 0


def world_size() -> int:
    for key in ("WORLD_SIZE", "world_size"):
        if key in os.environ:
            return int(os.environ[key])
    if torch.cuda.is_available():
        return max(1, torch.cuda.device_count())
    return 1


def is_qlora(cfg: dict[str, Any]) -> bool:
    method = str(cfg.get("method", "")).lower()
    if method == "qlora":
        return True
    if method == "lora":
        return False
    return bool(cfg.get("load_in_4bit", False))


def build_model(cfg: dict[str, Any], model_path: str, use_qlora: bool):
    trust = bool(cfg["model"].get("trust_remote_code", True))
    rank = local_rank()
    nproc = int(os.environ.get("WORLD_SIZE", "1"))
    distributed = nproc > 1

    if use_qlora:
        if distributed:
            raise RuntimeError(
                "QLoRA + multi-GPU DDP is not supported by this trainer. "
                "Use method: lora / load_in_4bit: false on H200, or run single-GPU QLoRA."
            )
        bnb = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type=cfg.get("bnb_4bit", {}).get("quant_type", "nf4"),
            bnb_4bit_use_double_quant=bool(cfg.get("bnb_4bit", {}).get("double_quant", True)),
            bnb_4bit_compute_dtype=torch.bfloat16,
        )
        model = _load_auto_model(
            model_path,
            quantization_config=bnb,
            device_map="auto",
            trust_remote_code=trust,
            dtype=torch.bfloat16,
            attn_implementation="sdpa",
        )
        model = prepare_model_for_kbit_training(model)
        return model

    # LoRA bf16 — DDP-safe: one replica per process, no device_map sharding
    if torch.cuda.is_available():
        torch.cuda.set_device(rank)
        device_map = {"": rank}
    else:
        device_map = None

    model = _load_auto_model(
        model_path,
        device_map=device_map,
        trust_remote_code=trust,
        dtype=torch.bfloat16,
        attn_implementation="sdpa",
    )
    return model


class WebProgressCallback(TrainerCallback):
    """Push HF Trainer logs into the research console progress files (rank 0 only)."""

    def __init__(
        self,
        *,
        job_id: str,
        device: str,
        mode: str,
        train_samples: int,
        val_samples: int,
        batch_size: int,
        max_seq: int,
        nproc: int,
        config: str,
        total_epochs: float | None = None,
    ) -> None:
        from src.training import progress as train_progress

        self.train_progress = train_progress
        self.job_id = job_id
        self.device = device
        self.mode = mode
        self.train_samples = train_samples
        self.val_samples = val_samples
        self.batch_size = batch_size
        self.max_seq = max_seq
        self.nproc = nproc
        self.config = config
        self.total_epochs = total_epochs
        self.started = time.time()
        self._state = train_progress.empty_progress(
            job_id,
            status="training",
            phase="training",
            mode=mode,
            device=device,
            train_samples=train_samples,
            validation_samples=val_samples,
            batch_size=batch_size,
            max_sequence_length=max_seq,
            pipeline="qwen_sft",
            nproc=nproc,
            config=config,
            total_epochs=total_epochs,
            message="Qwen SFT running",
        )

    def on_train_begin(self, args, state, control, **kwargs):
        if local_rank() != 0:
            return
        total = state.max_steps or None
        self._state.update(
            {
                "status": "training",
                "phase": "training",
                "total_optimizer_steps": total,
                "total_epochs": self.total_epochs if self.total_epochs is not None else args.num_train_epochs,
                "message": "Qwen SFT training started",
                "elapsed_seconds": 0.0,
            }
        )
        self.train_progress.write_progress(self._state)
        self.train_progress.append_event(self.job_id, "training_started", total_steps=total)

    def on_log(self, args, state, control, logs=None, **kwargs):
        if local_rank() != 0 or not logs:
            return
        elapsed = time.time() - self.started
        step = int(state.global_step or 0)
        total = state.max_steps or None
        overall, _ = self.train_progress.compute_progress(
            optimizer_step=step,
            total_optimizer_steps=total,
            batch=None,
            total_batches=None,
        )
        loss = logs.get("loss")
        lr = logs.get("learning_rate")
        epoch = logs.get("epoch")
        self._state.update(
            {
                "status": "training",
                "phase": "training",
                "optimizer_step": step,
                "total_optimizer_steps": total,
                "epoch": epoch,
                "train_loss": loss,
                "step_train_loss": loss,
                "learning_rate": lr,
                "overall_progress": overall,
                "elapsed_seconds": round(elapsed, 2),
                "estimated_remaining_seconds": self.train_progress.estimate_remaining(elapsed, overall),
                "message": f"step {step}" + (f"/{total}" if total else ""),
            }
        )
        self.train_progress.write_progress(self._state)
        if loss is not None:
            self.train_progress.append_history(
                {
                    "kind": "step",
                    "job_id": self.job_id,
                    "optimizer_step": step,
                    "train_loss": loss,
                    "learning_rate": lr,
                    "epoch": epoch,
                }
            )

    def on_evaluate(self, args, state, control, metrics=None, **kwargs):
        if local_rank() != 0 or not metrics:
            return
        eval_loss = metrics.get("eval_loss")
        self._state.update(
            {
                "phase": "validating",
                "validation_loss": eval_loss,
                "message": f"eval_loss={eval_loss}",
            }
        )
        self.train_progress.write_progress(self._state)
        self.train_progress.append_history(
            {
                "kind": "epoch",
                "job_id": self.job_id,
                "epoch": state.epoch,
                "optimizer_step": state.global_step,
                "validation_loss": eval_loss,
            }
        )
        self.train_progress.append_event(self.job_id, "evaluation", eval_loss=eval_loss)

    def on_train_end(self, args, state, control, **kwargs):
        if local_rank() != 0:
            return
        elapsed = time.time() - self.started
        self._state.update(
            {
                "status": "completed",
                "phase": "completed",
                "overall_progress": 100.0,
                "elapsed_seconds": round(elapsed, 2),
                "estimated_remaining_seconds": 0.0,
                "message": "Qwen SFT finished",
            }
        )
        self.train_progress.write_progress(self._state)
        self.train_progress.append_event(self.job_id, "training_completed")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config",
        default="research/configs/experiments/qwen35_9b_combined_sft_h200.yaml",
    )
    parser.add_argument("--max-steps", type=int, default=None, help="Optional cap for smoke/debug")
    parser.add_argument("--epochs", type=float, default=None, help="Override num_train_epochs from YAML")
    parser.add_argument("--job-id", default=None, help="Research console job id")
    args = parser.parse_args()

    cfg = load_yaml(ROOT / args.config)
    model_path = resolve_path(cfg["model"]["name_or_path"])
    tok_path = resolve_path(cfg["tokenizer"]["name_or_path"])
    train_cfg = cfg["training"]
    lora_cfg = cfg["lora"]
    use_qlora = is_qlora(cfg)
    num_epochs = float(args.epochs) if args.epochs is not None else float(train_cfg.get("num_train_epochs", 1))
    enable_thinking = bool(
        (cfg.get("tokenizer") or {}).get("chat_template_kwargs", {}).get("enable_thinking", False)
    )
    job_id = args.job_id or os.environ.get("WEBSEC_TRAIN_JOB_ID")

    out_dir = ROOT / "models" / "finetuned" / cfg["experiment_name"]
    out_dir.mkdir(parents=True, exist_ok=True)
    log_dir = ROOT / "datasets" / "reports" / "training" / cfg["experiment_name"]
    log_dir.mkdir(parents=True, exist_ok=True)

    rank = local_rank()
    meta = {
        "started_at_utc": utc_now(),
        "config": args.config,
        "model_path": model_path,
        "experiment_name": cfg["experiment_name"],
        "method": "qlora" if use_qlora else "lora",
        "job_id": job_id,
        "cuda": torch.cuda.is_available(),
        "local_rank": rank,
        "world_size": int(os.environ.get("WORLD_SIZE", "1")),
        "gpu_count": torch.cuda.device_count() if torch.cuda.is_available() else 0,
        "gpu": torch.cuda.get_device_name(rank) if torch.cuda.is_available() else None,
        "gpus": (
            [torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())]
            if torch.cuda.is_available()
            else []
        ),
    }
    if rank == 0:
        (log_dir / "run_start.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(meta, indent=2), flush=True)

    tokenizer = AutoTokenizer.from_pretrained(
        tok_path,
        trust_remote_code=bool(cfg["model"].get("trust_remote_code", True)),
    )
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    train_rows = load_jsonl_paths(resolve_dataset_paths(cfg["dataset"], "train"))
    val_rows = load_jsonl_paths(resolve_dataset_paths(cfg["dataset"], "validation"))
    completion_only_loss = bool(train_cfg.get("completion_only_loss", False))
    if completion_only_loss:
        train_ds = build_prompt_completion_dataset(train_rows, tokenizer, enable_thinking)
        val_ds = build_prompt_completion_dataset(val_rows, tokenizer, enable_thinking)
    else:
        train_ds = build_text_dataset(train_rows, tokenizer, enable_thinking)
        val_ds = build_text_dataset(val_rows, tokenizer, enable_thinking)
    if rank == 0:
        print(
            f"train_examples={len(train_ds)} val_examples={len(val_ds)} "
            f"completion_only_loss={completion_only_loss}",
            flush=True,
        )

    # Optional cap for a GPU shared with other services: this run fails before it can starve them.
    if train_cfg.get("gpu_memory_cap_gb") and torch.cuda.is_available():
        total = torch.cuda.get_device_properties(rank).total_memory
        torch.cuda.set_per_process_memory_fraction(float(train_cfg["gpu_memory_cap_gb"]) * 2**30 / total, rank)

    model = build_model(cfg, model_path, use_qlora=use_qlora)
    if train_cfg.get("gradient_checkpointing", True):
        model.gradient_checkpointing_enable()
        if hasattr(model, "enable_input_require_grads"):
            model.enable_input_require_grads()

    # Optional continued LoRA training from an existing adapter (never overwrite source).
    continue_from = (cfg.get("peft") or {}).get("continue_from_adapter") or train_cfg.get(
        "continue_from_adapter"
    )
    peft_config = None
    if continue_from:
        adapter_path = resolve_path(str(continue_from))
        if rank == 0:
            print(f"continue_from_adapter={adapter_path}", flush=True)
        model = PeftModel.from_pretrained(model, adapter_path, is_trainable=True)
    else:
        peft_config = LoraConfig(
            r=int(lora_cfg.get("r", 16)),
            lora_alpha=int(lora_cfg.get("alpha", 32)),
            lora_dropout=float(lora_cfg.get("dropout", 0.05)),
            bias=lora_cfg.get("bias", "none"),
            task_type="CAUSAL_LM",
            target_modules=list(lora_cfg.get("target_modules") or lora_cfg.get("target_modules_candidate")),
        )

    max_seq = int(train_cfg.get("max_seq_length", 2048))
    default_optim = "paged_adamw_8bit" if use_qlora else "adamw_torch"
    # Keep eval frequent enough for dashboard feedback on smoke runs.
    eval_steps = int(train_cfg.get("eval_steps", 200))
    if args.max_steps is not None:
        eval_steps = min(eval_steps, max(1, int(args.max_steps)))
    sft_kwargs: dict[str, Any] = {
        "output_dir": str(out_dir),
        "num_train_epochs": num_epochs,
        "max_steps": -1 if args.max_steps is None else int(args.max_steps),
        "per_device_train_batch_size": int(train_cfg.get("per_device_train_batch_size", 1)),
        "per_device_eval_batch_size": int(train_cfg.get("per_device_eval_batch_size", 1)),
        "gradient_accumulation_steps": int(train_cfg.get("gradient_accumulation_steps", 16)),
        "learning_rate": float(train_cfg.get("learning_rate", 2e-4)),
        "warmup_ratio": float(train_cfg.get("warmup_ratio", 0.03)),
        "logging_steps": 1 if args.max_steps is not None else int(train_cfg.get("logging_steps", 10)),
        "eval_strategy": "steps",
        "eval_steps": eval_steps,
        "save_steps": int(train_cfg.get("save_steps", 200)),
        "save_total_limit": int(train_cfg.get("save_total_limit", 3)),
        "bf16": True,
        "gradient_checkpointing": bool(train_cfg.get("gradient_checkpointing", True)),
        "optim": str(train_cfg.get("optim", default_optim)),
        "lr_scheduler_type": "cosine",
        "report_to": [],
        "seed": int(train_cfg.get("seed", 42)),
        "max_length": max_seq,
        "packing": False,
        "completion_only_loss": completion_only_loss,
        "ddp_find_unused_parameters": bool(train_cfg.get("ddp_find_unused_parameters", False)),
    }
    if not completion_only_loss:
        sft_kwargs["dataset_text_field"] = "text"
    sft_args = SFTConfig(**sft_kwargs)

    callbacks = []
    if job_id and rank == 0:
        callbacks.append(
            WebProgressCallback(
                job_id=job_id,
                device="cuda" if torch.cuda.is_available() else "cpu",
                mode="smoke" if args.max_steps is not None else "qwen_sft_lora",
                train_samples=len(train_ds),
                val_samples=len(val_ds),
                batch_size=int(train_cfg.get("per_device_train_batch_size", 1)),
                max_seq=max_seq,
                nproc=int(os.environ.get("WORLD_SIZE", "1")),
                config=args.config,
                total_epochs=num_epochs,
            )
        )

    trainer_kwargs: dict[str, Any] = {
        "model": model,
        "args": sft_args,
        "train_dataset": train_ds,
        "eval_dataset": val_ds,
        "processing_class": tokenizer,
        "callbacks": callbacks or None,
    }
    if peft_config is not None:
        trainer_kwargs["peft_config"] = peft_config
    trainer = SFTTrainer(**trainer_kwargs)

    train_result = trainer.train()
    trainer.save_model(str(out_dir))
    tokenizer.save_pretrained(str(out_dir))

    metrics = dict(train_result.metrics)
    metrics["finished_at_utc"] = utc_now()
    metrics["output_dir"] = str(out_dir)
    metrics["train_examples"] = len(train_ds)
    metrics["val_examples"] = len(val_ds)
    metrics["method"] = "qlora" if use_qlora else "lora"
    metrics["world_size"] = int(os.environ.get("WORLD_SIZE", "1"))
    metrics["job_id"] = job_id
    if torch.cuda.is_available():
        metrics["peak_gpu_memory_gb"] = round(torch.cuda.max_memory_reserved() / 2**30, 2)
    if rank == 0:
        (log_dir / "run_metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
        (out_dir / "train_metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(metrics, indent=2), flush=True)


if __name__ == "__main__":
    os.chdir(ROOT)
    # Avoid HF Trainer wrapping with DataParallel when multiple GPUs are visible.
    if "CUDA_VISIBLE_DEVICES" not in os.environ and int(os.environ.get("WORLD_SIZE", "1")) <= 1:
        os.environ["CUDA_VISIBLE_DEVICES"] = "0"
    main()
