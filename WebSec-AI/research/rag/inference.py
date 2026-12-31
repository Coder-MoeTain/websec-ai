"""Lazy Qwen3.5-9B SFT / base inference for RAG V1 (optional GPU path)."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
DEFAULT_ADAPTER = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
FALLBACK_ADAPTER = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200" / "checkpoint-1000"

_lock = threading.Lock()
_cache: dict[str, Any] = {"tokenizer": None, "model": None, "variant": None, "path": None}


def llm_enabled() -> bool:
    return os.environ.get("WEBSEC_RAG_LLM", "").strip().lower() in {"1", "true", "yes"}


def clear_model_cache() -> None:
    """Drop cached model/tokenizer (use before switching adapters)."""
    import gc

    with _lock:
        model = _cache.get("model")
        _cache["model"] = None
        _cache["tokenizer"] = None
        _cache["variant"] = None
        _cache["path"] = None
    del model
    gc.collect()
    try:
        import torch

        if torch.cuda.is_available():
            torch.cuda.empty_cache()
    except Exception:
        pass


def resolve_adapter(path: str | Path | None = None) -> Path:
    if path:
        return Path(path)
    if DEFAULT_ADAPTER.exists():
        return DEFAULT_ADAPTER
    return FALLBACK_ADAPTER


def _load_auto(model_path: str, **kwargs):
    from transformers import AutoModelForCausalLM, AutoModelForImageTextToText

    try:
        return AutoModelForImageTextToText.from_pretrained(model_path, **kwargs)
    except (ValueError, OSError, AttributeError):
        return AutoModelForCausalLM.from_pretrained(model_path, **kwargs)


def _model_load_options(torch, device_map: str = "auto") -> dict[str, Any]:
    """Choose BF16 for large GPUs and 4-bit NF4 for 16–24 GB cards."""
    if not torch.cuda.is_available():
        raise RuntimeError("Qwen3.5-9B inference requires a CUDA-capable NVIDIA GPU.")
    total_gb = torch.cuda.get_device_properties(0).total_memory / (1024 ** 3)
    if total_gb < 10:
        raise RuntimeError(
            f"Insufficient GPU memory for Qwen3.5-9B inference: {total_gb:.1f} GiB detected; "
            "a 16 GB or larger GPU is recommended."
        )
    if total_gb < 24:
        try:
            from transformers import BitsAndBytesConfig
        except ImportError as exc:
            raise RuntimeError(
                "This GPU needs 4-bit inference. Install requirements-qwen35.txt "
                "and a Windows-compatible bitsandbytes build."
            ) from exc
        quant = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
        )
        return {
            "quantization_config": quant,
            "torch_dtype": torch.bfloat16,
            "trust_remote_code": True,
            "device_map": device_map,
        }
    return {
        "torch_dtype": torch.bfloat16,
        "trust_remote_code": True,
        "device_map": device_map,
    }


def load_model(
    *,
    variant: str = "sft",
    base_path: str | Path | None = None,
    adapter_path: str | Path | None = None,
    device_map: str = "auto",
):
    """Load base or SFT (LoRA) model. Cached per process."""
    import torch
    from peft import PeftModel
    from transformers import AutoTokenizer

    base = Path(base_path) if base_path else DEFAULT_BASE
    adapter = resolve_adapter(adapter_path)
    cache_key = f"{variant}:{base}:{adapter}:{device_map}"
    with _lock:
        if _cache["model"] is not None and _cache.get("path") == cache_key:
            return _cache["model"], _cache["tokenizer"]

        if variant == "sft" and not adapter.is_dir():
            raise FileNotFoundError(f"LoRA adapter directory is missing: {adapter}")
        if not (base / "config.json").is_file():
            raise FileNotFoundError(f"Qwen base model config is missing: {base}")
        tok_src = str(adapter if variant == "sft" and (adapter / "tokenizer_config.json").is_file() else base)
        tokenizer = AutoTokenizer.from_pretrained(tok_src, trust_remote_code=True)
        if tokenizer.pad_token is None:
            tokenizer.pad_token = tokenizer.eos_token

        model = _load_auto(str(base), **_model_load_options(torch, device_map))
        if variant == "sft":
            model = PeftModel.from_pretrained(model, str(adapter), is_trainable=False)
        model.eval()
        _cache["model"] = model
        _cache["tokenizer"] = tokenizer
        _cache["variant"] = variant
        _cache["path"] = cache_key
        return model, tokenizer


def generate_completion(
    messages: list[dict[str, str]],
    *,
    variant: str = "sft",
    max_new_tokens: int = 360,
    base_path: str | Path | None = None,
    adapter_path: str | Path | None = None,
) -> str:
    import torch

    model, tokenizer = load_model(
        variant=variant,
        base_path=base_path,
        adapter_path=adapter_path,
    )
    try:
        prompt = tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True,
            enable_thinking=False,
        )
    except TypeError:
        prompt = tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True,
        )
    inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
    with torch.inference_mode():
        out = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            do_sample=False,
            pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
        )
    return tokenizer.decode(out[0][inputs["input_ids"].shape[-1] :], skip_special_tokens=True).strip()
