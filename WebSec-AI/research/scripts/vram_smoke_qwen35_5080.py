#!/usr/bin/env python3
"""RTX 5080 QLoRA single-step VRAM smoke for Qwen3.5-9B-Base. No full training."""

from __future__ import annotations

import json
import traceback
from datetime import datetime, timezone
from pathlib import Path

import torch

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "datasets" / "reports"
LOCAL = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
HF_ID = "Qwen/Qwen3.5-9B-Base"


def gb(x: int) -> float:
    return round(x / (1024**3), 3)


def main() -> None:
    report: dict = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "cuda": torch.cuda.is_available(),
        "status": "FAIL",
    }
    if not torch.cuda.is_available():
        report["error"] = "CUDA not available"
        (REPORTS / "VRAM_SMOKE_5080.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        raise SystemExit(1)

    model_path = str(LOCAL if LOCAL.exists() else HF_ID)
    report["model_path"] = model_path
    torch.cuda.reset_peak_memory_stats()
    torch.cuda.empty_cache()

    try:
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
        from peft import LoraConfig, get_peft_model

        bnb = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
        )
        tok = AutoTokenizer.from_pretrained(model_path, trust_remote_code=True)
        if tok.pad_token is None:
            tok.pad_token = tok.eos_token

        # Prefer text-only causal LM; fall back if multimodal class required
        try:
            model = AutoModelForCausalLM.from_pretrained(
                model_path,
                quantization_config=bnb,
                device_map="auto",
                trust_remote_code=True,
                torch_dtype=torch.bfloat16,
                attn_implementation="sdpa",
            )
            report["load_class"] = "AutoModelForCausalLM"
        except Exception as exc:  # noqa: BLE001
            report["causal_lm_error"] = str(exc)
            from transformers import AutoModel

            model = AutoModel.from_pretrained(
                model_path,
                quantization_config=bnb,
                device_map="auto",
                trust_remote_code=True,
                torch_dtype=torch.bfloat16,
            )
            report["load_class"] = "AutoModel"

        # Discover LoRA targets
        names = [n for n, _ in model.named_modules()]
        candidates = [
            "q_proj", "k_proj", "v_proj", "o_proj",
            "gate_proj", "up_proj", "down_proj",
            "in_proj", "out_proj",
        ]
        present = sorted({c for c in candidates if any(n.endswith(c) or f".{c}" in n for n in names)})
        report["lora_target_modules_found"] = present
        if not present:
            present = ["q_proj", "v_proj"]
            report["lora_target_modules_fallback"] = present

        peft_cfg = LoraConfig(
            r=16,
            lora_alpha=32,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=present,
        )
        try:
            model = get_peft_model(model, peft_cfg)
            report["peft_applied"] = True
        except Exception as exc:  # noqa: BLE001
            report["peft_error"] = str(exc)
            report["peft_applied"] = False

        messages = [
            {"role": "system", "content": "You are a cybersecurity assistant."},
            {"role": "user", "content": "Summarize what CVE analysis requires."},
            {"role": "assistant", "content": "Use only evidence-supported facts."},
        ]
        try:
            prompt = tok.apply_chat_template(
                messages,
                tokenize=False,
                add_generation_prompt=False,
                enable_thinking=False,
            )
            report["chat_template_ok"] = True
        except TypeError:
            prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=False)
            report["chat_template_ok"] = True
            report["enable_thinking_kw_unsupported"] = True
        except Exception as exc:  # noqa: BLE001
            prompt = "\n".join(m["content"] for m in messages)
            report["chat_template_ok"] = False
            report["chat_template_error"] = str(exc)

        batch = tok(
            prompt,
            return_tensors="pt",
            truncation=True,
            max_length=2048,
            padding=True,
        )
        batch = {k: v.to(model.device if hasattr(model, "device") else "cuda") for k, v in batch.items()}
        labels = batch["input_ids"].clone()
        model.train()
        out = model(**batch, labels=labels)
        loss = out.loss
        loss.backward()
        report["loss"] = float(loss.detach().float().cpu())
        report["seq_len"] = int(batch["input_ids"].shape[1])
        report["peak_allocated_gb"] = gb(torch.cuda.max_memory_allocated())
        report["peak_reserved_gb"] = gb(torch.cuda.max_memory_reserved())
        report["fits_16gb"] = report["peak_allocated_gb"] < 15.5
        report["status"] = "PASS" if report["fits_16gb"] else "PASS_WITH_OOM_RISK"
    except Exception as exc:  # noqa: BLE001
        report["status"] = "FAIL"
        report["error"] = str(exc)
        report["traceback"] = traceback.format_exc()[-4000:]

    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "VRAM_SMOKE_5080.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md = [
        "# VRAM Smoke — RTX 5080 Qwen3.5-9B-Base QLoRA",
        "",
        f"Status: **`{report['status']}`**",
        "",
        f"- GPU: {report.get('gpu')}",
        f"- Model: `{report.get('model_path')}`",
        f"- Peak allocated: {report.get('peak_allocated_gb')} GB",
        f"- Peak reserved: {report.get('peak_reserved_gb')} GB",
        f"- Seq len: {report.get('seq_len')}",
        f"- LoRA targets: {report.get('lora_target_modules_found')}",
        f"- Chat template OK: {report.get('chat_template_ok')}",
        f"- PEFT applied: {report.get('peft_applied')}",
    ]
    if report.get("error"):
        md += ["", f"Error: `{report['error']}`"]
    (REPORTS / "VRAM_SMOKE_5080.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in report if k != "traceback"}, indent=2))


if __name__ == "__main__":
    main()
