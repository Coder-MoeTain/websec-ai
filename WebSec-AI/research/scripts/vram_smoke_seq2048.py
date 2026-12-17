#!/usr/bin/env python3
"""Follow-up VRAM smoke at seq_len=2048."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
REPORT = ROOT / "datasets" / "reports" / "VRAM_SMOKE_5080.json"
MD = ROOT / "datasets" / "reports" / "VRAM_SMOKE_5080.md"


def main() -> None:
    model_path = str(MODEL)
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "gpu": torch.cuda.get_device_name(0),
        "seq_target": 2048,
    }
    torch.cuda.empty_cache()
    torch.cuda.reset_peak_memory_stats()
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    tok = AutoTokenizer.from_pretrained(model_path, trust_remote_code=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(
        model_path,
        quantization_config=bnb,
        device_map="auto",
        trust_remote_code=True,
        dtype=torch.bfloat16,
        attn_implementation="sdpa",
    )
    targets = [
        "q_proj",
        "k_proj",
        "v_proj",
        "o_proj",
        "gate_proj",
        "up_proj",
        "down_proj",
        "in_proj",
        "out_proj",
    ]
    model = get_peft_model(
        model,
        LoraConfig(
            r=16,
            lora_alpha=32,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=targets,
        ),
    )
    # Enable checkpointing for longer context on 16GB
    if hasattr(model, "gradient_checkpointing_enable"):
        model.gradient_checkpointing_enable()
        report["gradient_checkpointing"] = True
    if hasattr(model, "enable_input_require_grads"):
        model.enable_input_require_grads()

    results = {}
    for seq in (512, 1024, 2048):
        torch.cuda.empty_cache()
        torch.cuda.reset_peak_memory_stats()
        text = "Authorized lab CVE analysis requires evidence-grounded CWE mapping. " * 800
        try:
            batch = tok(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=seq,
                padding="max_length",
            )
            batch = {k: v.cuda() for k, v in batch.items()}
            labels = batch["input_ids"].clone()
            model.train()
            out = model(**batch, labels=labels)
            out.loss.backward()
            peak_a = round(torch.cuda.max_memory_allocated() / (1024**3), 3)
            peak_r = round(torch.cuda.max_memory_reserved() / (1024**3), 3)
            results[str(seq)] = {
                "status": "PASS" if peak_a < 15.5 else "PASS_WITH_OOM_RISK",
                "seq_len": int(batch["input_ids"].shape[1]),
                "peak_allocated_gb": peak_a,
                "peak_reserved_gb": peak_r,
                "loss": float(out.loss.detach().float().cpu()),
                "fits_16gb": peak_a < 15.5,
            }
            # free grads between trials
            model.zero_grad(set_to_none=True)
            del out, batch, labels
        except torch.cuda.OutOfMemoryError as exc:
            results[str(seq)] = {"status": "OOM", "error": str(exc)[:500]}
            torch.cuda.empty_cache()

    report["by_seq_len"] = results
    # overall: short smoke already passed; longest successful seq defines pilot recommendation
    ok_seqs = [int(k) for k, v in results.items() if v.get("fits_16gb")]
    report["recommended_max_seq_length"] = max(ok_seqs) if ok_seqs else 256
    report["status"] = "PASS_WITH_LIMITATIONS" if ok_seqs and 2048 not in ok_seqs else (
        "PASS" if ok_seqs else "FAIL"
    )

    prev = json.loads(REPORT.read_text(encoding="utf-8"))
    prev["longer_seq_smoke"] = report
    prev["status"] = report["status"]
    prev["recommended_max_seq_length"] = report["recommended_max_seq_length"]
    prev["seq2048_smoke"] = results.get("2048")
    if results.get("1024"):
        prev["peak_allocated_gb_seq1024"] = results["1024"].get("peak_allocated_gb")
    REPORT.write_text(json.dumps(prev, indent=2) + "\n", encoding="utf-8")
    lines = ["", "## Longer sequence smoke (with gradient checkpointing)", ""]
    for k, v in results.items():
        lines.append(f"- seq {k}: `{v.get('status')}` peak={v.get('peak_allocated_gb')} GB")
    lines.append(f"- recommended_max_seq_length: **{report['recommended_max_seq_length']}**")
    MD.write_text(MD.read_text(encoding="utf-8") + "\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
