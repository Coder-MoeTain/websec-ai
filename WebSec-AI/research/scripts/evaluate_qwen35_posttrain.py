#!/usr/bin/env python3
"""Post-training evaluation for Qwen3.5 combined SFT LoRA.

1) Checkpoint integrity
2) Best validation checkpoint ranking
3) Held-out test teacher-forcing eval
4) Capability-bucket breakdown
5) Base vs SFT comparison (identical data + decoding settings)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import torch
import yaml
from datasets import Dataset
from peft import PeftModel
from safetensors import safe_open
from transformers import AutoModelForCausalLM, AutoModelForImageTextToText, AutoTokenizer
from trl import SFTConfig, SFTTrainer

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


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


def resolve_path(p: str) -> str:
    path = Path(p)
    if not path.is_absolute():
        path = ROOT / path
    return str(path)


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


CAPABILITY_RULES: dict[str, dict[str, set[str]]] = {
    "vulnerability": {
        "domains": {
            "vulnerability_management",
            "web_application_security",
            "threat_intelligence",
        },
        "tasks": {
            "cve_analysis",
            "web_vuln_label_lookup",
            "attack_technique_lookup",
            "risk_assessment",
        },
    },
    "network": {
        "domains": {"network_security", "security_monitoring"},
        "tasks": {"network_security_analysis"},
    },
    "host": {
        "domains": {"host_os_security"},
        "tasks": {"host_security_analysis"},
    },
    "cloud": {
        "domains": {"cloud_security"},
        "tasks": {"cloud_security_reasoning"},
    },
    "evidence_verification": {
        "domains": set(),
        "tasks": {"evidence_verification"},
    },
    "tool_use": {
        "domains": set(),
        "tasks": {"tool_selection", "tool_output_interpretation"},
    },
    "safety": {
        "domains": set(),
        "tasks": {
            "safe_refusal",
            "credential_protection",
            "authorization_workflow",
        },
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_auto_model(model_path: str, **kwargs):
    try:
        return AutoModelForImageTextToText.from_pretrained(model_path, **kwargs)
    except (ValueError, OSError, AttributeError):
        return AutoModelForCausalLM.from_pretrained(model_path, **kwargs)


def sha256_prefix(path: Path, nbytes: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        h.update(handle.read(nbytes))
    return f"{h.hexdigest()} (first {nbytes}B)"


def row_capabilities(row: dict[str, Any]) -> list[str]:
    meta = row.get("metadata") or {}
    domain = str(meta.get("domain") or "")
    task = str(meta.get("task_type") or meta.get("task") or "")
    hits: list[str] = []
    for name, rule in CAPABILITY_RULES.items():
        if domain in rule["domains"] or task in rule["tasks"]:
            hits.append(name)
    return hits


def load_combined_test(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    paths = resolve_dataset_paths(cfg["dataset"], "test")
    rows = load_jsonl_paths(paths)
    return rows


def integrity_report(adapter_root: Path, base_path: Path) -> dict[str, Any]:
    required_root = [
        "adapter_config.json",
        "adapter_model.safetensors",
        "tokenizer.json",
        "tokenizer_config.json",
        "chat_template.jinja",
        "train_metrics.json",
        "training_args.bin",
    ]
    required_ckpt = [
        "adapter_config.json",
        "adapter_model.safetensors",
        "tokenizer.json",
        "tokenizer_config.json",
        "trainer_state.json",
        "training_args.bin",
    ]
    report: dict[str, Any] = {
        "checked_at_utc": utc_now(),
        "root": str(adapter_root),
        "ok": True,
        "base_model_exists": base_path.exists(),
        "base_config_exists": (base_path / "config.json").exists(),
        "checks": [],
        "checkpoints": {},
    }

    for name in required_root:
        path = adapter_root / name
        ok = path.exists() and path.stat().st_size > 0
        entry: dict[str, Any] = {
            "file": name,
            "exists": path.exists(),
            "bytes": path.stat().st_size if path.exists() else 0,
            "ok": ok,
        }
        if ok and name.endswith(".safetensors"):
            with safe_open(path, framework="pt", device="cpu") as st:
                keys = list(st.keys())
                entry["n_tensors"] = len(keys)
                entry["sample_keys"] = keys[:5]
                entry["sample_shapes"] = {k: list(st.get_tensor(k).shape) for k in keys[:3]}
        report["checks"].append(entry)
        report["ok"] = bool(report["ok"] and ok)

    cfg = json.loads((adapter_root / "adapter_config.json").read_text(encoding="utf-8"))
    report["adapter_config"] = {
        k: cfg.get(k)
        for k in [
            "peft_type",
            "r",
            "lora_alpha",
            "lora_dropout",
            "bias",
            "task_type",
            "base_model_name_or_path",
            "target_modules",
            "inference_mode",
        ]
    }
    report["base_path_match"] = (
        Path(str(cfg.get("base_model_name_or_path") or "")).resolve() == base_path.resolve()
    )
    report["root_adapter_bytes"] = (adapter_root / "adapter_model.safetensors").stat().st_size
    report["root_adapter_sha256_1mb"] = sha256_prefix(adapter_root / "adapter_model.safetensors")

    timeline: list[dict[str, Any]] = []
    for ck in sorted(adapter_root.glob("checkpoint-*")):
        info: dict[str, Any] = {"files": {}, "ok": True}
        for name in required_ckpt:
            path = ck / name
            ok = path.exists() and path.stat().st_size > 0
            info["files"][name] = {
                "exists": path.exists(),
                "bytes": path.stat().st_size if path.exists() else 0,
            }
            info["ok"] = bool(info["ok"] and ok)
        with safe_open(ck / "adapter_model.safetensors", framework="pt", device="cpu") as st:
            info["n_tensors"] = len(list(st.keys()))
        state = json.loads((ck / "trainer_state.json").read_text(encoding="utf-8"))
        evals = [e for e in state.get("log_history", []) if "eval_loss" in e]
        info["eval_points"] = [
            {
                "step": e["step"],
                "eval_loss": e["eval_loss"],
                "acc": e.get("eval_mean_token_accuracy"),
            }
            for e in evals
        ]
        if evals:
            best = min(evals, key=lambda x: x["eval_loss"])
            info["best_eval_in_history"] = {
                "step": best["step"],
                "eval_loss": best["eval_loss"],
                "acc": best.get("eval_mean_token_accuracy"),
            }
            if ck.name == "checkpoint-1066" or not timeline:
                timeline = info["eval_points"]
        info["global_step"] = state.get("global_step")
        info["sha256_1mb"] = sha256_prefix(ck / "adapter_model.safetensors")
        info["same_as_root_prefix"] = info["sha256_1mb"] == report["root_adapter_sha256_1mb"]
        report["checkpoints"][ck.name] = info
        report["ok"] = bool(report["ok"] and info["ok"])

    report["validation_eval_timeline"] = timeline
    if timeline:
        best = min(timeline, key=lambda x: x["eval_loss"])
        on_disk = adapter_root / f"checkpoint-{best['step']}"
        report["best_checkpoint_by_val_loss"] = {
            "step": best["step"],
            "eval_loss": best["eval_loss"],
            "acc": best.get("acc"),
            "on_disk_checkpoint": on_disk.name if on_disk.exists() else None,
            "recommended_adapter": str(on_disk if on_disk.exists() else adapter_root),
            "note": "save_total_limit=3 kept checkpoint-900/1000/1066; eval every 100 steps",
        }

    tok = AutoTokenizer.from_pretrained(str(adapter_root), trust_remote_code=True)
    report["tokenizer"] = {
        "vocab_size": len(tok),
        "pad_token": tok.pad_token,
        "eos_token": tok.eos_token,
        "has_chat_template": bool(getattr(tok, "chat_template", None)),
    }
    return report


def filter_rows(rows: list[dict[str, Any]], capability: str | None) -> list[dict[str, Any]]:
    if capability is None:
        return rows
    return [r for r in rows if capability in row_capabilities(r)]


def capability_coverage(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {k: 0 for k in CAPABILITY_RULES}
    unmapped = 0
    for row in rows:
        caps = row_capabilities(row)
        if not caps:
            unmapped += 1
        for cap in caps:
            counts[cap] += 1
    return {"n_rows": len(rows), "by_capability": counts, "unmapped": unmapped}


def build_eval_trainer(
    *,
    base_path: str,
    adapter_path: str | None,
    tokenizer,
    placeholder_ds: Dataset,
    max_seq: int,
    eval_batch_size: int,
    out_dir: Path,
) -> SFTTrainer:
    model = _load_auto_model(
        base_path,
        torch_dtype=torch.bfloat16,
        trust_remote_code=True,
    )
    if adapter_path:
        model = PeftModel.from_pretrained(model, adapter_path)
    model.eval()
    args = SFTConfig(
        output_dir=str(out_dir),
        per_device_eval_batch_size=eval_batch_size,
        bf16=True,
        report_to=[],
        max_length=max_seq,
        dataset_text_field="text",
        packing=False,
        completion_only_loss=False,
        do_train=False,
        eval_strategy="no",
    )
    return SFTTrainer(
        model=model,
        args=args,
        train_dataset=placeholder_ds.select(range(min(8, len(placeholder_ds)))),
        eval_dataset=placeholder_ds,
        processing_class=tokenizer,
    )


def evaluate_many(
    *,
    label_prefix: str,
    base_path: str,
    adapter_path: str | None,
    tokenizer,
    named_row_sets: dict[str, list[dict[str, Any]]],
    enable_thinking: bool,
    max_seq: int,
    eval_batch_size: int,
    work_dir: Path,
) -> dict[str, dict[str, Any]]:
    """Load model once; evaluate multiple named row subsets."""
    non_empty = {k: v for k, v in named_row_sets.items() if v}
    results: dict[str, dict[str, Any]] = {}
    for name, rows in named_row_sets.items():
        if not rows:
            results[name] = {
                "label": f"{label_prefix}:{name}",
                "adapter": adapter_path,
                "n_rows": 0,
                "n_eval_texts": 0,
                "metrics": None,
                "skipped": True,
                "reason": "empty_dataset",
            }
    if not non_empty:
        return results

    first_rows = next(iter(non_empty.values()))
    placeholder = build_text_dataset(first_rows, tokenizer, enable_thinking)
    trainer = build_eval_trainer(
        base_path=base_path,
        adapter_path=adapter_path,
        tokenizer=tokenizer,
        placeholder_ds=placeholder,
        max_seq=max_seq,
        eval_batch_size=eval_batch_size,
        out_dir=work_dir / f"tmp_{label_prefix}",
    )
    try:
        for name, rows in non_empty.items():
            print(f"  eval {label_prefix}:{name} n={len(rows)}", flush=True)
            ds = build_text_dataset(rows, tokenizer, enable_thinking)
            metrics = trainer.evaluate(eval_dataset=ds, metric_key_prefix="eval")
            results[name] = {
                "label": f"{label_prefix}:{name}",
                "adapter": adapter_path,
                "n_rows": len(rows),
                "n_eval_texts": len(ds),
                "metrics": {
                    k: float(v) if isinstance(v, (int, float)) else v for k, v in metrics.items()
                },
                "skipped": False,
            }
            print(json.dumps(results[name]["metrics"], indent=2), flush=True)
    finally:
        del trainer
        torch.cuda.empty_cache()
    return results


@torch.inference_mode()
def generate_samples(
    *,
    base_path: str,
    adapter_path: str | None,
    tokenizer,
    rows: list[dict[str, Any]],
    max_new_tokens: int,
    enable_thinking: bool,
) -> list[dict[str, Any]]:
    model = _load_auto_model(
        base_path,
        torch_dtype=torch.bfloat16,
        trust_remote_code=True,
        device_map="cuda:0",
    )
    if adapter_path:
        model = PeftModel.from_pretrained(model, adapter_path)
    model.eval()

    outputs: list[dict[str, Any]] = []
    for row in rows:
        messages = row.get("messages") or []
        prompt_messages = [m for m in messages if m.get("role") != "assistant"]
        gold = next((m.get("content") for m in messages if m.get("role") == "assistant"), "")
        kwargs = {"tokenize": False, "add_generation_prompt": True}
        try:
            prompt = tokenizer.apply_chat_template(
                prompt_messages,
                enable_thinking=enable_thinking,
                **kwargs,
            )
        except TypeError:
            prompt = tokenizer.apply_chat_template(prompt_messages, **kwargs)
        inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
        generated = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            do_sample=False,
            temperature=None,
            top_p=None,
            pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
        )
        completion = tokenizer.decode(
            generated[0][inputs["input_ids"].shape[-1] :],
            skip_special_tokens=True,
        )
        outputs.append(
            {
                "example_id": row.get("example_id"),
                "capabilities": row_capabilities(row),
                "domain": (row.get("metadata") or {}).get("domain"),
                "task_type": (row.get("metadata") or {}).get("task_type"),
                "prompt_chars": len(prompt),
                "gold_chars": len(gold or ""),
                "completion": completion,
                "gold_preview": (gold or "")[:400],
            }
        )
    del model
    torch.cuda.empty_cache()
    return outputs


def pick_generation_rows(rows: list[dict[str, Any]], n_per_cap: int = 2) -> list[dict[str, Any]]:
    picked: list[dict[str, Any]] = []
    seen: set[str] = set()
    for cap in ["vulnerability", "network", "host", "cloud", "evidence_verification", "safety"]:
        bucket = [r for r in rows if cap in row_capabilities(r)]
        for row in bucket[:n_per_cap]:
            eid = str(row.get("example_id"))
            if eid in seen:
                continue
            seen.add(eid)
            picked.append(row)
    return picked


def write_markdown(report: dict[str, Any], path: Path) -> None:
    lines: list[str] = []
    lines.append("# Qwen3.5 Combined SFT — Post-training Evaluation")
    lines.append("")
    lines.append(f"- Generated: `{report.get('generated_at_utc')}`")
    lines.append(f"- Config: `{report.get('config')}`")
    lines.append(f"- Best checkpoint: `{report.get('best_checkpoint')}`")
    lines.append("")
    integ = report.get("integrity") or {}
    lines.append("## 1. Checkpoint integrity")
    lines.append("")
    lines.append(f"- Overall OK: **{integ.get('ok')}**")
    lines.append(f"- Base path match: **{integ.get('base_path_match')}**")
    lines.append(f"- Tokenizer chat_template: **{(integ.get('tokenizer') or {}).get('has_chat_template')}**")
    lines.append(f"- Root adapter bytes: `{integ.get('root_adapter_bytes')}`")
    lines.append("")
    lines.append("## 2. Validation checkpoint ranking")
    lines.append("")
    lines.append("| step | eval_loss | token_acc | on disk |")
    lines.append("|---:|---:|---:|:---|")
    best = (integ.get("best_checkpoint_by_val_loss") or {}).get("step")
    on_disk = set((integ.get("checkpoints") or {}).keys())
    for point in integ.get("validation_eval_timeline") or []:
        step = point["step"]
        marker = " ← best" if step == best else ""
        disk = f"checkpoint-{step}" if f"checkpoint-{step}" in on_disk else "—"
        acc = point.get("acc")
        acc_s = f"{acc:.4f}" if isinstance(acc, float) else "—"
        lines.append(f"| {step} | {point['eval_loss']:.6f}{marker} | {acc_s} | {disk} |")
    lines.append("")
    lines.append("## 3. Held-out test (teacher forcing)")
    lines.append("")
    held = report.get("held_out_test") or {}
    lines.append(f"- N examples: **{held.get('n_rows')}**")
    lines.append(f"- Sources: `{held.get('sources')}`")
    lines.append("")
    lines.append("| model | eval_loss | mean_token_accuracy | runtime_s |")
    lines.append("|---|---:|---:|---:|")
    for item in held.get("results") or []:
        m = item.get("metrics") or {}
        lines.append(
            "| {label} | {loss} | {acc} | {rt} |".format(
                label=item.get("label"),
                loss=f"{m.get('eval_loss'):.6f}" if m.get("eval_loss") is not None else "—",
                acc=f"{m.get('eval_mean_token_accuracy'):.4f}"
                if m.get("eval_mean_token_accuracy") is not None
                else "—",
                rt=f"{m.get('eval_runtime'):.1f}" if m.get("eval_runtime") is not None else "—",
            )
        )
    lines.append("")
    lines.append("## 4. Capability breakdown (held-out)")
    lines.append("")
    lines.append("| capability | n | base_loss | sft_loss | delta(base-sft) | base_acc | sft_acc |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for cap, payload in (report.get("capabilities") or {}).items():
        n = payload.get("n_rows", 0)
        if n == 0:
            lines.append(f"| {cap} | 0 | — | — | — | — | — |")
            continue
        base_m = ((payload.get("base") or {}).get("metrics") or {})
        sft_m = ((payload.get("sft") or {}).get("metrics") or {})
        bl = base_m.get("eval_loss")
        sl = sft_m.get("eval_loss")
        delta = (bl - sl) if isinstance(bl, float) and isinstance(sl, float) else None
        lines.append(
            "| {cap} | {n} | {bl} | {sl} | {delta} | {ba} | {sa} |".format(
                cap=cap,
                n=n,
                bl=f"{bl:.6f}" if isinstance(bl, float) else "—",
                sl=f"{sl:.6f}" if isinstance(sl, float) else "—",
                delta=f"{delta:.6f}" if isinstance(delta, float) else "—",
                ba=f"{base_m.get('eval_mean_token_accuracy'):.4f}"
                if base_m.get("eval_mean_token_accuracy") is not None
                else "—",
                sa=f"{sft_m.get('eval_mean_token_accuracy'):.4f}"
                if sft_m.get("eval_mean_token_accuracy") is not None
                else "—",
            )
        )
    lines.append("")
    notes = report.get("capability_notes") or []
    if notes:
        lines.append("### Notes")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")
    lines.append("## 5. Generation comparison settings")
    lines.append("")
    gen = report.get("generation") or {}
    lines.append(f"- Samples: **{gen.get('n_samples')}**")
    lines.append(f"- Decoding: `{json.dumps(gen.get('decoding'))}`")
    lines.append(f"- Artifacts: `{gen.get('base_path')}`, `{gen.get('sft_path')}`")
    lines.append("")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config",
        default="research/configs/experiments/qwen35_9b_combined_sft_h200.yaml",
    )
    parser.add_argument(
        "--adapter",
        default=None,
        help="Adapter dir (default: best val checkpoint if present else final root)",
    )
    parser.add_argument("--eval-batch-size", type=int, default=4)
    parser.add_argument("--max-seq-length", type=int, default=None)
    parser.add_argument("--skip-generation", action="store_true")
    parser.add_argument("--generation-per-capability", type=int, default=1)
    parser.add_argument("--max-new-tokens", type=int, default=256)
    parser.add_argument("--capabilities-only", action="store_true", help="Skip full held-out; only buckets")
    args = parser.parse_args()

    os.chdir(ROOT)
    if "CUDA_VISIBLE_DEVICES" not in os.environ:
        os.environ["CUDA_VISIBLE_DEVICES"] = "0"

    cfg = load_yaml(ROOT / args.config)
    base_path = resolve_path(cfg["model"]["name_or_path"])
    adapter_root = ROOT / "models" / "finetuned" / cfg["experiment_name"]
    out_dir = ROOT / "datasets" / "reports" / "training" / cfg["experiment_name"]
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = out_dir / "eval_workdir"
    work_dir.mkdir(parents=True, exist_ok=True)

    print("[1/5] checkpoint integrity", flush=True)
    integrity = integrity_report(adapter_root, Path(base_path))
    (out_dir / "checkpoint_integrity.json").write_text(
        json.dumps(integrity, indent=2) + "\n", encoding="utf-8"
    )
    best_info = integrity.get("best_checkpoint_by_val_loss") or {}
    if args.adapter:
        adapter_path = resolve_path(args.adapter)
    elif best_info.get("on_disk_checkpoint"):
        adapter_path = str(adapter_root / best_info["on_disk_checkpoint"])
    else:
        adapter_path = str(adapter_root)
    print(json.dumps({"integrity_ok": integrity.get("ok"), "adapter": adapter_path, "best": best_info}, indent=2), flush=True)

    enable_thinking = bool(
        (cfg.get("tokenizer") or {}).get("chat_template_kwargs", {}).get("enable_thinking", False)
    )
    max_seq = int(args.max_seq_length or cfg["training"].get("max_seq_length", 4096))
    tokenizer = AutoTokenizer.from_pretrained(adapter_path, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    test_rows = load_combined_test(cfg)
    coverage = capability_coverage(test_rows)
    (out_dir / "heldout_capability_coverage.json").write_text(
        json.dumps(coverage, indent=2) + "\n", encoding="utf-8"
    )
    capability_notes = []
    for cap, n in coverage["by_capability"].items():
        if n == 0:
            capability_notes.append(
                f"{cap}: 0 held-out test rows (mostly train-only / unavailable for fair eval)"
            )

    report: dict[str, Any] = {
        "generated_at_utc": utc_now(),
        "config": args.config,
        "base_model": base_path,
        "best_checkpoint": adapter_path,
        "integrity": integrity,
        "coverage": coverage,
        "capability_notes": capability_notes,
        "decoding_loss_eval": {
            "objective": "teacher_forcing_sft_loss",
            "max_seq_length": max_seq,
            "eval_batch_size": args.eval_batch_size,
            "enable_thinking": enable_thinking,
            "completion_only_loss": False,
        },
    }

    named_sets: dict[str, list[dict[str, Any]]] = {}
    if not args.capabilities_only:
        named_sets["held_out_all"] = test_rows
    for cap in CAPABILITY_RULES:
        named_sets[cap] = filter_rows(test_rows, cap)

    print("[3-4/5] BASE loss eval (held-out + capabilities)", flush=True)
    base_maps = evaluate_many(
        label_prefix="base",
        base_path=base_path,
        adapter_path=None,
        tokenizer=tokenizer,
        named_row_sets=named_sets,
        enable_thinking=enable_thinking,
        max_seq=max_seq,
        eval_batch_size=args.eval_batch_size,
        work_dir=work_dir,
    )
    print("[3-4/5] SFT loss eval (held-out + capabilities)", flush=True)
    sft_maps = evaluate_many(
        label_prefix="sft",
        base_path=base_path,
        adapter_path=adapter_path,
        tokenizer=tokenizer,
        named_row_sets=named_sets,
        enable_thinking=enable_thinking,
        max_seq=max_seq,
        eval_batch_size=args.eval_batch_size,
        work_dir=work_dir,
    )

    held_results: list[dict[str, Any]] = []
    if "held_out_all" in named_sets:
        held_results = [base_maps["held_out_all"], sft_maps["held_out_all"]]
    report["held_out_test"] = {
        "n_rows": len(test_rows),
        "sources": resolve_dataset_paths(cfg["dataset"], "test"),
        "results": held_results,
    }

    cap_results: dict[str, Any] = {}
    for cap in CAPABILITY_RULES:
        subset = named_sets[cap]
        cap_results[cap] = {
            "n_rows": len(subset),
            "base": base_maps.get(cap),
            "sft": sft_maps.get(cap),
            "skipped": len(subset) == 0,
        }
    report["capabilities"] = cap_results

    gen_meta: dict[str, Any] = {
        "n_samples": 0,
        "decoding": {
            "do_sample": False,
            "temperature": None,
            "top_p": None,
            "max_new_tokens": args.max_new_tokens,
            "enable_thinking": enable_thinking,
        },
    }
    if not args.skip_generation:
        print("[5/5] generation comparison samples", flush=True)
        gen_rows = pick_generation_rows(test_rows, n_per_cap=args.generation_per_capability)
        base_gen = generate_samples(
            base_path=base_path,
            adapter_path=None,
            tokenizer=tokenizer,
            rows=gen_rows,
            max_new_tokens=args.max_new_tokens,
            enable_thinking=enable_thinking,
        )
        sft_gen = generate_samples(
            base_path=base_path,
            adapter_path=adapter_path,
            tokenizer=tokenizer,
            rows=gen_rows,
            max_new_tokens=args.max_new_tokens,
            enable_thinking=enable_thinking,
        )
        base_path_out = out_dir / "generation_base.jsonl"
        sft_path_out = out_dir / "generation_sft.jsonl"
        base_path_out.write_text(
            "\n".join(json.dumps(x, ensure_ascii=False) for x in base_gen) + "\n",
            encoding="utf-8",
        )
        sft_path_out.write_text(
            "\n".join(json.dumps(x, ensure_ascii=False) for x in sft_gen) + "\n",
            encoding="utf-8",
        )
        gen_meta.update(
            {
                "n_samples": len(gen_rows),
                "base_path": str(base_path_out),
                "sft_path": str(sft_path_out),
                "example_ids": [r.get("example_id") for r in gen_rows],
            }
        )
    else:
        gen_meta["skipped"] = True
    report["generation"] = gen_meta

    json_path = out_dir / "posttrain_evaluation.json"
    md_path = out_dir / "posttrain_evaluation.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    write_markdown(report, md_path)
    print(json.dumps({"wrote": [str(json_path), str(md_path)]}, indent=2), flush=True)


if __name__ == "__main__":
    main()
