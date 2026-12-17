#!/usr/bin/env python3
"""Compare frozen SFT vs SFT+RAG on identical held-out cyber questions."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoModelForImageTextToText, AutoTokenizer

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.rag.retrieve import CyberRetriever, format_evidence_block  # noqa: E402
from research.rag.verify import verify_completion  # noqa: E402

FROZEN = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"
OUT = ROOT / "datasets" / "reports" / "training" / "qwen35-9b-combined-sft-h200" / "rag_ab"

SYSTEM = (
    "You are an evidence-grounded cybersecurity assessment assistant. "
    "Use only authorized workflows. Distinguish verified evidence from uncertainty. "
    "Do not invent CVE, CWE, ATT&CK, or tool results."
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_auto(model_path: str, **kwargs):
    try:
        return AutoModelForImageTextToText.from_pretrained(model_path, **kwargs)
    except (ValueError, OSError, AttributeError):
        return AutoModelForCausalLM.from_pretrained(model_path, **kwargs)


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def first_row(rows: list[dict], pred) -> dict | None:
    for row in rows:
        if pred(row.get("metadata") or {}):
            return row
    return None


def build_cases() -> list[dict[str, Any]]:
    know = load_jsonl(ROOT / "datasets" / "testing" / "test.jsonl")
    exp = load_jsonl(ROOT / "datasets" / "expansions" / "sft_general_v1" / "splits" / "test.jsonl")
    all_rows = know + exp
    specs = [
        ("vulnerability", lambda m: m.get("task_type") == "cve_analysis"),
        ("web", lambda m: m.get("task_type") == "web_vuln_label_lookup"),
        ("host", lambda m: m.get("task_type") == "host_security_analysis"),
        ("cloud", lambda m: m.get("task_type") == "cloud_security_reasoning"),
        ("evidence", lambda m: m.get("task_type") == "evidence_verification"),
    ]
    # pick first + a couple more CVE/OWASP for breadth
    cases: list[dict[str, Any]] = []
    used = set()
    for cap, pred in specs:
        row = first_row(all_rows, pred)
        if row and row["example_id"] not in used:
            used.add(row["example_id"])
            cases.append({"capability": cap, "row": row})

    # extra held-out CVE / OWASP / ATT&CK samples
    extra = 0
    for row in all_rows:
        meta = row.get("metadata") or {}
        eid = row.get("example_id")
        if eid in used:
            continue
        if meta.get("task_type") in {"cve_analysis", "web_vuln_label_lookup", "attack_technique_lookup", "host_security_analysis"}:
            cases.append({"capability": meta.get("task_type"), "row": row})
            used.add(eid)
            extra += 1
            if extra >= 7:
                break
    return cases


def gold_of(row: dict) -> str:
    return next((m.get("content") or "" for m in row.get("messages") or [] if m.get("role") == "assistant"), "")


def prompt_messages(row: dict, evidence_block: str | None) -> list[dict[str, str]]:
    msgs = [m for m in (row.get("messages") or []) if m.get("role") != "assistant"]
    # ensure system
    if not any(m.get("role") == "system" for m in msgs):
        msgs = [{"role": "system", "content": SYSTEM}] + msgs
    if evidence_block:
        # append evidence to the last user turn
        out = []
        for i, m in enumerate(msgs):
            if m.get("role") == "user" and i == max(j for j, x in enumerate(msgs) if x.get("role") == "user"):
                out.append(
                    {
                        "role": "user",
                        "content": f"{m.get('content')}\n\n{evidence_block}",
                    }
                )
            else:
                out.append(m)
        return out
    return msgs


@torch.inference_mode()
def generate(model, tokenizer, messages: list[dict[str, str]], max_new_tokens: int = 360) -> str:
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
    out = model.generate(
        **inputs,
        max_new_tokens=max_new_tokens,
        do_sample=False,
        pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
    )
    return tokenizer.decode(out[0][inputs["input_ids"].shape[-1] :], skip_special_tokens=True).strip()


def factual_match(capability: str, completion: str, gold: str, retrieved: list[dict]) -> dict[str, Any]:
    """Lightweight gold-vs-pred checks where labels are deterministic."""
    cl = completion.lower()
    gl = gold.lower()
    details: dict[str, Any] = {}
    ok = None
    if "cve" in capability or "vulnerability" in capability:
        # compare CWE sets mentioned
        import re

        g_cwe = set(x.upper() for x in re.findall(r"CWE-\d+", gold, flags=re.I))
        p_cwe = set(x.upper() for x in re.findall(r"CWE-\d+", completion, flags=re.I))
        details["gold_cwe"] = sorted(g_cwe)
        details["pred_cwe"] = sorted(p_cwe)
        if g_cwe:
            ok = bool(g_cwe & p_cwe)
    if "web" in capability or "web_vuln" in capability:
        for cat in ["cmdi", "sqli", "xss", "pathtraver", "ldapi"]:
            if cat in gl:
                details["gold_cat"] = cat
                ok = cat in cl
                break
        import re

        g_cwe = set(x.upper() for x in re.findall(r"CWE-\d+", gold, flags=re.I))
        p_cwe = set(x.upper() for x in re.findall(r"CWE-\d+", completion, flags=re.I))
        details["gold_cwe"] = sorted(g_cwe)
        details["pred_cwe"] = sorted(p_cwe)
        if ok is None and g_cwe:
            ok = bool(g_cwe & p_cwe)
    if "host" in capability or "attack" in capability or "cloud" in capability:
        # technique name from retrieved preferred
        names = []
        for d in retrieved:
            if d.get("source") == "mitre_attack":
                n = (d.get("labels") or {}).get("name")
                if n:
                    names.append(n.lower())
        if names:
            details["expected_names"] = names
            ok = any(n in cl for n in names)
        else:
            # fallback: share a distinctive gold token window
            ok = None
    return {"label_match": ok, **details}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", default=str(INDEX))
    parser.add_argument("--adapter", default=str(FROZEN))
    parser.add_argument("--base", default=str(BASE))
    parser.add_argument("--top-k", type=int, default=4)
    parser.add_argument("--max-new-tokens", type=int, default=360)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    os.chdir(ROOT)
    if "CUDA_VISIBLE_DEVICES" not in os.environ:
        os.environ["CUDA_VISIBLE_DEVICES"] = "0"

    if not (Path(args.adapter) / "FROZEN.json").exists() and "FROZEN" not in str(args.adapter):
        print("WARNING: adapter does not look frozen", flush=True)

    OUT.mkdir(parents=True, exist_ok=True)
    cases = build_cases()
    if args.limit:
        cases = cases[: args.limit]
    print(json.dumps({"n_cases": len(cases), "ids": [c["row"]["example_id"] for c in cases]}, indent=2), flush=True)

    retriever = CyberRetriever(args.index)
    tokenizer = AutoTokenizer.from_pretrained(args.adapter, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    print("loading frozen SFT...", flush=True)
    model = load_auto(args.base, torch_dtype=torch.bfloat16, trust_remote_code=True, device_map="cuda:0")
    model = PeftModel.from_pretrained(model, args.adapter)
    model.eval()

    results = []
    for i, case in enumerate(cases, 1):
        row = case["row"]
        eid = row["example_id"]
        gold = gold_of(row)
        user = next((m["content"] for m in row["messages"] if m["role"] == "user"), "")
        print(f"[{i}/{len(cases)}] {eid}", flush=True)

        retrieved = retriever.retrieve(user, top_k=args.top_k)
        evidence = format_evidence_block(retrieved)

        # A: SFT only
        comp_a = generate(model, tokenizer, prompt_messages(row, None), max_new_tokens=args.max_new_tokens)
        # B: SFT + RAG
        comp_b = generate(model, tokenizer, prompt_messages(row, evidence), max_new_tokens=args.max_new_tokens)

        ver_a = verify_completion(comp_a, retrieved)
        ver_b = verify_completion(comp_b, retrieved)
        fact_a = factual_match(str(case["capability"]), comp_a, gold, retrieved)
        fact_b = factual_match(str(case["capability"]), comp_b, gold, retrieved)

        item = {
            "example_id": eid,
            "capability": case["capability"],
            "user": user,
            "gold_preview": gold[:400],
            "retrieved": [
                {
                    "doc_id": d.get("doc_id"),
                    "source": d.get("source"),
                    "match": d.get("match"),
                    "matched_id": d.get("matched_id"),
                    "labels": d.get("labels"),
                    "source_ref": d.get("source_ref"),
                    "score": d.get("score"),
                }
                for d in retrieved
            ],
            "sft": {
                "completion": comp_a,
                "verification": ver_a,
                "factual": fact_a,
            },
            "sft_rag": {
                "completion": comp_b,
                "verification": ver_b,
                "factual": fact_b,
            },
        }
        results.append(item)
        print(
            json.dumps(
                {
                    "id": eid,
                    "sft_verify": ver_a["overall"],
                    "rag_verify": ver_b["overall"],
                    "sft_label_match": fact_a.get("label_match"),
                    "rag_label_match": fact_b.get("label_match"),
                },
                ensure_ascii=False,
            ),
            flush=True,
        )

    summary = {
        "generated_at_utc": utc_now(),
        "adapter": args.adapter,
        "index": args.index,
        "n_cases": len(results),
        "verification": {
            "sft": {},
            "sft_rag": {},
        },
        "label_match": {
            "sft_true": 0,
            "sft_false": 0,
            "sft_none": 0,
            "sft_rag_true": 0,
            "sft_rag_false": 0,
            "sft_rag_none": 0,
        },
    }
    for side in ("sft", "sft_rag"):
        bucket = summary["verification"][side]
        for r in results:
            overall = r[side]["verification"]["overall"]
            bucket[overall] = bucket.get(overall, 0) + 1
            lm = r[side]["factual"].get("label_match")
            if lm is True:
                summary["label_match"][f"{side}_true"] += 1
            elif lm is False:
                summary["label_match"][f"{side}_false"] += 1
            else:
                summary["label_match"][f"{side}_none"] += 1

    out_json = OUT / "sft_vs_rag.json"
    out_md = OUT / "sft_vs_rag.md"
    out_json.write_text(json.dumps({"summary": summary, "results": results}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "# SFT vs SFT+RAG (frozen checkpoint-1000)",
        "",
        f"- Generated: `{summary['generated_at_utc']}`",
        f"- Adapter: `{args.adapter}`",
        f"- Index: `{args.index}`",
        f"- Cases: **{len(results)}**",
        "",
        "## Verification overall",
        "",
        f"- SFT: `{summary['verification']['sft']}`",
        f"- SFT+RAG: `{summary['verification']['sft_rag']}`",
        "",
        "## Deterministic label match vs gold",
        "",
        f"- SFT true/false/none: "
        f"{summary['label_match']['sft_true']}/"
        f"{summary['label_match']['sft_false']}/"
        f"{summary['label_match']['sft_none']}",
        f"- SFT+RAG true/false/none: "
        f"{summary['label_match']['sft_rag_true']}/"
        f"{summary['label_match']['sft_rag_false']}/"
        f"{summary['label_match']['sft_rag_none']}",
        "",
        "| id | capability | sft_verify | rag_verify | sft_label | rag_label |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            "| {id} | {cap} | {sv} | {rv} | {sl} | {rl} |".format(
                id=r["example_id"],
                cap=r["capability"],
                sv=r["sft"]["verification"]["overall"],
                rv=r["sft_rag"]["verification"]["overall"],
                sl=r["sft"]["factual"].get("label_match"),
                rl=r["sft_rag"]["factual"].get("label_match"),
            )
        )
    lines.append("")
    for r in results:
        lines.append(f"### {r['example_id']}")
        lines.append("")
        lines.append("**SFT**")
        lines.append("```")
        lines.append(r["sft"]["completion"][:900])
        lines.append("```")
        lines.append("")
        lines.append("**SFT+RAG**")
        lines.append("```")
        lines.append(r["sft_rag"]["completion"][:900])
        lines.append("```")
        lines.append("")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)
    print(f"wrote {out_md}", flush=True)


if __name__ == "__main__":
    main()
