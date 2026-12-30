#!/usr/bin/env python3
"""Run one model arm on the lab code-review test, or combine finished arms into a report.

Trains nothing, promotes nothing, contacts no website. Refuses to overwrite a finished arm.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.lab_code_review_eval_v1 import score, units  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = ROOT / "datasets" / "reports" / "phd_followup" / "lab_code_review_eval_v1"
ITEMS = OUT / "ITEMS_WITH_KEY.jsonl"
MODELS = ROOT / "models"
FROZEN = MODELS / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
STRATEGY_E = MODELS / "finetuned" / "websec-ai-qwen35-9b-strategy-e-sft" / "checkpoint-20"
BASE, INSTRUCT = MODELS / "qwen35" / "Qwen3.5-9B-Base", MODELS / "qwen35" / "Qwen3.5-9B"

ARMS = {
    "base": {"weights": BASE, "adapter": None, "thinking": False, "max_new_tokens": 500},
    "instruct": {"weights": INSTRUCT, "adapter": None, "thinking": False, "max_new_tokens": 500},
    "frozen": {"weights": BASE, "adapter": FROZEN, "thinking": False, "max_new_tokens": 500,
               "sha256": "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace"},
    "strategy_e": {"weights": BASE, "adapter": STRATEGY_E, "thinking": False, "max_new_tokens": 500,
                   "sha256": "a1c46ba01bc20f4fcb2d3be96ebb57ed9b1a0a401946013a5b3be5e75390821f"},
    "instruct_thinking": {"weights": INSTRUCT, "adapter": None, "thinking": True, "max_new_tokens": 4096},
}
MEMORY_LIMIT_GB = 22.5  # the GPU is shared; fail here rather than starve another service


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_items() -> list[dict]:
    return [json.loads(line) for line in ITEMS.read_text(encoding="utf-8").splitlines() if line]


def run_arm(name: str, batch: int) -> int:
    target = OUT / f"arm_{name}.json"
    if target.exists():
        print(f"refusing to overwrite {target}", file=sys.stderr)
        return 2
    arm, items = ARMS[name], load_items()
    adapter_sha = sha256(arm["adapter"] / "adapter_model.safetensors") if arm["adapter"] else None
    if adapter_sha != arm.get("sha256"):
        raise RuntimeError(f"adapter hash mismatch for {name}: {adapter_sha}")

    import torch
    import transformers

    from research.rag.inference import load_model

    total = torch.cuda.get_device_properties(0).total_memory
    torch.cuda.set_per_process_memory_fraction(MEMORY_LIMIT_GB * 2**30 / total, 0)
    started = time.perf_counter()
    model, tok = load_model(variant="sft" if arm["adapter"] else "base", base_path=arm["weights"], adapter_path=arm["adapter"])
    tok.padding_side = "left"
    print(f"{name}: loaded in {time.perf_counter() - started:.0f}s", flush=True)

    prompts = [
        tok.apply_chat_template(
            [{"role": "system", "content": units.SYSTEM}, {"role": "user", "content": units.user_prompt(item)}],
            tokenize=False, add_generation_prompt=True, enable_thinking=arm["thinking"],
        )
        for item in items
    ]
    order = sorted(range(len(items)), key=lambda i: len(prompts[i]))
    answers: dict[int, dict] = {}
    for at in range(0, len(order), batch):
        chunk = order[at : at + batch]
        inputs = tok([prompts[i] for i in chunk], return_tensors="pt", padding=True).to(model.device)
        with torch.inference_mode():
            out = model.generate(**inputs, max_new_tokens=arm["max_new_tokens"], do_sample=False,
                                 pad_token_id=tok.pad_token_id or tok.eos_token_id)
        for i, row in zip(chunk, out):
            new = row[inputs["input_ids"].shape[-1] :]
            used = int((new != tok.pad_token_id).sum())
            answers[i] = {"raw": tok.decode(new, skip_special_tokens=True).strip(), "new_tokens": used}
        print(f"{name}: {len(answers)}/{len(items)} at {time.perf_counter() - started:.0f}s", flush=True)

    results = []
    for i, item in enumerate(items):
        parsed = score.parse_answer(answers[i]["raw"], thinking=arm["thinking"])
        results.append({**score.judge(item, parsed), "classes": parsed["classes"],
                        "unknown_classes": parsed["unknown_classes"], **answers[i]})
    payload = {
        "arm": name,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "protocol_sha256": sha256(HERE / "PROTOCOL.md"),
        "items_sha256": sha256(ITEMS),
        "prompts_sha256": hashlib.sha256("\n".join(prompts).encode()).hexdigest(),
        "weights": arm["weights"].name,
        "adapter": arm["adapter"].name if arm["adapter"] else None,
        "adapter_sha256": adapter_sha,
        "decoding": {"greedy": True, "thinking": arm["thinking"], "max_new_tokens": arm["max_new_tokens"], "batch": batch},
        "environment": {"torch": torch.__version__, "transformers": transformers.__version__, "gpu": torch.cuda.get_device_name(0)},
        "peak_gpu_gb": round(torch.cuda.max_memory_allocated() / 2**30, 2),
        "elapsed_s": round(time.perf_counter() - started, 1),
        "summary": score.summarise(results),
        "results": results,
    }
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(payload["summary"], indent=1), flush=True)
    return 0


def constant_arm(items: list[dict], verdict: bool) -> list[dict]:
    fixed = {"verdict": verdict, "classes": [], "unknown_classes": [], "read": "json"}
    return [score.judge(item, fixed) for item in items]


def compare() -> int:
    items = load_items()
    arms = {n: json.loads((OUT / f"arm_{n}.json").read_text(encoding="utf-8")) for n in ARMS if (OUT / f"arm_{n}.json").exists()}
    if len({a["items_sha256"] for a in arms.values()} | {sha256(ITEMS)}) != 1:
        raise RuntimeError("arms were run on different test items")
    # Score again from the saved raw answers, so every arm uses the same scorer version.
    by_id, rows, rescored = {i["item_id"]: i for i in items}, {}, {}
    for n, a in arms.items():
        rows[n] = []
        for r in a["results"]:
            parsed = score.parse_answer(r["raw"], thinking=a["decoding"]["thinking"])
            rows[n].append({**score.judge(by_id[r["item_id"]], parsed), "classes": parsed["classes"], "new_tokens": r["new_tokens"]})
        rescored[n] = sum(
            (x["verdict"], x["classes"], x["read"]) != (y["verdict"], y["classes"], y["read"]) for x, y in zip(rows[n], a["results"])
        )
    planned = [("base", "frozen"), ("base", "strategy_e"), ("base", "instruct"), ("instruct", "instruct_thinking")]
    tests = {f"{a} vs {b}": score.mcnemar(rows[a], rows[b]) for a, b in planned if a in rows and b in rows}
    adjusted = score.holm({k: v["p_exact"] for k, v in tests.items()})
    for key, value in adjusted.items():
        tests[key]["p_holm"] = value
    report = {
        "items_sha256": sha256(ITEMS),
        "scorer_sha256": sha256(HERE / "score.py"),
        "answers_read_differently_from_arm_file": rescored,
        "stopped_by_token_limit": {n: sum(r["new_tokens"] >= a["decoding"]["max_new_tokens"] for r in a["results"]) for n, a in arms.items()},
        "reference": {"always_vulnerable": score.summarise(constant_arm(items, True)),
                      "always_safe": score.summarise(constant_arm(items, False))},
        "arms": {n: score.summarise(r) for n, r in rows.items()},
        "paired_tests": tests,
        "per_item": [
            {"item_id": i["item_id"], "kind": i["kind"], "must": i["must"],
             **{n: {"verdict": r["verdict"], "classes": r["classes"], "correct": r["correct"]}
                for n, rs in rows.items() for r in rs if r["item_id"] == i["item_id"]}}
            for i in sorted(items, key=lambda x: (x["kind"], x["unit"]))
        ],
    }
    (OUT / "COMPARISON.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in report if k != "per_item"}, indent=1))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("freeze", "run", "compare"))
    parser.add_argument("--arm", choices=sorted(ARMS))
    parser.add_argument("--batch", type=int, default=4)
    args = parser.parse_args()
    if args.action == "freeze":
        print(units.dump(ITEMS), len(load_items()))
        return 0
    if args.action == "compare":
        return compare()
    if not args.arm:
        parser.error("--arm is required")
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    return run_arm(args.arm, args.batch)


if __name__ == "__main__":
    raise SystemExit(main())
