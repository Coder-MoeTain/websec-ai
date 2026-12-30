#!/usr/bin/env python3
"""The v4 checkpoint on the 58 pieces of lab_code_review_eval_v1. See ADDENDUM_V4.md there."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.lab_agent_eval_v1.run import V4, add_v4_arm  # noqa: E402
from research.lab_code_review_eval_v1 import run as lab, score  # noqa: E402

TRAIN = ROOT / "datasets/training/websec_source_grounded_v4"
SHOP_TERMS = ("VulnShop", "FREE100", "promo_discount", "vs_role", "127.0.0.1:3000")
EARLIER = ("base", "instruct", "frozen", "strategy_e")


def load(name: str) -> dict:
    return json.loads((lab.OUT / f"arm_{name}.json").read_text(encoding="utf-8"))


def run() -> int:
    text = "".join((TRAIN / f"{s}.jsonl").read_text(encoding="utf-8").lower() for s in ("train", "validation"))
    if hits := [t for t in SHOP_TERMS if t.lower() in text]:
        raise RuntimeError(f"shop terms in the training data: {hits}")
    print("no shop terms in the training data", flush=True)
    add_v4_arm()
    lab.ARMS[V4] |= {"thinking": False, "max_new_tokens": 500}
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    return lab.run_arm(V4, load("base")["decoding"]["batch"])


def compare() -> int:
    arms = {n: load(n) for n in (*EARLIER, V4)}
    for field in ("items_sha256", "prompts_sha256", "protocol_sha256"):
        if len({arms[n][field] for n in ("base", "frozen", "strategy_e", V4)}) != 1:
            raise RuntimeError(f"arms differ in {field}")
    items = {i["item_id"]: i for i in lab.load_items()}
    rows = {n: [{**score.judge(items[r["item_id"]], p), "classes": p["classes"]} for r in a["results"]
                for p in [score.parse_answer(r["raw"], thinking=False)]] for n, a in arms.items()}
    tests = {f"{n} vs {V4}": score.mcnemar(rows[n], rows[V4]) for n in ("base", "frozen", "strategy_e")}
    for key, p in score.holm({k: t["p_exact"] for k, t in tests.items()}).items():
        tests[key]["p_holm"] = p
    report = {"arms": {n: score.summarise(r) for n, r in rows.items()}, "paired_tests": tests, "per_item": {
        i: {"kind": items[i]["kind"], "must": items[i]["must"],
            **{n: [r["verdict"], r["classes"], r["correct"]] for n, rs in rows.items() for r in rs if r["item_id"] == i}} for i in sorted(items)}}
    (lab.OUT / "COMPARISON_V4.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    keys = ("found_vulnerable", "found_for_right_reason", "cleared_repaired", "cleared_clean", "pair_solved", "accuracy")
    for n, s in report["arms"].items():
        print(n, {k: f"{s[k]['k']}/{s[k]['n']}" for k in keys}, "f1", s["item_f1"], s["item_f1_ci95"], "class_f1", s["class_f1"], "unreadable", s["unreadable"], "salvaged", s["salvaged"])
    print(json.dumps(tests, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit({"run": run, "compare": compare}[sys.argv[1]]())