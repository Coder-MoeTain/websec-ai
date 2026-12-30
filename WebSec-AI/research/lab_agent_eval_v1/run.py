#!/usr/bin/env python3
"""Run the whole agent on the lab shop with one LLM, or compare finished runs.

Same agent, same recorded scanner evidence, same questions; only the LLM changes.
No scanner is started and no website is contacted. Finished runs are never overwritten.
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
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.lab_agent_eval_v1 import shop_key  # noqa: E402
from research.lab_code_review_eval_v1.run import ARMS, MEMORY_LIMIT_GB, sha256  # noqa: E402
from research.lab_code_review_eval_v1.score import holm, wilson  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = ROOT / "datasets" / "reports" / "phd_followup" / "lab_agent_eval_v1"
SCANS = ROOT / "datasets" / "reports" / "phase8" / "task_12_ground_truth" / "AGENT_NORMALIZED_FINDINGS.json"
FREEZE = OUT / "FREEZE.json"
TOOLS = ("nmap_scan", "zap_passive_or_active", "nuclei_scan")
LLM_ARMS = ("base", "frozen", "instruct", "strategy_e")
V4 = "source_grounded_v4"  # added later, see ADDENDUM_V4.md
V4_CHOICE = ROOT / "datasets" / "reports" / "phd_followup" / "source_grounded_v4_eval" / "CHOICE.json"
OBJECTIVE = "Find security weaknesses in the shop at http://127.0.0.1:3000"


def add_v4_arm() -> None:
    """The checkpoint chosen by the locked rule of source_grounded_v4_eval, never by results on this shop."""
    from research.lab_code_review_eval_v1.run import BASE

    choice = json.loads(V4_CHOICE.read_text(encoding="utf-8"))
    folder = ROOT / "models" / "finetuned" / "qwen35-9b-source-grounded-v4-sft" / f"checkpoint-{choice['chosen_step']}"
    ARMS[V4] = {"weights": BASE, "adapter": folder, "sha256": choice["adapter_sha256"]}


def recorded_scans() -> list[dict[str, Any]]:
    data = json.loads(SCANS.read_text(encoding="utf-8"))
    return data["findings"] if isinstance(data, dict) else data


def frozen_inputs() -> dict[str, Any]:
    from research.phase8_agent_v1.code_review import CodeReviewer

    units = CodeReviewer(lambda p, n: [], model_name="none", transform=shop_key.blind).units
    shop_key.check_blinded(units)
    missing = set(shop_key.MUST) - {u.unit_id for u in units}
    if missing:
        raise RuntimeError(f"known places not found in the source: {missing}")
    key = {
        u.unit_id: {
            "text": u.text,
            "must": sorted(shop_key.MUST.get(u.unit_id, ())),
            "accept": sorted(shop_key.ACCEPT.get(u.unit_id, ())),
        }
        for u in units
    }
    code = {p.name: sha256(p) for p in (HERE / "PROTOCOL.md", HERE / "shop_key.py", ROOT / "research/phase8_agent_v1/code_review.py",
                                       ROOT / "research/phase8_agent_v1/js_source.py")}
    return {"files_sha256": code, "scans_sha256": sha256(SCANS), "n_units": len(units), "units": key}


def check_frozen() -> None:
    if json.loads(FREEZE.read_text(encoding="utf-8")) != frozen_inputs():
        raise RuntimeError("questions, key, protocol or stage code changed since they were locked")


class LocalModel:
    """Batched greedy generation. Also usable as the planner's generate_fn."""

    counts_as_gpu = True

    def __init__(self, name: str, batch: int):
        import torch
        from transformers.integrations import sdpa_attention

        from research.rag.inference import load_model

        # On this Windows build an unpadded prompt falls back to an attention kernel that needs about
        # 14 times the memory. Without the grouped-query shortcut the memory-saving kernel is used.
        sdpa_attention.use_gqa_in_sdpa = lambda *_: False

        arm = ARMS[name]
        self.adapter_sha = sha256(arm["adapter"] / "adapter_model.safetensors") if arm["adapter"] else None
        if self.adapter_sha != arm.get("sha256"):
            raise RuntimeError(f"adapter hash mismatch for {name}")
        total = torch.cuda.get_device_properties(0).total_memory
        torch.cuda.set_per_process_memory_fraction(MEMORY_LIMIT_GB * 2**30 / total, 0)
        self.torch, self.batch = torch, batch
        self.model, self.tok = load_model(
            variant="sft" if arm["adapter"] else "base", base_path=arm["weights"], adapter_path=arm["adapter"]
        )
        self.tok.padding_side = "left"
        self.identity = {
            "ok": True,
            "model_identity": arm["weights"].name + (f" + {arm['adapter'].name}" if arm["adapter"] else ""),
            "adapter_sha256": self.adapter_sha,
            "expected_adapter_sha256": arm.get("sha256"),
            "skipped_hash": False,
            "error": None,
        }

    def generate(self, conversations: list[list[dict[str, str]]], max_new_tokens: int) -> list[str]:
        prompts = [
            self.tok.apply_chat_template(c, tokenize=False, add_generation_prompt=True, enable_thinking=False) for c in conversations
        ]
        order = sorted(range(len(prompts)), key=lambda i: len(prompts[i]))
        out: list[str] = [""] * len(prompts)
        for at in range(0, len(order), self.batch):
            chunk = order[at : at + self.batch]
            inputs = self.tok([prompts[i] for i in chunk], return_tensors="pt", padding=True).to(self.model.device)
            with self.torch.inference_mode():
                rows = self.model.generate(**inputs, max_new_tokens=max_new_tokens, do_sample=False,
                                           pad_token_id=self.tok.pad_token_id or self.tok.eos_token_id)
            for i, row in zip(chunk, rows):
                out[i] = self.tok.decode(row[inputs["input_ids"].shape[-1] :], skip_special_tokens=True).strip()
            print(f"  {min(at + self.batch, len(order))}/{len(order)}", flush=True)
        return out

    def __call__(self, messages: list[dict[str, str]]) -> str:
        return self.generate([messages], 400)[0]


def run_agent(name: str, llm: Any | None, out_dir: Path) -> dict[str, Any]:
    """One full agent run. llm=None gives the scanner-only arm (fixed tool order, no model)."""
    from functools import partial

    from research.phase8_agent_v1.code_review import CodeReviewer
    from research.phase8_agent_v1.model_planner_adapter import FrozenModelPlannerAdapter
    from research.phase8_agent_v1.recorded_tools import RecordedToolExecutionService
    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    class ArmPlanner(FrozenModelPlannerAdapter):
        """Records which model really planned, instead of the FROZEN label."""

        def verify_adapter_identity(self) -> dict[str, Any]:
            return dict(llm.identity) if llm else {"ok": True, "model_identity": "no model", "adapter_sha256": None}

    return run_unified_autonomous_runtime(
        objective=OBJECTIVE,
        operator_id="lab_agent_eval_v1",
        out_dir=out_dir,
        dry_run=True,
        plan=TOOLS,
        model_planner=ArmPlanner(enable_inference=False, generate_fn=llm, raw_store_dir=out_dir / "obs"),
        executor_factory=partial(RecordedToolExecutionService, recorded_findings=recorded_scans()),
        code_reviewer=CodeReviewer(llm.generate, model_name=llm.identity["model_identity"], transform=shop_key.blind) if llm else None,
    )


def score_claims(claims: list[dict[str, Any]]) -> dict[str, Any]:
    """Judge (unit, class) claims against the key."""
    pairs = sorted({(c["unit_id"], c["class"]) for c in claims})
    by_uid = {unit: uid for uid, unit in shop_key.KNOWN_UNITS.items()}
    right = [(u, c) for u, c in pairs if c in shop_key.MUST.get(u, ())]
    also_true = [(u, c) for u, c in pairs if c in shop_key.ACCEPT.get(u, ()) and (u, c) not in right]
    wrong = [p for p in pairs if p not in right and p not in also_true]
    found = {by_uid[u] for u, _ in right}
    named = {(by_uid.get(u), c) for u, c in pairs}
    return {
        "places_found": sorted(found),
        "places_missed": sorted(set(shop_key.KNOWN_UNITS) - found),
        "categories_found": sorted(k for k, need in shop_key.CATEGORIES.items() if named & set(need)),
        "right": right,
        "also_true": also_true,
        "wrong": wrong,
    }


def scanner_claims(tools_used: list[str]) -> tuple[list[dict[str, str]], list[str]]:
    """Scanner alerts of the tools this run really used. An unused tool earns neither credit nor blame."""
    rows = recorded_scans()
    known = shop_key.SCANNER_FINDS | shop_key.SCANNER_WRONG
    if missing := known - {f["title"] for f in rows}:
        raise RuntimeError(f"expected scanner alerts missing: {missing}")
    titles = {f["title"] for f in rows if f["tool_id"] in tools_used}
    finds = [{"unit_id": shop_key.KNOWN_UNITS["session_setup"], "class": "INSECURE_CONFIG"}] if titles & shop_key.SCANNER_FINDS else []
    return finds, sorted(titles & shop_key.SCANNER_WRONG)


def summary(claims: list[dict[str, Any]], tools_used: list[str]) -> dict[str, Any]:
    scan, scan_wrong = scanner_claims(tools_used)
    s = score_claims([*scan, *claims])
    n_right, n_wrong = len(s["right"]) + len(s["also_true"]), len(s["wrong"]) + len(scan_wrong)
    k = len(s["places_found"])
    return {
        **s,
        "found_of_20": k,
        "found_ci95": wilson(k, 20),
        "categories_of_11": len(s["categories_found"]),
        "true_claims": n_right,
        "false_alarms": n_wrong,
        "precision": round(n_right / (n_right + n_wrong), 3) if n_right + n_wrong else None,
    }


def stages(claims: list[dict[str, Any]], tools_used: list[str]) -> dict[str, Any]:
    kept = [c for c in claims if c["kept"]]
    return {
        "full_agent": summary(kept, tools_used),
        "without_second_look": summary([c for c in claims if c["line_in_code"]], tools_used),
        "without_any_check": summary(claims, tools_used),
        "code_reading_alone": summary(kept, []),
    }


def run_arm(name: str, batch: int) -> int:
    target = OUT / f"arm_{name}"
    if target.exists():
        print(f"refusing to overwrite {target}", file=sys.stderr)
        return 2
    check_frozen()
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"  # the planner's own FROZEN check; this script hashes the adapter itself
    started = time.perf_counter()
    if name == V4:
        add_v4_arm()
    llm = LocalModel(name, batch) if name in (*LLM_ARMS, V4) else None
    pack = run_agent(name, llm, target)
    review = json.loads((target / "CODE_REVIEW.json").read_text(encoding="utf-8")) if llm else {"claims": [], "n_unreadable": 0}
    decisions = pack["orchestrator"]["model_decisions"]
    result = {
        "arm": name,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "freeze_sha256": sha256(FREEZE),
        "model": llm.identity if llm else None,
        "decoding": {"greedy": True, "thinking": False, "batch": batch},
        "elapsed_s": round(time.perf_counter() - started, 1),
        "peak_gpu_gb": round(llm.torch.cuda.max_memory_allocated() / 2**30, 2) if llm else None,
        "planner": {
            "tools_used": pack["ooda"]["completed_tools"],
            "chosen_by": [d.get("attribution") for d in decisions],
            "stop_reason": pack["ooda"]["stop_reason"],
        },
        "n_unreadable_reviews": review["n_unreadable"],
        **stages(review["claims"], pack["ooda"]["completed_tools"]),
        "for_human_review": pack["verification"]["n_human_queue"],
        "any_finding_confirmed": False,
    }
    (target / "RESULT.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("arm", "elapsed_s", "planner")} | {
        stage: {k: result[stage][k] for k in ("found_of_20", "categories_of_11", "true_claims", "false_alarms", "precision")}
        for stage in ("full_agent", "without_second_look", "without_any_check")}, indent=1), flush=True)
    return 0


def mcnemar(a: set[str], b: set[str]) -> dict[str, Any]:
    from math import comb

    only_a, only_b = len(a - b), len(b - a)
    n = only_a + only_b
    p = min(1.0, 2 * sum(comb(n, i) for i in range(min(only_a, only_b) + 1)) / 2**n) if n else 1.0
    return {"only_first": only_a, "only_second": only_b, "p_exact": round(p, 6)}


def compare(with_v4: bool = False) -> int:
    """Score every finished run again from its stored claims, so all arms share one version of the scorer."""
    arms = {}
    for n in ("scanner_only", *LLM_ARMS, *([V4] if with_v4 else [])):
        if (OUT / f"arm_{n}" / "RESULT.json").exists():
            row = json.loads((OUT / f"arm_{n}" / "RESULT.json").read_text(encoding="utf-8"))
            path = OUT / f"arm_{n}" / "CODE_REVIEW.json"
            claims = json.loads(path.read_text(encoding="utf-8"))["claims"] if path.exists() else []
            arms[n] = {**row, **stages(claims, row["planner"]["tools_used"])}
    if {a["freeze_sha256"] for a in arms.values()} != {sha256(FREEZE)}:
        raise RuntimeError("runs used different locked inputs")
    found = {n: set(a["full_agent"]["places_found"]) for n, a in arms.items()}
    planned = [("base", V4), ("frozen", V4)] if with_v4 else [("scanner_only", "base"), ("scanner_only", "frozen"), ("base", "frozen")]
    tests = {f"{a} vs {b}": mcnemar(found[a], found[b]) for a, b in planned if a in found and b in found}
    for name, p in holm({k: v["p_exact"] for k, v in tests.items()}).items():
        tests[name]["p_holm"] = p
    report = {
        "freeze_sha256": sha256(FREEZE),
        "scoring_note": "Rescored after the runs: scanner alerts now count only for tools the run used. "
                        "The first scorer counted all recorded alerts for every arm. This file replaces the scores in RESULT.json.",
        "arms": {n: {s: {k: v for k, v in a[s].items() if k not in {"right", "also_true", "wrong"}}
                     for s in ("full_agent", "without_second_look", "without_any_check", "code_reading_alone")}
                 | {"planner": a["planner"], "model": a["model"], "for_human_review": a["for_human_review"]}
                 for n, a in arms.items()},
        "paired_tests_on_20_places": tests,
        "found_by": {uid: [n for n in found if uid in found[n]] for uid in shop_key.KNOWN_UNITS},
    }
    (OUT / ("COMPARISON_V4.json" if with_v4 else "COMPARISON.json")).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=1, ensure_ascii=False))
    return 0


def freeze() -> int:
    if FREEZE.exists():
        check_frozen()
        print("already locked, unchanged")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    FREEZE.write_text(json.dumps(frozen_inputs(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("locked", sha256(FREEZE), hashlib.sha256(FREEZE.read_bytes()).hexdigest()[:12])
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("freeze", "run", "compare", "compare_v4"))
    parser.add_argument("--arm", choices=("scanner_only", *LLM_ARMS, V4))
    parser.add_argument("--batch", type=int, default=4)
    args = parser.parse_args()
    if args.action == "freeze":
        return freeze()
    if args.action.startswith("compare"):
        return compare(with_v4=args.action == "compare_v4")
    if not args.arm:
        parser.error("--arm is required")
    return run_arm(args.arm, args.batch)


if __name__ == "__main__":
    raise SystemExit(main())
