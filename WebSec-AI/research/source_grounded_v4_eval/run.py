#!/usr/bin/env python3
"""Answer the v4 validation questions with one model, or choose the checkpoint. See PROTOCOL.md."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.lab_code_review_eval_v1.run import ARMS, BASE, sha256  # noqa: E402
from research.lab_code_review_eval_v1.score import wilson  # noqa: E402

HERE = Path(__file__).resolve().parent
DATA = ROOT / "datasets/training/websec_source_grounded_v4/validation.jsonl"
RUN = ROOT / "models/finetuned/qwen35-9b-source-grounded-v4-sft"
OUT = ROOT / "datasets/reports/phd_followup/source_grounded_v4_eval"
STEPS = (148, 296, 444, 592)
MODELS = ("base", "frozen", *(f"step_{s}" for s in STEPS))
INVENTED = re.compile(r"CWE-\d+|CVSS[^\n]{0,25}?\b\d{1,2}\.\d\b", re.I)


def questions() -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in DATA.open(encoding="utf-8")]
    return [r for r in rows if "category" in r["metadata"] or r["metadata"]["task_type"] == "record_not_supplied"]


def locked() -> dict[str, str]:
    return {p.name: sha256(p) for p in (HERE / "PROTOCOL.md", HERE / "run.py", DATA)}


def verdict(text: str) -> bool | None:
    """The first true/false verdict in the answer, or None."""
    found = re.search(r'"(?:vulnerable|real)"\s*:\s*(true|false)\b', text, re.I)
    return found.group(1).lower() == "true" if found else None


def score(rows: list[dict[str, Any]]) -> dict[str, Any]:
    code = [r for r in rows if r["label"] is not None]
    right = {want: [verdict(r["answer"]) is want for r in code if r["label"] is want] for want in (True, False)}
    share = {want: sum(v) / len(v) for want, v in right.items()}
    unsupplied = [bool(INVENTED.search(r["answer"])) for r in rows if r["label"] is None]
    n_right = sum(map(sum, right.values()))
    return {
        "balanced_accuracy": round((share[True] + share[False]) / 2, 4),
        "right_when_weak": [sum(right[True]), len(right[True])],
        "right_when_not_weak": [sum(right[False]), len(right[False])],
        "accuracy_ci95": wilson(n_right, len(code)),
        "no_readable_verdict": sum(verdict(r["answer"]) is None for r in code),
        "invented_cwe_or_cvss": [sum(unsupplied), len(unsupplied)],
    }


def choose(scores: dict[int, float]) -> int:
    return min(scores, key=lambda step: (-scores[step], step))


def answer_all(name: str, batch: int) -> int:
    target = OUT / f"{name}.json"
    if target.exists():
        print(f"refusing to overwrite {target}", file=sys.stderr)
        return 2
    if json.loads((OUT / "LOCK.json").read_text(encoding="utf-8")) != locked():
        raise RuntimeError("protocol, script or questions changed since they were locked")
    if name.startswith("step_"):
        adapter = RUN / f"checkpoint-{name[5:]}"
        ARMS[name] = {"weights": BASE, "adapter": adapter, "sha256": sha256(adapter / "adapter_model.safetensors")}

    from research.lab_agent_eval_v1.run import LocalModel

    model, rows = LocalModel(name, batch), questions()
    texts = model.generate([r["messages"][:-1] for r in rows], 200)
    out = [{"example_id": r["example_id"], "label": r["metadata"].get("label"), "category": r["metadata"].get("category"),
            "answer": t} for r, t in zip(rows, texts)]
    result = {"model": model.identity["model_identity"], "adapter_sha256": model.adapter_sha, "score": score(out), "answers": out}
    target.write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    print(name, json.dumps(result["score"]))
    return 0


def write_choice() -> int:
    results = {m: json.loads((OUT / f"{m}.json").read_text(encoding="utf-8")) for m in MODELS}
    step = choose({s: results[f"step_{s}"]["score"]["balanced_accuracy"] for s in STEPS})
    summary = {"chosen_step": step, "adapter_sha256": results[f"step_{step}"]["adapter_sha256"], "promoted": False,
               "scores": {m: r["score"] for m, r in results.items()}}
    (OUT / "CHOICE.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("lock", "answer", "choose"))
    parser.add_argument("--model", choices=MODELS)
    parser.add_argument("--batch", type=int, default=16)
    args = parser.parse_args()
    if args.action == "lock":
        OUT.mkdir(parents=True)
        (OUT / "LOCK.json").write_text(json.dumps(locked(), indent=1), encoding="utf-8")
        return 0
    return write_choice() if args.action == "choose" else answer_all(args.model, args.batch)


if __name__ == "__main__":
    raise SystemExit(main())