#!/usr/bin/env python3
"""Generate one unadapted-baseline control arm on the existing sealed sets.

Reuses the project's scorers unchanged. Trains nothing, promotes nothing and writes
only under datasets/reports/phd_followup/baseline_controls_v1/.
Protocol: research/documentation/phd/BASELINE_CONTROLS_PROTOCOL.md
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

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("WEBSEC_RAG_LLM", "1")

from research.rag.inference import DEFAULT_ADAPTER, DEFAULT_BASE, generate_completion  # noqa: E402
from research.rag.prompting import SYSTEM_PROMPT, build_messages  # noqa: E402
from research.scripts import evaluate_capability_baseline as capability  # noqa: E402
from research.scripts.phase5 import evaluate_phase5 as phase5  # noqa: E402

OUT = ROOT / "datasets" / "reports" / "phd_followup" / "baseline_controls_v1"
PROTOCOL = ROOT / "research" / "documentation" / "phd" / "BASELINE_CONTROLS_PROTOCOL.md"
INSTRUCT = ROOT / "models" / "qwen35" / "Qwen3.5-9B"

ARMS = {
    "base": {"weights": DEFAULT_BASE, "variant": "base", "adapter": None},
    "instruct": {"weights": INSTRUCT, "variant": "base", "adapter": None},
    "frozen_rerun": {"weights": DEFAULT_BASE, "variant": "sft", "adapter": DEFAULT_ADAPTER},
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rel(path: Path | None) -> str | None:
    return path.relative_to(ROOT).as_posix() if path else None


def run_capability(arm: dict, limit: int | None) -> dict:
    def generate(query: str, *, max_new_tokens: int, adapter_path=None) -> str:
        messages = build_messages(query, None, system=SYSTEM_PROMPT, include_evidence=False)
        return generate_completion(
            messages,
            variant=arm["variant"],
            max_new_tokens=max_new_tokens,
            base_path=arm["weights"],
            adapter_path=arm["adapter"],
        )

    capability.generate_llm = generate  # only the weights change; scoring stays as shipped
    cases = capability.load_jsonl(capability.CASES)[:limit]
    results = [capability.evaluate_case(c, with_llm=True, max_new_tokens=280) for c in cases]
    return {
        "cases_sha256": sha256(capability.CASES),
        "max_new_tokens": 280,
        "summary": capability.summarize(results),
        "results": results,
    }


def run_phase5(name: str, arm: dict, limit: int | None) -> dict:
    phase5.BASE = arm["weights"]
    cases = phase5.load_jsonl(phase5.CASES)[:limit]
    result = phase5.run_model_only(
        name, variant=arm["variant"], adapter=arm["adapter"], cases=cases, max_new_tokens=360
    )
    return {"cases_sha256": sha256(phase5.CASES), "max_new_tokens": 360, "arm": result}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm", choices=sorted(ARMS), required=True)
    parser.add_argument("--set", choices=("capability86", "phase5"), required=True, dest="eval_set")
    parser.add_argument("--limit", type=int, default=None, help="smoke test only; output is marked partial")
    args = parser.parse_args()

    import peft
    import torch
    import transformers

    arm = ARMS[args.arm]
    suffix = f".smoke{args.limit}" if args.limit else ""
    target = OUT / f"{args.eval_set}_{args.arm}{suffix}.json"
    if target.exists():
        print(f"refusing to overwrite {target}", file=sys.stderr)
        return 2

    started = time.perf_counter()
    body = (
        run_capability(arm, args.limit)
        if args.eval_set == "capability86"
        else run_phase5(args.arm, arm, args.limit)
    )
    adapter = arm["adapter"]
    payload = {
        "arm": args.arm,
        "eval_set": args.eval_set,
        "partial": bool(args.limit),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "protocol_sha256": sha256(PROTOCOL),
        "weights": rel(arm["weights"]),
        "weights_index_sha256": sha256(arm["weights"] / "model.safetensors.index.json"),
        "adapter": rel(adapter),
        "adapter_sha256": sha256(adapter / "adapter_model.safetensors") if adapter else None,
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest(),
        "decoding": "greedy, thinking disabled",
        "environment": {
            **capability.code_version(),
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "peft": peft.__version__,
            "gpu": torch.cuda.get_device_name(0),
        },
        "elapsed_s": round(time.perf_counter() - started, 1),
        **body,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {target} in {payload['elapsed_s']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
