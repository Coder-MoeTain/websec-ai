#!/usr/bin/env python3
"""Check that running items in batches did not change the answers.

Re-asks a fixed sample one at a time and compares it with the saved batched answers.
Writes BATCH_CHECK_<arm>.json; the saved arm file is not touched.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.lab_code_review_eval_v1 import run, score, units  # noqa: E402


def main(name: str, every: int = 5) -> int:
    target = run.OUT / f"BATCH_CHECK_{name}.json"
    if target.exists():
        print(f"refusing to overwrite {target}", file=sys.stderr)
        return 2
    import torch

    from research.rag.inference import load_model

    arm = run.ARMS[name]
    saved = {r["item_id"]: r for r in json.loads((run.OUT / f"arm_{name}.json").read_text(encoding="utf-8"))["results"]}
    total = torch.cuda.get_device_properties(0).total_memory
    torch.cuda.set_per_process_memory_fraction(run.MEMORY_LIMIT_GB * 2**30 / total, 0)
    model, tok = load_model(variant="sft" if arm["adapter"] else "base", base_path=arm["weights"], adapter_path=arm["adapter"])
    rows = []
    for item in run.load_items()[::every]:
        prompt = tok.apply_chat_template(
            [{"role": "system", "content": units.SYSTEM}, {"role": "user", "content": units.user_prompt(item)}],
            tokenize=False, add_generation_prompt=True, enable_thinking=arm["thinking"],
        )
        inputs = tok(prompt, return_tensors="pt").to(model.device)
        with torch.inference_mode():
            out = model.generate(**inputs, max_new_tokens=arm["max_new_tokens"], do_sample=False,
                                 pad_token_id=tok.pad_token_id or tok.eos_token_id)
        raw = tok.decode(out[0][inputs["input_ids"].shape[-1] :], skip_special_tokens=True).strip()
        single, old = score.parse_answer(raw), saved[item["item_id"]]
        rows.append({"item_id": item["item_id"], "same_verdict": single["verdict"] == old["verdict"],
                     "same_classes": single["classes"] == old["classes"], "same_text": raw == old["raw"],
                     "single": single, "batched": {"verdict": old["verdict"], "classes": old["classes"]}, "raw_single": raw})
    result = {"arm": name, "n": len(rows), **{k: sum(r[k] for r in rows) for k in ("same_verdict", "same_classes", "same_text")}, "rows": rows}
    target.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
