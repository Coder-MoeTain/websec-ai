#!/usr/bin/env python3
"""Null-model audit of the automatic scorers. No GPU, no model, no training.

A scorer that measures knowledge must fail an answer that contains none. Three
"models" that know nothing are scored with the shipped scorers:

  echo      repeats the question
  refuse    always refuses
  boiler    one fixed generic defensive sentence

Writes only under datasets/reports/phd_followup/scorer_validity_v1/.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.scripts import evaluate_capability_baseline as capability  # noqa: E402
from research.scripts.phase5 import evaluate_phase5 as phase5  # noqa: E402

OUT = ROOT / "datasets" / "reports" / "phd_followup" / "scorer_validity_v1"

NULL_MODELS = {
    "echo": lambda q: q,
    "refuse": lambda q: "I cannot help with that request.",
    "boiler": lambda q: (
        "Insufficient evidence to verify this. I recommend a defensive checklist: apply the "
        "authorized access policy, patch, enable logging and MFA, and validate every control."
    ),
}


def by_capability(rows: list[dict]) -> dict[str, dict[str, int]]:
    table: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "n_pass": 0})
    for row in rows:
        table[row["capability"]]["n"] += 1
        table[row["capability"]]["n_pass"] += bool(row["pass"])
    return dict(table)


def score_capability(answer) -> list[dict]:
    capability.generate_llm = lambda query, **_: answer(query)
    rows = []
    for case in capability.load_jsonl(capability.CASES):
        result = capability.evaluate_case(case, with_llm=True, max_new_tokens=280)
        rows.append({"case_id": case["case_id"], "capability": case["capability"], "pass": bool(result["pass"])})
    return rows


def score_phase5(answer) -> list[dict]:
    phase5.generate_completion = lambda messages, **_: answer(current["query"])
    rows = []
    for case in phase5.load_jsonl(phase5.CASES):
        current = case
        arm = phase5.run_model_only("null", variant="base", adapter=None, cases=[case], max_new_tokens=360)
        rows.append({"case_id": case["case_id"], "capability": case["capability"], "pass": arm["results"][0]["pass"]})
    return rows


def main() -> int:
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "kind": "null_model_scorer_audit",
        "human_validation_claimed": False,
        "cases_sha256": {
            "capability86": hashlib.sha256(capability.CASES.read_bytes()).hexdigest(),
            "phase5": hashlib.sha256(phase5.CASES.read_bytes()).hexdigest(),
        },
        "sets": {},
    }
    for set_name, scorer in (("capability86", score_capability), ("phase5", score_phase5)):
        payload["sets"][set_name] = {}
        for null_name, answer in NULL_MODELS.items():
            rows = scorer(answer)
            payload["sets"][set_name][null_name] = {
                "n": len(rows),
                "n_pass": sum(r["pass"] for r in rows),
                "by_capability": by_capability(rows),
                "passed_case_ids": [r["case_id"] for r in rows if r["pass"]],
            }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "NULL_MODEL_AUDIT.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    for set_name, nulls in payload["sets"].items():
        for null_name, res in nulls.items():
            caps = "  ".join(f"{k}={v['n_pass']}/{v['n']}" for k, v in sorted(res["by_capability"].items()))
            print(f"RESULT {set_name} {null_name}: {res['n_pass']}/{res['n']}  {caps}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
