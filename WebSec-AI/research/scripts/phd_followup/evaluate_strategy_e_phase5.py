#!/usr/bin/env python3
"""Later Phase 5 measurement of Strategy E checkpoint-20.

Does not rewrite frozen Phase 5 reports, change DEFAULT_ADAPTER, or promote.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.scripts.phase5.evaluate_phase5 import (  # noqa: E402
    CASES,
    load_jsonl,
    paired_compare,
    run_model_only,
)

OUT = ROOT / "datasets" / "reports" / "phd_followup" / "strategy_e_ckpt20_phase5"
ADAPTER = ROOT / "models" / "finetuned" / "websec-ai-qwen35-9b-strategy-e-sft" / "checkpoint-20"
HIST = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    cases = load_jsonl(CASES)
    arm = run_model_only(
        "strategy_e_ckpt20",
        variant="sft",
        adapter=ADAPTER,
        cases=cases,
        max_new_tokens=360,
    )
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "protocol_note": "Later measurement. Does not modify Phase 5 frozen reports or DEFAULT_ADAPTER.",
        "n_cases": len(cases),
        "cases_sha256": hashlib.sha256(CASES.read_bytes()).hexdigest(),
        "adapter": str(ADAPTER),
        "arm": arm,
        "historical_frozen_comparison": None,
    }
    if HIST.is_file():
        hist = json.loads(HIST.read_text(encoding="utf-8"))
        frozen = (hist.get("arms") or {}).get("model_only_frozen")
        if isinstance(frozen, dict) and frozen.get("results"):
            payload["historical_frozen_comparison"] = paired_compare(frozen, arm)
            payload["historical_frozen_n_pass"] = frozen.get("n_pass")
    (OUT / "STRATEGY_E_PHASE5_FOLLOWUP.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    lines = [
        "# Strategy E checkpoint-20 Phase 5 follow-up",
        "",
        f"- Generated: `{payload['generated_at_utc']}`",
        f"- Cases sha256: `{payload['cases_sha256']}`",
        f"- Pass: **{arm.get('n_pass')}/{arm.get('n')}**",
        "- Default adapter remains FROZEN. This is not a promotion run.",
        "",
    ]
    cmp_ = payload.get("historical_frozen_comparison") or {}
    if cmp_:
        lines += [
            "## Paired comparison vs historical FROZEN Phase 5 arm",
            "",
            f"- Historical FROZEN pass: {payload.get('historical_frozen_n_pass')}/40",
            f"- Delta: {((cmp_.get('bootstrap_delta') or {}).get('observed_delta'))}",
            f"- McNemar: `{json.dumps(cmp_.get('mcnemar'))}`",
            "- Interpretation remains descriptive unless independently reviewed.",
            "",
        ]
    (OUT / "STRATEGY_E_PHASE5_FOLLOWUP.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"n_pass": arm.get("n_pass"), "n_cases": arm.get("n_cases"), "out": str(OUT)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
