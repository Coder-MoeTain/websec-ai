"""Phase 9.3 — Run operator-approved controlled LIVE pilot (lab only)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_9_3_live_pilot"


def main() -> int:
    from research.phase8_agent_v1.controlled_live_pilot import run_controlled_live_pilot

    pack = run_controlled_live_pilot(out_dir=OUT)
    summary = {
        "ok": pack.get("ok"),
        "n_completed_ok": pack.get("n_completed_ok"),
        "n_planned": pack.get("n_planned"),
        "stopped_reason": pack.get("stopped_reason"),
        "scanners_executed": (pack.get("honesty") or {}).get("live_scanners_executed"),
        "gpu_inference": False,
        "n_scanner_alerts": pack.get("n_scanner_alerts"),
        "cas_persisted": [
            {
                "tool_id": c.get("tool_id"),
                "cas_persisted": c.get("cas_persisted"),
                "artifact_sha256": c.get("artifact_sha256"),
            }
            for c in (pack.get("cas_integrity") or [])
        ],
        "report_dir": str(OUT),
    }
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if pack.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
