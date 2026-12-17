"""CLI: python -m research.threat_intel_incremental_v1 [smoke|reports|ingest-fixture]"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from research.threat_intel_incremental_v1.build_reports import write_all_reports
from research.threat_intel_incremental_v1.paths import REPORT_ROOT, RESEARCH_INDEX
from research.threat_intel_incremental_v1.pipeline import run_ingest


def _fixtures() -> dict:
    root = Path(__file__).resolve().parents[2]
    fx = root / "tests" / "fixtures" / "ti_incremental_v1"
    return {
        "nvd": json.loads((fx / "nvd_sample.json").read_text(encoding="utf-8")),
        "cisa_kev": json.loads((fx / "cisa_kev_sample.json").read_text(encoding="utf-8")),
    }


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "reports"
    if cmd == "ingest-fixture":
        out = run_ingest(fixtures=_fixtures(), sources=["nvd", "cisa_kev"], base=RESEARCH_INDEX)
        print(json.dumps(out["action_counts"], indent=2))
        return
    if cmd in {"smoke", "reports"}:
        summary = write_all_reports()
        print(json.dumps(summary, indent=2))
        return
    print(__doc__)
    raise SystemExit(2)


if __name__ == "__main__":
    main()
