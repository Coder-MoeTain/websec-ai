"""Re-run only ZAP + Nuclei for Phase 7.4 after fixing port/flag issues."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.scripts.phase7_4_real_lab_run import (
    ASSESSMENT_ID,
    OBS_ROOT,
    REPORT_DIR,
    TARGET,
    APPROVAL_REF,
    interpret_agent,
    preflight_http,
    run_nikto,
    run_nmap,
    run_nuclei,
    run_zap_passive,
    RAW_DIR,
)


def main() -> int:
    preflight_http()
    coord = DualWriteCoordinator(OBS_ROOT)
    records = []
    # keep existing successful nmap + nikto metas if present
    for name, runner in [
        ("nmap_scan", run_nmap),
        ("zap_passive_or_active", run_zap_passive),
        ("nuclei_scan", run_nuclei),
        ("nikto_scan", run_nikto),
    ]:
        meta = RAW_DIR / f"{name}.meta.json"
        if name in {"nmap_scan", "nikto_scan"} and meta.is_file():
            m = json.loads(meta.read_text(encoding="utf-8"))
            if m.get("classification") == "REAL_LAB_EXECUTION":
                records.append({**m, "is_mock": False, "verified": True})
                continue
        records.append(runner(coord))
    records.append(
        {
            "tool_id": "lynis_audit",
            "classification": "NOT_RUN",
            "reason": "Host audit not authorized for this web-lab experiment.",
            "is_mock": False,
        }
    )
    records.append(
        {
            "tool_id": "prowler_scan",
            "classification": "NOT_RUN",
            "reason": "No dedicated authorized cloud test account configured.",
            "is_mock": False,
        }
    )
    interpretation = interpret_agent(records, coord)
    (REPORT_DIR / "execution_records.json").write_text(
        json.dumps(
            {"target": TARGET, "approval_ref": APPROVAL_REF, "assessment_id": ASSESSMENT_ID, "records": records},
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "agent_findings.json").write_text(json.dumps(interpretation, indent=2, default=str), encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "records": [
                    {k: r.get(k) for k in ("tool_id", "classification", "artifact_sha256", "exit_code")}
                    for r in records
                ],
                "n_findings": interpretation["n_findings"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
