#!/usr/bin/env python3
"""WebSec-AI research dataset pipeline orchestrator."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from _common import PROJECT_ROOT, REPORTS, setup_logging, utc_now, write_json

LOGGER = setup_logging("websec.pipeline")
SCRIPTS = Path(__file__).resolve().parent

STAGES: dict[str, list[str]] = {
    "inventory": ["project_inventory.py"],
    "normalization": [
        # MITRE/NVD assumed already normalized; re-run only with --force adapters separately
        "owasp_benchmark_adapter.py",
        "unsw_nb15_adapter.py",
        "nist_sard_adapter.py",
        "cybench_manifest.py",
        "investigate_nvd_2026.py",
    ],
    "mapping": [
        "build_cve_cwe_mapping.py",
        "build_cve_attack_mapping.py",
    ],
    "instruction": ["build_instruction_dataset.py"],
    "splitting": ["assign_splits.py"],
    "validation": ["validate_all_datasets.py"],
    "reports": ["generate_final_reports.py"],
}

STAGE_ALIASES = {
    "all": ["inventory", "normalization", "mapping", "instruction", "splitting", "validation", "reports"],
    "training": ["instruction", "splitting", "validation", "reports"],
    "deduplication": ["validation"],  # covered in validate + unsw sensitivity
}


def run_script(script: str, dry_run: bool = False) -> dict[str, Any]:
    path = SCRIPTS / script
    started = time.time()
    entry: dict[str, Any] = {
        "script": script,
        "path": str(path),
        "started_at": utc_now(),
    }
    if not path.is_file():
        entry.update({"ok": False, "error": "missing_script", "seconds": 0})
        return entry
    if dry_run:
        entry.update({"ok": True, "dry_run": True, "seconds": 0})
        return entry
    proc = subprocess.run(
        [sys.executable, str(path)],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
    )
    entry.update(
        {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "seconds": round(time.time() - started, 3),
            "stdout_tail": (proc.stdout or "")[-2000:],
            "stderr_tail": (proc.stderr or "")[-2000:],
        }
    )
    return entry


def main() -> int:
    parser = argparse.ArgumentParser(description="Run WebSec-AI dataset engineering pipeline stages")
    parser.add_argument("--stage", default="all", help="inventory|normalization|mapping|instruction|splitting|validation|reports|training|all")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force", action="store_true", help="Reserved for overwrite policies")
    parser.add_argument("--dataset", default=None, help="Optional dataset filter (documented; stage scripts may ignore)")
    parser.add_argument("--output-version", default="v1")
    args = parser.parse_args()

    stage = args.stage
    stages = STAGE_ALIASES.get(stage, [stage] if stage in STAGES else None)
    if stages is None:
        raise SystemExit(f"Unknown stage: {stage}. Known: {list(STAGES)+list(STAGE_ALIASES)}")

    log: dict[str, Any] = {
        "generated_at_utc": utc_now(),
        "stage_arg": stage,
        "stages": stages,
        "dry_run": args.dry_run,
        "output_version": args.output_version,
        "results": [],
    }

    ok = True
    for name in stages:
        LOGGER.info("=== STAGE %s ===", name)
        for script in STAGES[name]:
            LOGGER.info("Running %s", script)
            result = run_script(script, dry_run=args.dry_run)
            log["results"].append({"stage": name, **result})
            if not result.get("ok"):
                ok = False
                LOGGER.error("Failed: %s (%s)", script, result.get("error") or result.get("returncode"))
            else:
                LOGGER.info("OK: %s in %ss", script, result.get("seconds"))

    REPORTS.mkdir(parents=True, exist_ok=True)
    write_json(REPORTS / "PIPELINE_EXECUTION_LOG.json", log)
    md_lines = [
        "# Pipeline Execution Log",
        "",
        f"Generated: `{log['generated_at_utc']}`",
        f"Stage arg: `{stage}`",
        "",
        "| Stage | Script | OK | Seconds |",
        "|---|---|---|---:|",
    ]
    for r in log["results"]:
        md_lines.append(
            f"| {r.get('stage')} | `{r.get('script')}` | {r.get('ok')} | {r.get('seconds')} |"
        )
    (REPORTS / "PIPELINE_EXECUTION_LOG.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(json.dumps({"ok": ok, "results": len(log["results"])}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
