"""Juliet lineage integrity: mark stale reports and emit production comparison."""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.dataset.juliet_sanitize import build_sanitized_juliet_split
from src.evaluation.juliet_sanitized_benchmark import run_juliet_sanitized_benchmark
from src.io_utils import sha256_file, write_json
from src.paths import DATA_DIR, REPORTS_DIR


def mark_historical_stale() -> dict[str, Any]:
    eval_dir = REPORTS_DIR / "evaluation"
    prod = REPORTS_DIR / "production"
    prod.mkdir(parents=True, exist_ok=True)
    hist = prod / "historical"
    hist.mkdir(parents=True, exist_ok=True)
    stamped = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    moved = []
    current_san = DATA_DIR / "splits" / "external_juliet_sanitized.jsonl"
    current_hash = sha256_file(current_san) if current_san.is_file() else None
    legacy = eval_dir / "juliet_raw_vs_sanitized.json"
    status = {"status": "absent"}
    if legacy.is_file():
        payload = json.loads(legacy.read_text(encoding="utf-8"))
        reported = (payload.get("sanitization") or {}).get("destination_sha256")
        stale = bool(current_hash and reported and reported.lower() != current_hash.lower())
        marker = {
            "status": "STALE" if stale else "ALIGNED",
            "marked_at": datetime.now(timezone.utc).isoformat(),
            "reported_sanitized_sha256": reported,
            "current_sanitized_sha256": current_hash,
            "note": "Historical evaluation artifact preserved; do not overwrite in place.",
        }
        dest = hist / f"juliet_raw_vs_sanitized_{stamped}.json"
        shutil.copy2(legacy, dest)
        write_json(hist / f"juliet_raw_vs_sanitized_{stamped}.STALE.json" if stale else hist / f"juliet_raw_vs_sanitized_{stamped}.ALIGNED.json", marker)
        # Annotate original without deleting metrics.
        payload["lineage_status"] = marker["status"]
        payload["lineage_note"] = marker["note"]
        payload["current_sanitized_sha256_at_mark"] = current_hash
        write_json(legacy, payload)
        moved.append(str(dest.as_posix()))
        status = marker
    return {"historical_copies": moved, "marker": status}


def run_production_juliet_integrity(*, skip_windows: bool = False) -> dict[str, Any]:
    mark = mark_historical_stale()
    sanitize = build_sanitized_juliet_split()
    comparison = run_juliet_sanitized_benchmark(skip_windows=skip_windows)
    prod = REPORTS_DIR / "production"
    raw = DATA_DIR / "splits" / "external_juliet.jsonl"
    san = DATA_DIR / "splits" / "external_juliet_sanitized.jsonl"
    lineage = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "historical_mark": mark,
        "original_sha256": sha256_file(raw) if raw.is_file() else None,
        "sanitized_sha256": sha256_file(san) if san.is_file() else None,
        "sanitization_report_sha": sanitize.get("destination_sha256"),
        "checkpoint": comparison.get("checkpoint"),
        "checkpoint_sha256": comparison.get("checkpoint_sha256"),
        "threshold": comparison.get("threshold"),
        "status": comparison.get("status"),
        "aligned": (
            comparison.get("status") == "completed"
            and sanitize.get("destination_sha256")
            and sha256_file(san) == sanitize.get("destination_sha256")
        ),
    }
    write_json(prod / "JULIET_RAW_SANITIZED_COMPARISON.json", comparison)
    write_json(prod / "juliet_lineage.json", lineage)
    (prod / "JULIET_INTEGRITY_REPORT.md").write_text(
        f"""# Juliet integrity report

Status: **{lineage.get('status')}**  
Aligned hashes: **{lineage.get('aligned')}**

- Original SHA-256: `{lineage.get('original_sha256')}`
- Sanitized SHA-256: `{lineage.get('sanitized_sha256')}`
- Checkpoint SHA-256: `{lineage.get('checkpoint_sha256')}`
- Threshold: `{lineage.get('threshold')}` (validation-selected; not Juliet-tuned)

Historical mismatched reports were marked STALE and copied under `reports/production/historical/` without deletion.
""",
        encoding="utf-8",
    )
    return lineage


if __name__ == "__main__":
    print(json.dumps(mark_historical_stale(), indent=2))
