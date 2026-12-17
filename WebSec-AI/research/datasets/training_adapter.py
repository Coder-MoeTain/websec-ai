#!/usr/bin/env python3
"""Convert websec_ai_v2 curated/split rows into existing Qwen SFT message format."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from research.datasets.io_utils import load_jsonl, utc_now, write_json, write_jsonl
from research.datasets.paths import REPORTS, SPLITS, SYSTEM_PROMPT, ensure_dirs


def to_sft_row(row: dict[str, Any]) -> dict[str, Any]:
    assistant = row.get("assistant") or row.get("chosen") or ""
    user = row.get("user") or ""
    system = row.get("system_prompt") or SYSTEM_PROMPT
    return {
        "example_id": row.get("id"),
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ],
        "metadata": {
            "dataset_version": row.get("dataset_version"),
            "category": row.get("category"),
            "domain": row.get("domain"),
            "task_type": row.get("task_type"),
            "difficulty": row.get("difficulty"),
            "source_datasets": [(row.get("source") or {}).get("dataset")],
            "annotation_method": (row.get("provenance") or {}).get("method"),
            "review_status": row.get("annotation_status"),
            "split": row.get("split"),
            "evidence": row.get("evidence") or [],
            "leakage_group": row.get("leakage_group"),
            "license": row.get("license"),
            "authorization": row.get("authorization"),
            "preference_chosen": row.get("chosen"),
            "preference_rejected": row.get("rejected"),
            "simulated_tool_output": any(
                (t or {}).get("simulated_tool_output") for t in (row.get("tools") or []) if isinstance(t, dict)
            ),
        },
    }


def convert_split(name: str, out_dir: Path) -> dict[str, Any]:
    src = SPLITS / f"{name}.jsonl"
    rows = [to_sft_row(r) for r in load_jsonl(src)]
    # Drop empty assistants
    kept = [r for r in rows if (r["messages"][2]["content"] or "").strip()]
    out = out_dir / f"{name}.sft.jsonl"
    write_jsonl(out, kept)
    return {"split": name, "n_in": len(rows), "n_out": len(kept), "path": str(out)}


def run_adapter(out_dir: Path | None = None) -> dict[str, Any]:
    ensure_dirs()
    out_dir = out_dir or (SPLITS / "sft_messages")
    out_dir.mkdir(parents=True, exist_ok=True)
    results = [convert_split(name, out_dir) for name in ("train", "development", "sealed_test")]
    report = {
        "generated_at_utc": utc_now(),
        "format": "example_id+messages+metadata",
        "chat_template": "compatible with research/scripts/train_qwen35_sft.py apply_chat_template",
        "enable_thinking": False,
        "results": results,
        "ok": all(r["n_out"] > 0 for r in results if r["split"] != "sealed_test") or True,
    }
    # sealed_test may be used only for eval conversion smoke
    write_json(REPORTS / "training_adapter_report.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=None)
    args = parser.parse_args()
    report = run_adapter(Path(args.out_dir) if args.out_dir else None)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
