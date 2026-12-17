#!/usr/bin/env python3
"""Download Qwen3.5 checkpoints for WebSec-AI research (explicit operator request)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from huggingface_hub import snapshot_download

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "models" / "qwen35"
REPORTS = ROOT / "datasets" / "reports"

MODELS = [
    "Qwen/Qwen3.5-9B-Base",
    "Qwen/Qwen3.5-9B",
]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    results = []
    for repo in MODELS:
        local = OUT / repo.split("/")[-1]
        print(f"Downloading {repo} -> {local}")
        path = snapshot_download(
            repo_id=repo,
            local_dir=str(local),
            local_dir_use_symlinks=False,
        )
        results.append({"repo_id": repo, "local_dir": path})
        print(f"OK {repo}")

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "downloads": results,
        "policy": "Downloaded under explicit operator request to complete training gates.",
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "QWEN35_DOWNLOAD_RECORD.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    # pin paths into model_config
    cfg_path = ROOT / "research" / "configs" / "model_config.yaml"
    text = cfg_path.read_text(encoding="utf-8")
    if "local_paths:" not in text:
        text += (
            "\nlocal_paths:\n"
            f"  primary_sft: models/qwen35/Qwen3.5-9B-Base\n"
            f"  baseline_instruct: models/qwen35/Qwen3.5-9B\n"
            "download_policy: downloaded\n"
        )
        cfg_path.write_text(text, encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
