"""Build E:\\Projects\\WebSec-AI-no-model.zip without venv/models/caches.

By default this archive does NOT include fine-tuned checkpoint weights.
Never claim best.pt is included unless --include-checkpoint is passed and the
file is actually copied. Prefer: python -m src.packaging.checkpoint_export.
"""

from __future__ import annotations

import argparse
import json
import os
import zipfile
from pathlib import Path

root = Path(r"E:\Projects\WebSec-AI")
out = Path(r"E:\Projects\WebSec-AI-no-model.zip")
skip_dirs = {".venv", "models", "__pycache__", ".pytest_cache", ".cache", "logs", ".git"}
skip_suffixes = {".pyc"}
store_suffixes = {".bin", ".h5", ".ot", ".msgpack", ".zip", ".pt", ".safetensors"}
# Never package a stale active job marker as if training/eval were still running.
active_job_files = {
    "reports/web/train_job.json",
    "reports/web/eval_job.json",
}


def build_zip(*, include_checkpoint: bool = False) -> dict:
    global out
    if include_checkpoint:
        out = Path(r"E:\Projects\WebSec-AI-with-checkpoint.zip")
    if out.exists():
        out.unlink()

    checkpoint = root / "models" / "finetuned" / "retired_binary_classifier-vuln" / "best.pt"
    inclusion = {
        "weights_included": False,
        "checkpoint_path": "models/finetuned/_retired_codebert_vuln/best.pt",
        "checkpoint_present_on_disk": checkpoint.is_file(),
        "claim": "Checkpoint weights are NOT included in this ZIP.",
    }

    count = 0
    raw = 0
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            base = Path(dirpath)
            for name in filenames:
                path = base / name
                if path.suffix.lower() in skip_suffixes:
                    continue
                if path.resolve() == out.resolve():
                    continue
                rel = path.relative_to(root).as_posix()
                # Written once at the end with the authoritative inclusion claim.
                if rel == "reports/exports/checkpoint_inclusion_status.json":
                    continue
                if rel in active_job_files:
                    idle = {"status": "idle", "packaged": True, "note": "Active job marker cleared for packaging."}
                    zf.writestr(rel, json.dumps(idle, indent=2) + "\n")
                    count += 1
                    continue
                if path.suffix.lower() in store_suffixes:
                    zf.write(path, rel, compress_type=zipfile.ZIP_STORED)
                else:
                    zf.write(path, rel)
                count += 1
                raw += path.stat().st_size

        if include_checkpoint:
            if not checkpoint.is_file():
                raise FileNotFoundError(f"Cannot include checkpoint: missing {checkpoint}")
            zf.write(checkpoint, "models/finetuned/_retired_codebert_vuln/best.pt", compress_type=zipfile.ZIP_STORED)
            inclusion = {
                "weights_included": True,
                "checkpoint_path": "models/finetuned/_retired_codebert_vuln/best.pt",
                "checkpoint_present_on_disk": True,
                "claim": "Checkpoint weights ARE included in this ZIP.",
            }
            count += 1
            raw += checkpoint.stat().st_size

        zf.writestr(
            "reports/exports/checkpoint_inclusion_status.json",
            json.dumps(inclusion, indent=2) + "\n",
        )
        count += 1

    print("entries", count)
    print("raw_mb", round(raw / (1024 * 1024), 1))
    print("zip_mb", round(out.stat().st_size / (1024 * 1024), 1))
    print("out", out)
    print("checkpoint_claim", inclusion["claim"])
    return {"out": str(out), "entries": count, **inclusion}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--include-checkpoint", action="store_true")
    args = parser.parse_args()
    build_zip(include_checkpoint=args.include_checkpoint)
