"""Finished checks, one small JSON file each. Page text is never stored."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any


def root() -> Path:
    override = os.environ.get("WEBSEC_IDENTITY_CHECK_ROOT", "").strip()
    if override:
        return Path(override)
    from src.paths import DATASETS_DIR

    return DATASETS_DIR / "artifacts" / "lab_identity_check_v1"


def save_run(run: dict[str, Any]) -> None:
    folder = root()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{run['run_id']}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(run, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(path)


def load_run(run_id: str) -> dict[str, Any] | None:
    path = root() / f"{run_id}.json"
    if not re.fullmatch(r"[0-9TZ]+-[0-9a-f]{6}", run_id) or not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def latest_runs(limit: int = 10) -> list[dict[str, Any]]:
    folder = root()
    if not folder.is_dir():
        return []
    out = []
    for path in sorted(folder.glob("*.json"), reverse=True)[:limit]:
        try:
            run = json.loads(path.read_text(encoding="utf-8"))
            out.append({k: run[k] for k in ("run_id", "finished_at", "pair", "first", "second", "counts")})
        except (OSError, ValueError, KeyError):
            continue
    return out
