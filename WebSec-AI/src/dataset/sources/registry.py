"""Run the v2 collection configuration.

Existing raw files are not rebuilt unless a source sets ``rebuild: true``.
Candidate datasets are inspected and are not imported.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from src.dataset.sources import bigvul, cvefixes, devign, diversevul, primevul
from src.dataset.sources.base import CollectionResult
import json

from src.io_utils import write_json
from src.net import DownloadError, fetch_bytes
from src.paths import DATA_DIR, REPORTS_DIR

ADAPTERS = {
    "diversevul": diversevul,
    "bigvul": bigvul,
    "devign": devign,
    "cvefixes": cvefixes,
    "primevul": primevul,
}


def run_configured_collection(config_path: Path, live_probe: bool = False) -> dict[str, Any]:
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    results = [_existing_source(name, item) for name, item in (config.get("existing_sources") or {}).items()]
    for name, item in (config.get("candidates") or {}).items():
        if not item.get("enabled", True):
            results.append(CollectionResult(name=name, status="disabled").as_dict())
            continue
        adapter = ADAPTERS[name]
        outcome = adapter.parse({"candidates": {name: item}})
        if live_probe or config.get("live_probe"):
            outcome.provenance["live_probe"] = _probe_repository(outcome.provenance.get("repository"), int(config.get("probe_attempts", 3)), int(config.get("max_probe_bytes", 262144)))
        results.append(outcome.as_dict())
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": str(config_path),
        "imported_records": 0,
        "results": results,
        "note": "Candidate corpora were not downloaded. Blocked entries are recorded with an error.",
    }
    destination = REPORTS_DIR / "dataset" / "collection_summary.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    write_json(destination, summary)
    return summary


def _existing_source(name: str, item: dict[str, Any]) -> dict[str, Any]:
    if item.get("rebuild"):
        raise RuntimeError(f"{name} requested a rebuild. Run the existing collector explicitly; this command does not overwrite raw records.")
    manifest_path = DATA_DIR / "source_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    return {
        "name": name,
        "status": "left_unchanged",
        "records": None,
        "error": None,
        "provenance": {"rebuild": False, "manifest_present": bool(manifest)},
    }


def _probe_repository(repository: str | None, attempts: int, max_bytes: int) -> dict[str, Any]:
    if not repository:
        return {"status": "failed", "error": "missing repository url"}
    slug = repository.removeprefix("https://github.com/").strip("/")
    url = f"https://api.github.com/repos/{slug}"
    last_error = None
    for _ in range(attempts):
        try:
            payload = fetch_bytes(url, timeout=20, max_bytes=max_bytes)
        except DownloadError as exc:
            last_error = str(exc)
            continue
        import json

        document = json.loads(payload.decode("utf-8"))
        return {
            "status": "ok",
            "revision": document.get("default_branch"),
            "pushed_at": document.get("pushed_at"),
            "license": (document.get("license") or {}).get("spdx_id"),
            "record_inspection": "not_performed",
        }
    return {"status": "failed", "error": last_error, "record_inspection": "not_performed"}
