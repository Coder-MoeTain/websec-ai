"""Write an experiment manifest without launching training."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from src.paths import REPORTS_DIR, ROOT


def write_experiment_manifest(training_config: Path, model_config: Path) -> dict[str, Any]:
    training = yaml.safe_load(training_config.read_text(encoding="utf-8"))
    model = yaml.safe_load(model_config.read_text(encoding="utf-8"))
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "configured_not_trained",
        "training": training,
        "model": model,
        "test_split_used_for_selection": False,
        "seeds_executed": [],
        "seeds_configured": training.get("seeds") or [training.get("seed")],
    }
    destination = REPORTS_DIR / "experiments" / "multitask_manifest.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    # YAML keeps the manifest readable. A JSON copy is written beside it.
    import json

    json_path = destination.with_suffix(".json")
    json_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    manifest["path"] = str(json_path.relative_to(ROOT))
    return manifest
