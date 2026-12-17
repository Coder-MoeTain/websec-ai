"""Research storage roots for the Observation Layer (Task 7.2)."""

from __future__ import annotations

import os
from pathlib import Path

from src.paths import DATASETS_DIR, ROOT

# Default research-only location — never sealed eval trees.
DEFAULT_OBS_ROOT = DATASETS_DIR / "artifacts" / "observation_layer_v1"

SEALED_DENYLIST = (
    DATASETS_DIR / "evaluation",
    ROOT / "datasets" / "evaluation",
)


def default_root() -> Path:
    override = os.environ.get("WEBSEC_OBS_ROOT", "").strip()
    if override:
        return Path(override)
    return DEFAULT_OBS_ROOT


def assert_not_sealed(path: Path) -> None:
    resolved = path.resolve()
    for denied in SEALED_DENYLIST:
        try:
            denied_r = denied.resolve()
        except OSError:
            continue
        if resolved == denied_r or denied_r in resolved.parents:
            raise ValueError(f"Observation Layer refuses sealed/eval path: {resolved}")


def ensure_layout(root: Path | None = None) -> Path:
    base = root or default_root()
    assert_not_sealed(base)
    for sub in ("cas", "assessments", "index", "journals", "orphans"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base
