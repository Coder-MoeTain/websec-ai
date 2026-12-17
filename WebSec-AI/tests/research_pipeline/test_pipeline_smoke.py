from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_canonical_schema_exists():
    path = ROOT / "research" / "configs" / "canonical_schema.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["required"]


def test_common_import():
    import sys

    sys.path.insert(0, str(ROOT / "research" / "scripts"))
    import _common

    assert _common.PROJECT_ROOT == ROOT
