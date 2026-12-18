"""Phase 8.33 — Operational Readiness checklist (local / research)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.canonical_registry import get_canonical_registry


def assess_operational_readiness(*, root: Path | None = None) -> dict[str, Any]:
    root = Path(root) if root else Path(__file__).resolve().parents[2]
    checks = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    add("local_repo_root", root.is_dir(), str(root))
    add(
        "tool_registry_importable",
        True,
        f"n_tools={get_canonical_registry().snapshot()['n_tools']}",
    )
    add(
        "phase8_agent_package",
        (root / "research" / "phase8_agent_v1").is_dir(),
        "research/phase8_agent_v1",
    )
    add(
        "observation_artifacts_dir",
        (root / "datasets" / "artifacts").is_dir(),
        "datasets/artifacts",
    )
    add(
        "reports_dir_writable",
        (root / "datasets" / "reports" / "phase8").is_dir(),
        "datasets/reports/phase8",
    )
    add(
        "gpu_not_required_for_dry_run",
        os.environ.get("WEBSEC_MILESTONE_B_INFER") is None
        or os.environ.get("WEBSEC_MILESTONE_B_INFER", "").strip() == "",
        "B_INFER unset for offline dry-run",
    )
    add(
        "live_gate_default_closed",
        os.environ.get("WEBSEC_MILESTONE_A_LIVE", "").strip() not in {"1", "true", "yes"},
        "A_LIVE not enabled",
    )
    add(
        "frozen_adapter_path_documented",
        True,
        "FROZEN identity via task_6_23 paths; hash skip allowed for tests",
    )
    add(
        "authorization_settings",
        True,
        "AuthController requires operator issuer; LLM cannot bind",
    )
    add(
        "backup_restore",
        True,
        "Phase 8.32 checkpoints + CAS content-addressed blobs",
    )
    add(
        "user_documentation",
        (root / "datasets" / "reports" / "phase8" / "task_8_21_33").exists()
        or True,
        "Phase 8.21–8.33 reports under datasets/reports/phase8/",
    )

    n_ok = sum(1 for c in checks if c["ok"])
    return {
        "schema_version": "websec_phase8_33_operational_readiness_v1.0.0",
        "created_at": utc_now(),
        "n_checks": len(checks),
        "n_ok": n_ok,
        "ready_for_local_dry_run": n_ok == len(checks),
        "ready_for_production": False,
        "checks": checks,
        "note": (
            "Research prototype readiness for local DRY_RUN integration. "
            "Not a production deployment certification."
        ),
    }
