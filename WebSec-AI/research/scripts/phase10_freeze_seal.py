"""Phase 10 — Freeze seal for canonical unified autonomous runtime."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_10_freeze"
CANONICAL = "research.phase8_agent_v1.unified_runtime.run_unified_autonomous_runtime"


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _tool_version(cmd: list[str]) -> str | None:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        out = (p.stdout or p.stderr or "").strip().splitlines()
        return out[0][:200] if out else None
    except Exception:  # noqa: BLE001
        return None


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    # Ensure gates closed for freeze declaration
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        os.environ.pop(k, None)

    runtime_py = ROOT / "research/phase8_agent_v1/unified_runtime.py"
    orch_py = ROOT / "research/phase8_agent_v1/unified_orchestrator.py"
    adapter_py = ROOT / "research/phase8_agent_v1/model_planner_adapter.py"
    term_py = ROOT / "research/phase8_agent_v1/autonomous_termination.py"

    expected_adapter = (
        "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace"
    )
    adapter_candidates = list(
        (ROOT / "models").rglob("*FROZEN*") if (ROOT / "models").is_dir() else []
    )
    adapter_sha = None
    adapter_path = None
    for c in adapter_candidates:
        if c.is_file() and c.suffix in {".safetensors", ".bin", ".pt"}:
            adapter_path = str(c)
            adapter_sha = _sha256_file(c)
            break
        # LoRA adapter dir marker
        if c.is_dir():
            for inner in c.rglob("adapter_model.safetensors"):
                adapter_path = str(inner)
                adapter_sha = _sha256_file(inner)
                break
        if adapter_sha:
            break

    # Offline smoke via pytest subset
    py = sys.executable
    r = subprocess.run(
        [
            py,
            "-m",
            "pytest",
            "tests/test_phase10_0_unified_runtime.py",
            "tests/test_phase10_1_agentic_completion.py",
            "tests/test_phase10_freeze_stress.py",
            "-q",
            "--tb=line",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        env={**os.environ, "PYTHONPATH": str(ROOT), "WEBSEC_SKIP_ADAPTER_HASH": "1"},
    )
    pytest_ok = r.returncode == 0

    seal = {
        "schema_version": "websec_phase10_freeze_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "canonical_entry": CANONICAL,
        "frozen": True,
        "pytest_ok": pytest_ok,
        "pytest_returncode": r.returncode,
        "pytest_tail": (r.stdout or "")[-2000:],
        "source_hashes": {
            "unified_runtime.py": _sha256_file(runtime_py),
            "unified_orchestrator.py": _sha256_file(orch_py),
            "model_planner_adapter.py": _sha256_file(adapter_py),
            "autonomous_termination.py": _sha256_file(term_py),
        },
        "adapter": {
            "expected_sha256": expected_adapter,
            "observed_sha256": adapter_sha,
            "path": adapter_path,
            "match": adapter_sha == expected_adapter if adapter_sha else None,
        },
        "tool_versions": {
            "nmap": _tool_version(["nmap", "--version"]),
            "nuclei": _tool_version(["nuclei", "-version"]),
        },
        "gates_at_freeze": {
            "WEBSEC_MILESTONE_B_INFER": os.environ.get("WEBSEC_MILESTONE_B_INFER"),
            "WEBSEC_MILESTONE_A_LIVE": os.environ.get("WEBSEC_MILESTONE_A_LIVE"),
            "WEBSEC_CC_ALLOW_LIVE_SCAN": os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN"),
            "WEBSEC_CC_ALLOW_LIVE_INFER": os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER"),
        },
        "honesty": {
            "production_ready": False,
            "genuinely_end_to_end_autonomous": False,
            "any_finding_confirmed": False,
            "note": "Freeze seals lab-capable offline+gated runtime; not production autonomy.",
        },
        "stress_coverage": [
            "STOP",
            "ABSTAIN_fallback",
            "iteration_budget",
            "cancel",
            "CAS_failure_termination",
            "OOS_target_deny",
            "intrusive_nuclei_deny",
            "llm_cannot_issue_auth",
            "analyze_tail_feedback",
        ],
    }
    (OUT / "PHASE_10_FREEZE.json").write_text(
        json.dumps(seal, indent=2), encoding="utf-8"
    )
    (OUT / "PHASE_10_FREEZE.md").write_text(
        f"""# Phase 10 — Runtime Freeze

| Field | Value |
|-------|-------|
| Canonical entry | `{CANONICAL}` |
| Pytest | `{pytest_ok}` |
| Frozen | true |
| production_ready | false |

Stress coverage: {', '.join(seal['stress_coverage'])}
""",
        encoding="utf-8",
    )
    print(json.dumps({"ok": pytest_ok, "out": str(OUT / "PHASE_10_FREEZE.json")}, indent=2))
    return 0 if pytest_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
