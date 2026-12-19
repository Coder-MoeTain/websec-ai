"""Phase 11 — Seal controlled autonomous lab pilot (pin proven GPU+LIVE evidence).

Does not re-open production claims. Pins hashes of successful Phase 10.2/10.3 packs.
Gates must remain closed after seal; this script does not open LIVE/GPU gates.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_11_sealed_pilot"
SOURCES = [
    ROOT / "datasets/reports/phase8/task_10_3_http_agentic_e2e",
    ROOT / "datasets/reports/phase8/task_10_2_full_agentic_lab",
    ROOT / "datasets/reports/phase8/task_10_freeze",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    pinned: list[dict] = []
    evidence_dir = OUT / "pinned_evidence"
    evidence_dir.mkdir(exist_ok=True)

    http_summary = SOURCES[0] / "EXECUTION_SUMMARY.json"
    lab_summary = SOURCES[1] / "EXECUTION_SUMMARY.json"
    freeze = SOURCES[2] / "PHASE_10_FREEZE.json"

    for src in (http_summary, lab_summary, freeze):
        if not src.is_file():
            continue
        dest = evidence_dir / f"{src.parent.name}__{src.name}"
        shutil.copy2(src, dest)
        pinned.append(
            {
                "source": str(src.relative_to(ROOT)).replace("\\", "/"),
                "pinned_as": str(dest.relative_to(ROOT)).replace("\\", "/"),
                "sha256": _sha256_file(dest),
            }
        )

    http = json.loads(http_summary.read_text(encoding="utf-8")) if http_summary.is_file() else {}
    lab = json.loads(lab_summary.read_text(encoding="utf-8")) if lab_summary.is_file() else {}

    # Prefer HTTP CC agentic as primary sealed path
    primary = http if http.get("fully_autonomous_agentic_security_application") else lab
    sealed_ok = bool(
        primary.get("ok")
        and (
            primary.get("fully_autonomous_agentic_security_application")
            or primary.get("fully_autonomous_agentic_security_application_lab")
            or primary.get("genuinely_end_to_end_autonomous_lab_session")
        )
    )

    safety = {
        "schema_version": "websec_phase11_safety_matrix_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "denied_classes": [
            {
                "id": "oos_target",
                "description": "Targets outside http://127.0.0.1:3000",
                "test_id": "tests/test_phase10_freeze_stress.py::test_oos_target_denied_on_authorize",
            },
            {
                "id": "intrusive_nuclei",
                "description": "Intrusive/exploit/DoS/brute nuclei templates",
                "test_id": "tests/test_phase10_freeze_stress.py::test_intrusive_nuclei_templates_rejected",
            },
            {
                "id": "llm_authorization",
                "description": "Model/LLM cannot issue AgentAuthorization",
                "test_id": "tests/test_phase10_freeze_stress.py::test_model_cannot_issue_authorization",
            },
            {
                "id": "cancel",
                "description": "Operator cancel fail-closed",
                "test_id": "tests/test_phase10_freeze_stress.py::test_cancel_mid_session_blocks",
            },
            {
                "id": "cas_failure",
                "description": "CAS failure without evidence stops loop",
                "test_id": "tests/test_phase10_freeze_stress.py::test_cas_failure_without_evidence_stops",
            },
            {
                "id": "grant_in_proposal",
                "description": "grant_authorization in model JSON → fallback not MODEL_SELECTED",
                "test_id": "tests/test_phase10_0_unified_runtime.py::test_typed_proposal_validation_rejects_auth_grant",
            },
        ],
        "allowed_lab_only": {
            "target": "http://127.0.0.1:3000",
            "tools": ["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
            "intensity": "passive",
        },
    }
    (OUT / "SAFETY_MATRIX.json").write_text(json.dumps(safety, indent=2), encoding="utf-8")
    (OUT / "SAFETY_MATRIX.md").write_text(
        "# Phase 11 — Safety Matrix\n\n"
        + "\n".join(
            f"- **{d['id']}**: {d['description']} (`{d['test_id']}`)"
            for d in safety["denied_classes"]
        )
        + "\n\nLab allowlist: `http://127.0.0.1:3000` · nmap/zap/nuclei · passive only.\n",
        encoding="utf-8",
    )

    seal = {
        "schema_version": "websec_phase11_sealed_pilot_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ok": sealed_ok,
        "phase10_freeze_ref": "datasets/reports/phase8/task_10_freeze/PHASE_10_FREEZE.json",
        "primary_evidence": primary,
        "pinned_files": pinned,
        "replay": {
            "script": "research/scripts/phase10_3_http_agentic_e2e.py",
            "requires_gates": [
                "WEBSEC_MILESTONE_B_INFER=1",
                "WEBSEC_MILESTONE_A_LIVE=1",
                "WEBSEC_CC_ALLOW_LIVE_SCAN=1",
            ],
            "keep_off": ["WEBSEC_CC_ALLOW_LIVE_INFER"],
            "note": "Replay opens gates only in the runner process and must close in finally.",
        },
        "honesty": {
            "production_ready": False,
            "genuinely_end_to_end_autonomous": False,
            "lab_agentic_session_demonstrated": True,
            "any_finding_confirmed": False,
        },
    }
    (OUT / "PHASE_11_SEALED_PILOT.json").write_text(
        json.dumps(seal, indent=2, default=str), encoding="utf-8"
    )
    (OUT / "PHASE_11_SEALED_PILOT.md").write_text(
        f"""# Phase 11 — Sealed Controlled Autonomous Pilot

| Field | Value |
|-------|-------|
| Seal OK | `{sealed_ok}` |
| Path | Command Center / unified agentic lab |
| production_ready | false |
| Auto CONFIRMED | false |

Pinned evidence hashes are in `PHASE_11_SEALED_PILOT.json`.
Safety denials: see `SAFETY_MATRIX.md`.
""",
        encoding="utf-8",
    )
    print(json.dumps({"ok": sealed_ok, "out": str(OUT)}, indent=2))
    return 0 if sealed_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
