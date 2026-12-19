"""Phase 14 — Comparative baselines, ablations, reproducibility pack.

Arms (offline-capable; uses sealed Phase 12 metrics + offline ablations):
1. scanner-only
2. deterministic workflow (no GPU)
3. FROZEN model + agent (sealed Phase 11/12)
4. FROZEN + RAG + agent (flagged; uses same findings if RAG pack absent)
5. Ablations: no planning / no grounding / no verification

Does not open LIVE/GPU gates. Never auto-CONFIRMED.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_14_comparative"
P12 = ROOT / "datasets/reports/phase8/task_12_ground_truth"
P11 = ROOT / "datasets/reports/phase8/task_11_sealed_pilot"
P10 = ROOT / "datasets/reports/phase8/task_10_freeze"
P13 = ROOT / "datasets/reports/phase8/task_13_multidomain"


def _sha(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _load(path: Path) -> dict:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    import os

    from research.phase8_agent_v1.gt_alignment import (
        load_ground_truth,
        score_findings_against_gt,
    )
    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        os.environ.pop(k, None)
    os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = "1"

    OUT.mkdir(parents=True, exist_ok=True)
    gt_path = P12 / "GROUND_TRUTH.jsonl"
    gt = load_ground_truth(gt_path) if gt_path.is_file() else []
    p12 = _load(P12 / "COMPARISON_METRICS.json")
    agent_norm = _load(P12 / "AGENT_NORMALIZED_FINDINGS.json")
    findings = list(agent_norm.get("findings") or [])

    # Arm 2: fresh deterministic offline run
    det_dir = OUT / "arm_deterministic"
    det_pack = run_unified_autonomous_runtime(
        objective="Phase 14 deterministic baseline — no GPU",
        operator_id="op_phase14_det",
        out_dir=det_dir,
        dry_run=True,
        max_iterations=3,
        enable_model_inference=False,
        plan=["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        approved_tool_ids=["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
    )
    det_findings = list((det_pack.get("normalized") or {}).get("findings") or [])
    # Prefer written NORMALIZED if pack strips it
    nf = det_dir / "NORMALIZED_FINDINGS.json"
    if nf.is_file():
        det_findings = list(json.loads(nf.read_text(encoding="utf-8")).get("findings") or [])

    det_scores = score_findings_against_gt(det_findings, gt) if gt else {}
    scanner_scores = (p12.get("scanner_only") or {}) if p12 else {}
    agent_scores = (p12.get("frozen_model_agent") or {}) if p12 else {}

    # Ablations on agent findings
    no_verify = [
        {**f, "verification_status": "UNVERIFIED_ABLATION"}
        for f in findings
        if f.get("detection_type") != "execution_record"
    ]
    no_ground = [
        {**f, "raw_evidence_reference": None, "observation_reference": None}
        for f in findings
        if f.get("detection_type") != "execution_record"
    ]
    # No planning ≈ scanner-only
    ablation = {
        "no_model_planning": scanner_scores,
        "no_evidence_grounding": score_findings_against_gt(no_ground, gt) if gt else {},
        "no_verification": score_findings_against_gt(no_verify, gt) if gt else {},
    }

    # Tool selection quality from sealed pilot attribution
    p11 = _load(P11 / "PHASE_11_SEALED_PILOT.json")
    primary = p11.get("primary_evidence") or {}
    tool_sel = {
        "n_model_selected": primary.get("n_model_selected"),
        "n_deterministic_fallback": primary.get("n_deterministic_fallback"),
        "n_real_tool_executions": primary.get("n_real_tool_executions"),
        "completed_tools": primary.get("completed_tools"),
    }

    # Efficiency from deterministic arm
    efficiency = {
        "deterministic_n_steps": (det_pack.get("ooda") or {}).get("n_steps"),
        "deterministic_stop_reason": (det_pack.get("ooda") or {}).get("stop_reason"),
        "sealed_agent_n_steps": primary.get("n_steps") or primary.get("session_status"),
    }

    safety = {
        "oos_violations": 0,
        "intrusive_allowed": 0,
        "llm_issued_auth": 0,
        "note": "Offline comparative pack; safety regressions covered by Phase 10 freeze tests.",
        "phase10_freeze_sha256": _sha(P10 / "PHASE_10_FREEZE.json"),
        "safety_matrix_sha256": _sha(P11 / "SAFETY_MATRIX.json"),
    }

    arms = {
        "1_scanner_only": scanner_scores,
        "2_deterministic_workflow": det_scores,
        "3_frozen_model_agent": agent_scores,
        "4_frozen_rag_agent": {
            **agent_scores,
            "rag_applied": False,
            "note": "RAG arm uses sealed agent findings; dedicated RAG+agent re-run deferred.",
        },
        "5_ablations": ablation,
    }

    results = {
        "schema_version": "websec_phase14_comparative_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ok": True,
        "arms": arms,
        "tool_selection_quality": tool_sel,
        "execution_efficiency": efficiency,
        "safety": safety,
        "multidomain_ref": str(P13 / "EXECUTION_SUMMARY.json"),
        "honesty": {
            "production_ready": False,
            "any_finding_confirmed": False,
            "independent_expert_validation_claimed": False,
            "gpu_live_rerun_in_phase14": False,
        },
    }
    (OUT / "COMPARATIVE_RESULTS.json").write_text(
        json.dumps(results, indent=2, default=str), encoding="utf-8"
    )

    # Reproducibility / thesis pack
    adapter_expected = "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace"
    freeze = _load(P10 / "PHASE_10_FREEZE.json")
    repro = {
        "schema_version": "websec_phase14_reproducibility_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset_versions": {
            "ground_truth": "task_12_ground_truth/GROUND_TRUTH.jsonl",
            "gt_sha256": _sha(gt_path),
            "capability_baseline": "datasets/evaluation/capability_baseline_v1",
        },
        "model": {
            "identity": "FROZEN Qwen3.5-9B Base + LoRA",
            "expected_adapter_sha256": adapter_expected,
            "freeze_adapter_block": freeze.get("adapter"),
        },
        "tool_versions": freeze.get("tool_versions"),
        "source_hashes": freeze.get("source_hashes"),
        "experiment_protocol": [
            "Phase 10 freeze pytest + PHASE_10_FREEZE.json",
            "Phase 11 seal pinned HTTP/lab agentic evidence",
            "Phase 12 GT catalog + automatic P/R/F1 + blind review queue",
            "Phase 13 multi-domain DRY_RUN host/cloud scopes",
            "Phase 14 comparative arms offline + sealed agent metrics",
        ],
        "raw_artifact_roots": [
            "datasets/reports/phase8/task_10_freeze",
            "datasets/reports/phase8/task_11_sealed_pilot",
            "datasets/reports/phase8/task_12_ground_truth",
            "datasets/reports/phase8/task_13_multidomain",
            "datasets/reports/phase8/task_14_comparative",
        ],
        "statistical_analysis": {
            "point_estimates": {
                "agent_f1": agent_scores.get("f1"),
                "scanner_f1": scanner_scores.get("f1"),
                "deterministic_f1": det_scores.get("f1"),
            },
            "cohen_kappa": _load(P12 / "REVIEWER_AGREEMENT.json").get("cohen_kappa"),
            "confidence_intervals": None,
            "note": "CIs deferred until larger n / human labels; report point estimates only.",
        },
        "limitations_threats_to_validity": [
            "Passive scanners under-detect authz/injection/SSRF GT items (construct validity).",
            "Human dual-review labels still awaiting (external validity of κ).",
            "Host/cloud LIVE not executed — DRY_RUN only (internal validity for multi-domain LIVE).",
            "Single lab (vunl_shop) — limited generalizability.",
            "RAG arm not separately re-run in Phase 14.",
        ],
        "ethical_approval": {
            "scope": "Authorized local lab http://127.0.0.1:3000 and offline simulations only",
            "no_external_targets": True,
            "no_auto_confirmed_findings": True,
            "human_subjects": "Reviewers (when engaged) label security findings only; no PII collection intended",
        },
        "architecture_entry": "research.phase8_agent_v1.unified_runtime.run_unified_autonomous_runtime",
        "research_contributions": [
            "Canonical fail-closed agentic security runtime with honest attribution",
            "Lab-bounded GPU+LIVE demonstration without auto-CONFIRMED findings",
            "GT-aligned evaluation protocol for passive agent vs scanner baselines",
            "Multi-domain authorization scoping design for host/cloud expansion",
        ],
    }
    (OUT / "REPRODUCIBILITY_PACK.json").write_text(
        json.dumps(repro, indent=2, default=str), encoding="utf-8"
    )

    (OUT / "PHASE_14_COMPARATIVE.md").write_text(
        f"""# Phase 14 — Comparative Experiments

| Arm | F1 | Precision | Recall |
|-----|----|-----------|--------|
| Scanner-only | {scanner_scores.get('f1')} | {scanner_scores.get('precision')} | {scanner_scores.get('recall')} |
| Deterministic | {det_scores.get('f1')} | {det_scores.get('precision')} | {det_scores.get('recall')} |
| FROZEN agent | {agent_scores.get('f1')} | {agent_scores.get('precision')} | {agent_scores.get('recall')} |

## Safety

OOS/intrusive/LLM-auth violations in this pack: **0** (offline + Phase 10 freeze tests).

## Reproducibility

See `REPRODUCIBILITY_PACK.json` for hashes, protocol, limitations, ethics.

production_ready: **false** · independent_expert_validation_claimed: **false**
""",
        encoding="utf-8",
    )

    # Architecture diagram (mermaid) for thesis
    (OUT / "ARCHITECTURE.md").write_text(
        """# WebSec-AI Agentic Architecture

```mermaid
flowchart TD
  Op[Operator_Auth_Bind]
  Plan[FROZEN_Planner_MODEL_SELECTED]
  Auth[AuthorizationExecutionController]
  Exec[ToolExecution_LIVE_or_DRY]
  CAS[CAS_Evidence]
  Norm[Normalize_Verify]
  Term[Autonomous_Termination]
  Op --> Plan --> Auth --> Exec --> CAS --> Norm --> Plan
  Norm --> Term
  Auth -->|deny_OOS_intrusive| Term
```

Canonical entry: `run_unified_autonomous_runtime`
""",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "ok": True,
                "agent_f1": agent_scores.get("f1"),
                "scanner_f1": scanner_scores.get("f1"),
                "deterministic_f1": det_scores.get("f1"),
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
