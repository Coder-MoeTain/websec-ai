"""Phase 11 recheck — score sealed agent findings and a separate scanner-only live arm.

Lab only: http://127.0.0.1:3000. Model inference stays off for the scanner-only arm.
Findings are never marked CONFIRMED. production_ready stays false.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_11_recheck"
SEAL = ROOT / "datasets/reports/phase8/task_11_sealed_pilot/PHASE_11_SEALED_PILOT.json"
GT_PATH = ROOT / "datasets/reports/phase8/task_12_ground_truth/GROUND_TRUTH.jsonl"
AGENT_FINDINGS = (
    ROOT
    / "datasets/reports/phase8/task_10_3_cc_agentic"
    / "sess_sess_live_35481b2e8170486d"
    / "NORMALIZED_FINDINGS.json"
)
LAB = "http://127.0.0.1:3000"
TOOLS = ["nmap_scan", "zap_passive_or_active", "nuclei_scan"]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _confirmed(findings: list[dict]) -> bool:
    bad = {"CONFIRMED", "HUMAN_CONFIRMED"}
    return any(str(f.get("verification_status") or "") in bad for f in findings)


def _verify_seal() -> dict:
    seal = _load(SEAL)
    rows = []
    ok = True
    for row in seal.get("pinned_files") or []:
        src = ROOT / row["source"]
        pin = ROOT / row["pinned_as"]
        expected = row["sha256"]
        src_hash = _sha256(src) if src.is_file() else None
        pin_hash = _sha256(pin) if pin.is_file() else None
        match = src_hash == expected and pin_hash == expected
        ok = ok and match
        rows.append(
            {
                "source": row["source"],
                "expected_sha256": expected,
                "source_sha256": src_hash,
                "pinned_sha256": pin_hash,
                "match": match,
            }
        )
    primary = seal.get("primary_evidence") or {}
    return {
        "ok": ok and bool(seal.get("ok")),
        "session_id": primary.get("session_id"),
        "n_model_selected": primary.get("n_model_selected"),
        "n_real_tool_executions": primary.get("n_real_tool_executions"),
        "completed_tools": primary.get("completed_tools"),
        "any_finding_confirmed": primary.get("any_finding_confirmed"),
        "production_ready": primary.get("production_ready"),
        "files": rows,
    }


def _build_auth(session_id: str):
    from research.authorization_v1.schema import AgentAuthorization

    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"authz_phase11_scan_{uuid4().hex[:10]}",
        approval_ref="PHASE11-RECHECK-SCANNER-ONLY-127.0.0.1:3000",
        owner="operator_phase11_recheck",
        issuer="operator",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB],
        approved_ports=[3000],
        approved_tool_ids=list(TOOLS),
        permitted_action_classes=[
            "network_discovery",
            "passive_web",
            "template_web_safe",
            "version_only",
            "detect",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=True,
        max_timeout_seconds=600.0,
        max_tool_invocations=6,
        max_wall_seconds=1800.0,
        expires_at=(now + timedelta(hours=6)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={
            "phase": "11-recheck",
            "arm": "scanner_only",
            "target": LAB,
            "tools": list(TOOLS),
        },
        notes="Scanner-only live lab baseline. No model planning. No CONFIRMED.",
    )


def _score(findings: list[dict], gt: list[dict]) -> dict:
    from research.phase8_agent_v1.gt_alignment import score_findings_against_gt

    return score_findings_against_gt(findings, gt)


def _arm_summary(scores: dict, findings: list[dict], extra: dict) -> dict:
    titles = [
        {
            "finding_id": f.get("finding_id"),
            "tool_id": f.get("tool_id"),
            "detection_type": f.get("detection_type"),
            "title": f.get("title"),
            "verification_status": f.get("verification_status"),
            "is_simulation": f.get("is_simulation"),
        }
        for f in findings
        if f.get("detection_type") != "execution_record"
    ]
    return {
        **extra,
        "n_findings": len(titles),
        "n_simulation": sum(1 for f in titles if f.get("is_simulation")),
        "any_finding_confirmed": _confirmed(findings),
        "precision": scores.get("precision"),
        "recall": scores.get("recall"),
        "f1": scores.get("f1"),
        "tp": scores.get("tp"),
        "fp": scores.get("fp"),
        "fn": scores.get("fn"),
        "matched_gt_ids": scores.get("matched_gt_ids"),
        "missed_gt_ids": scores.get("missed_gt_ids"),
        "scoped_gt_ids": scores.get("scoped_gt_ids"),
        "findings": titles,
        "scores": scores,
    }


def main() -> int:
    from research.phase8_agent_v1.controlled_live_pilot import (
        open_live_gates,
        verify_lab_reachable,
    )
    from research.phase8_agent_v1.gt_alignment import load_ground_truth
    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    OUT.mkdir(parents=True, exist_ok=True)
    seal = _verify_seal()
    (OUT / "SEAL_VERIFY.json").write_text(json.dumps(seal, indent=2), encoding="utf-8")
    if not seal["ok"]:
        print(json.dumps({"ok": False, "error": "phase11_seal_mismatch", "seal": seal}, indent=2))
        return 1
    if not AGENT_FINDINGS.is_file() or not GT_PATH.is_file():
        print(json.dumps({"ok": False, "error": "missing_agent_or_gt"}))
        return 1

    gt = load_ground_truth(GT_PATH)
    agent_norm = _load(AGENT_FINDINGS)
    agent_findings = list(agent_norm.get("findings") or [])
    shutil.copy2(AGENT_FINDINGS, OUT / "AGENT_ASSISTED_FINDINGS.json")
    agent_scores = _score(agent_findings, gt)
    agent_arm = _arm_summary(
        agent_scores,
        agent_findings,
        {
            "arm": "agent_assisted",
            "source": str(AGENT_FINDINGS.relative_to(ROOT)).replace("\\", "/"),
            "source_sha256": _sha256(AGENT_FINDINGS),
            "session_id": "sess_live_35481b2e8170486d",
            "model_planning": True,
            "live_scanners": True,
        },
    )
    (OUT / "AGENT_ASSISTED_METRICS.json").write_text(
        json.dumps(agent_arm, indent=2, default=str), encoding="utf-8"
    )

    lab = verify_lab_reachable()
    (OUT / "LAB_PREFLIGHT.json").write_text(json.dumps(lab, indent=2), encoding="utf-8")
    if not lab.get("ok"):
        print(json.dumps({"ok": False, "error": "lab_unreachable", "lab": lab}, indent=2))
        return 1

    prev = {
        k: os.environ.get(k)
        for k in (
            "WEBSEC_MILESTONE_A_LIVE",
            "WEBSEC_CC_ALLOW_LIVE_SCAN",
            "WEBSEC_MILESTONE_B_INFER",
            "WEBSEC_CC_ALLOW_LIVE_INFER",
        )
    }
    scan_dir = OUT / "scanner_only_live"
    try:
        gates = open_live_gates()
        (OUT / "SCANNER_ONLY_GATES.json").write_text(
            json.dumps(gates, indent=2), encoding="utf-8"
        )
        session_id = f"sess_phase11_scan_{uuid4().hex[:12]}"
        auth = _build_auth(session_id)
        pack = run_unified_autonomous_runtime(
            objective="Phase 11 recheck scanner-only live lab baseline",
            operator_id="operator_phase11_recheck",
            out_dir=scan_dir,
            target_url=LAB,
            dry_run=False,
            max_iterations=6,
            enable_model_inference=False,
            allow_real_scanner_execution=True,
            plan=TOOLS,
            approved_tool_ids=TOOLS,
            agent_authorization=auth,
        )
    finally:
        for key, value in prev.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    nf = scan_dir / "NORMALIZED_FINDINGS.json"
    scan_findings = list((_load(nf).get("findings") if nf.is_file() else None) or [])
    if not scan_findings:
        scan_findings = list((pack.get("normalized") or {}).get("findings") or [])
    scan_scores = _score(scan_findings, gt)
    auto = pack.get("autonomy_status") or {}
    ooda = pack.get("ooda") or {}
    scan_arm = _arm_summary(
        scan_scores,
        scan_findings,
        {
            "arm": "scanner_only",
            "source": str(nf.relative_to(ROOT)).replace("\\", "/") if nf.is_file() else None,
            "source_sha256": _sha256(nf) if nf.is_file() else None,
            "model_planning": False,
            "live_scanners": bool(auto.get("live_scanners")),
            "n_model_selected": (auto.get("attribution") or {}).get("MODEL_SELECTED"),
            "n_deterministic_fallback": (auto.get("attribution") or {}).get(
                "DETERMINISTIC_FALLBACK"
            ),
            "n_real_tool_executions": auto.get("n_real_tool_executions"),
            "completed_tools": ooda.get("completed_tools"),
            "stop_reason": ooda.get("stop_reason"),
            "dry_run": pack.get("dry_run"),
        },
    )
    (OUT / "SCANNER_ONLY_METRICS.json").write_text(
        json.dumps(scan_arm, indent=2, default=str), encoding="utf-8"
    )

    report = {
        "schema_version": "websec_phase11_recheck_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "ok": bool(
            seal["ok"]
            and scan_arm.get("live_scanners")
            and scan_arm.get("n_simulation") == 0
            and not agent_arm["any_finding_confirmed"]
            and not scan_arm["any_finding_confirmed"]
        ),
        "lab": LAB,
        "gt_path": str(GT_PATH.relative_to(ROOT)).replace("\\", "/"),
        "gt_sha256": _sha256(GT_PATH),
        "n_gt": len(gt),
        "seal": {
            "ok": seal["ok"],
            "session_id": seal["session_id"],
            "files": seal["files"],
        },
        "arms": {
            "scanner_only": {
                k: scan_arm[k]
                for k in (
                    "n_findings",
                    "n_simulation",
                    "precision",
                    "recall",
                    "f1",
                    "tp",
                    "fp",
                    "fn",
                    "matched_gt_ids",
                    "missed_gt_ids",
                    "scoped_gt_ids",
                    "n_model_selected",
                    "n_deterministic_fallback",
                    "n_real_tool_executions",
                    "completed_tools",
                    "live_scanners",
                    "any_finding_confirmed",
                    "source_sha256",
                )
            },
            "agent_assisted": {
                k: agent_arm[k]
                for k in (
                    "n_findings",
                    "n_simulation",
                    "precision",
                    "recall",
                    "f1",
                    "tp",
                    "fp",
                    "fn",
                    "matched_gt_ids",
                    "missed_gt_ids",
                    "scoped_gt_ids",
                    "session_id",
                    "any_finding_confirmed",
                    "source_sha256",
                )
            },
        },
        "prior_phase12_note": (
            "Earlier Phase 12 scanner-only scores filtered the same agent findings "
            "by detection_type, so both arms reused one finding set. This recheck "
            "scores the sealed agent session and a separate live scanner-only run."
        ),
        "honesty": {
            "production_ready": False,
            "any_finding_confirmed": False,
            "independent_expert_validation_claimed": False,
            "human_kappa": None,
        },
    }
    (OUT / "PHASE_11_RECHECK.json").write_text(
        json.dumps(report, indent=2, default=str), encoding="utf-8"
    )
    so = report["arms"]["scanner_only"]
    ag = report["arms"]["agent_assisted"]
    (OUT / "PHASE_11_RECHECK.md").write_text(
        f"""# Phase 11 recheck — scanner-only vs agent-assisted

| Arm | Findings | Precision | Recall | F1 |
|-----|----------|-----------|--------|----|
| Scanner-only (live, no model) | {so['n_findings']} | {so['precision']} | {so['recall']} | {so['f1']} |
| Agent-assisted (sealed Phase 11 session) | {ag['n_findings']} | {ag['precision']} | {ag['recall']} | {ag['f1']} |

Lab: `{LAB}`  
Seal hashes match: `{seal['ok']}`  
Auto CONFIRMED: false  
production_ready: false
""",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "ok": report["ok"],
                "scanner_f1": so["f1"],
                "agent_f1": ag["f1"],
                "scanner_findings": so["n_findings"],
                "agent_findings": ag["n_findings"],
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
