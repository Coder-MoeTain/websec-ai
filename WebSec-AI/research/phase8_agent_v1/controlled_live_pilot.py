"""Phase 9.3 — Controlled LIVE pilot (operator-approved lab only).

Sequential Nmap → ZAP passive AF → Nuclei safe misconfig against
http://127.0.0.1:3000. Lynis/Prowler disabled. No GPU inference.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.validate import validate_autonomous_proposal
from research.phase8_agent_v1.auth_controller import (
    AuthorizationExecutionController,
    ExecutionBudget,
)
from research.phase8_agent_v1.command_center_bridge import build_event_stream
from research.phase8_agent_v1.integration_wiring import bind_assessment_record
from research.phase8_agent_v1.ooda_loop import PILOT_LAB_PLAN
from research.phase8_agent_v1.real_execution_readiness import (
    NMAP_PATH,
    NUCLEI_PATH,
    NUCLEI_TEMPLATES,
    ZAP_PATH,
)
from research.phase8_agent_v1.tool_execution import ToolExecutionService
from research.tool_registry_v1.adapters.scanners import _build_scan_argv
from research.tool_registry_v1.registry import build_default_specs

ROOT = Path(__file__).resolve().parents[2]
OUT_DEFAULT = ROOT / "datasets" / "reports" / "phase8" / "task_9_3_live_pilot"

PILOT_PROPOSALS: list[dict[str, Any]] = [
    {
        "tool_id": "nmap_scan",
        "arguments": {
            "host": "127.0.0.1",
            "ports": "3000",
            "operation": "port_scan",
        },
        "timeout_s": 120.0,
        "rationale": "TCP port 3000 only on authorized lab host",
    },
    {
        "tool_id": "zap_passive_or_active",
        "arguments": {
            "target_url": LAB_TARGET,
            "mode": "passive",
        },
        "timeout_s": 420.0,
        "rationale": "ZAP passive AF only — no active/attack",
    },
    {
        "tool_id": "nuclei_scan",
        "arguments": {
            "target": LAB_TARGET,
            "templates": ["http/misconfiguration/"],
        },
        "timeout_s": 300.0,
        "rationale": "Nuclei safe HTTP misconfiguration templates only",
    },
]


def _assert_no_gpu_infer() -> None:
    if os.environ.get("WEBSEC_MILESTONE_B_INFER", "").strip().lower() in {"1", "true", "yes"}:
        raise RuntimeError("gpu_inference_must_remain_disabled")
    if os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER", "").strip().lower() in {"1", "true", "yes"}:
        raise RuntimeError("model_chat_live_infer_must_remain_disabled_for_pilot")


def open_live_gates() -> dict[str, str]:
    """Open only the approved LIVE scanner gates (not GPU infer)."""
    _assert_no_gpu_infer()
    os.environ["WEBSEC_MILESTONE_A_LIVE"] = "1"
    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "1"
    os.environ.pop("WEBSEC_MILESTONE_B_INFER", None)
    # Do not set WEBSEC_CC_ALLOW_LIVE_INFER
    return {
        "WEBSEC_MILESTONE_A_LIVE": os.environ["WEBSEC_MILESTONE_A_LIVE"],
        "WEBSEC_CC_ALLOW_LIVE_SCAN": os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"],
        "WEBSEC_MILESTONE_B_INFER": os.environ.get("WEBSEC_MILESTONE_B_INFER", ""),
        "WEBSEC_CC_ALLOW_LIVE_INFER": os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER", ""),
    }


def verify_lab_reachable(timeout: float = 8.0) -> dict[str, Any]:
    """HTTP GET to exact authorized lab origin only."""
    url = LAB_TARGET.rstrip("/") + "/"
    if not url.startswith("http://127.0.0.1:3000"):
        raise PermissionError(f"lab_preflight_refuses_non_lab_url:{url}")
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — fixed loopback
            body = resp.read(4096)
            return {
                "ok": True,
                "status": getattr(resp, "status", None) or resp.getcode(),
                "final_url": resp.geturl(),
                "body_preview_len": len(body),
            }
    except urllib.error.URLError as exc:
        return {"ok": False, "error": str(exc)}


def verify_cas_root(obs_root: Path) -> dict[str, Any]:
    obs_root = Path(obs_root)
    obs_root.mkdir(parents=True, exist_ok=True)
    cas = obs_root / "cas"
    cas.mkdir(parents=True, exist_ok=True)
    probe = cas / f".pilot_write_probe_{uuid4().hex[:8]}"
    probe.write_text("ok", encoding="utf-8")
    probe.unlink(missing_ok=True)
    return {"ok": True, "obs_root": str(obs_root), "cas_writable": True}


def _operator_authorization(*, session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"authz_phase93_pilot_{uuid4().hex[:10]}",
        approval_ref="PHASE93-OPERATOR-APPROVED-127.0.0.1:3000",
        owner="operator_phase93",
        issuer="operator",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=list(PILOT_LAB_PLAN),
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
        max_tool_invocations=3,
        max_wall_seconds=1800.0,
        expires_at=(now + timedelta(hours=4)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={
            "phase": "9.3",
            "approval": "PHASE_9_3_APPROVED_CONTROLLED_LIVE_PILOT",
            "target": LAB_TARGET,
            "tools": list(PILOT_LAB_PLAN),
        },
        notes="Controlled LIVE pilot — lab only; Lynis/Prowler disabled",
    )


def _reconstruct_argv(tool_id: str, registry_args: dict[str, Any]) -> list[str] | None:
    specs = {s.tool_id: s for s in build_default_specs()}
    spec = specs.get(tool_id)
    if not spec:
        return None
    path_map = {
        "nmap_scan": str(NMAP_PATH),
        "zap_passive_or_active": str(ZAP_PATH),
        "nuclei_scan": str(NUCLEI_PATH),
    }
    path = path_map.get(tool_id)
    if not path or not Path(path).is_file():
        return None
    try:
        return _build_scan_argv(spec, path, registry_args)
    except Exception as exc:  # noqa: BLE001
        return [f"<argv_rebuild_failed:{exc}>"]


def _extract_alerts(tool_id: str, stdout: str, raw_dir: Path) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    if tool_id == "nmap_scan":
        open_hint = 'state="open"' in stdout or ">open<" in stdout or "open" in stdout.lower()
        alerts.append(
            {
                "source": "nmap",
                "type": "port_observation",
                "port": 3000,
                "host": "127.0.0.1",
                "open_hint": open_hint,
                "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
            }
        )
    elif tool_id == "zap_passive_or_active":
        report = raw_dir / "zap_passive_report.json"
        payload = stdout
        if report.is_file():
            payload = report.read_text(encoding="utf-8", errors="replace")
        try:
            obj = json.loads(payload) if payload.strip().startswith("{") else {}
        except json.JSONDecodeError:
            obj = {}
        for site in obj.get("site") or []:
            for a in site.get("alerts") or []:
                alerts.append(
                    {
                        "source": "zap_passive",
                        "alert": a.get("alert") or a.get("name"),
                        "risk": a.get("riskdesc") or a.get("risk"),
                        "confidence": a.get("confidence"),
                        "pluginId": a.get("pluginid") or a.get("pluginId"),
                        "url": a.get("url"),
                        "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
                    }
                )
        if not alerts and stdout:
            alerts.append(
                {
                    "source": "zap_passive",
                    "note": "no_structured_alerts_parsed",
                    "stdout_preview": stdout[:500],
                    "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
                }
            )
    elif tool_id == "nuclei_scan":
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = row.get("info") if isinstance(row.get("info"), dict) else {}
            alerts.append(
                {
                    "source": "nuclei",
                    "template_id": row.get("template-id") or row.get("templateID"),
                    "name": info.get("name") or row.get("info"),
                    "severity": info.get("severity") or row.get("severity"),
                    "matched_at": row.get("matched-at") or row.get("host"),
                    "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
                }
            )
    return alerts


def run_controlled_live_pilot(*, out_dir: Path | None = None) -> dict[str, Any]:
    out_dir = Path(out_dir or OUT_DEFAULT)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    obs_root = out_dir / "obs"

    gates = open_live_gates()
    os.environ["WEBSEC_ZAP_AF_PLAN"] = str(
        (out_dir / "zap_af_passive_pilot.yaml").resolve()
    )

    lab = verify_lab_reachable()
    if not lab.get("ok"):
        pack = {
            "ok": False,
            "stopped": True,
            "error": "lab_unreachable",
            "lab": lab,
            "gates": gates,
            "scanners_executed": False,
        }
        (out_dir / "PILOT_STOPPED.json").write_text(
            json.dumps(pack, indent=2), encoding="utf-8"
        )
        return pack

    cas = verify_cas_root(obs_root)
    if not cas.get("ok"):
        return {"ok": False, "stopped": True, "error": "cas_unavailable", "cas": cas}

    assessment = bind_assessment_record(
        objective="Phase 9.3 controlled LIVE pilot — lab 127.0.0.1:3000",
        operator_id="operator_phase93",
        obs_root=obs_root,
        target_url=LAB_TARGET,
        max_iterations=3,
    )
    auth_ctl = AuthorizationExecutionController.create(
        operator_id="operator_phase93",
        target_url=LAB_TARGET,
        approved_tool_ids=list(PILOT_LAB_PLAN),
        allow_real_scanner_execution=True,
        issuer="operator",
        budget=ExecutionBudget(
            max_iterations=3,
            max_tool_calls=3,
            per_tool_timeout_s=420.0,
            max_wall_seconds=1800.0,
        ),
    )
    agent_auth = _operator_authorization(session_id=auth_ctl.state.session_id)

    executor = ToolExecutionService(
        auth_ctl,
        assessment=assessment,
        require_prior_authorization=True,
    )
    executor.agent_authorization = agent_auth

    results: list[dict[str, Any]] = []
    all_alerts: list[dict[str, Any]] = []
    stopped_reason = None

    for step in PILOT_PROPOSALS:
        tool_id = step["tool_id"]
        arguments = dict(step["arguments"])

        # Pre-exec checks
        if auth_ctl.state.cancelled:
            stopped_reason = "cancelled"
            break
        lab_i = verify_lab_reachable()
        if not lab_i.get("ok"):
            stopped_reason = "lab_unreachable_mid_pilot"
            results.append({"tool_id": tool_id, "ok": False, "error": stopped_reason, "lab": lab_i})
            break
        cas_i = verify_cas_root(obs_root)
        if not cas_i.get("ok"):
            stopped_reason = "cas_unavailable_mid_pilot"
            results.append({"tool_id": tool_id, "ok": False, "error": stopped_reason})
            break

        v = validate_autonomous_proposal(tool_id=tool_id, arguments=arguments)
        if not v["ok"]:
            stopped_reason = "scope_or_schema_validation_failed"
            auth_ctl.state.emit(
                "tool.execution_failed",
                tool_id=tool_id,
                error=stopped_reason,
                reasons=v.get("reasons"),
            )
            results.append(
                {
                    "tool_id": tool_id,
                    "ok": False,
                    "error": stopped_reason,
                    "reasons": v.get("reasons"),
                    "arguments": arguments,
                }
            )
            break

        gate = auth_ctl.authorize_tool(
            tool_id, arguments=v["normalized_arguments"], dry_run=False
        )
        if not gate.get("allowed"):
            stopped_reason = "authorization_denied"
            results.append(
                {
                    "tool_id": tool_id,
                    "ok": False,
                    "error": stopped_reason,
                    "gate": gate,
                    "arguments": v["normalized_arguments"],
                }
            )
            break

        # Align timeout on gate
        gate = dict(gate)
        gate["timeout_s"] = float(step.get("timeout_s") or gate.get("timeout_s") or 120)

        row = executor.execute(
            tool_id,
            arguments=v["normalized_arguments"],
            dry_run=False,
            authorization_gate=gate,
            proposal_id=f"pilot_{tool_id}_{uuid4().hex[:8]}",
        )
        argv = _reconstruct_argv(tool_id, dict(row.get("registry_arguments") or {}))
        alerts = _extract_alerts(tool_id, str(row.get("stdout") or ""), raw_dir)
        for a in alerts:
            finding_id = f"find_{uuid4().hex[:12]}"
            a["finding_id"] = finding_id
            a["execution_id"] = row.get("execution_id")
            a["observation_id"] = row.get("observation_id")
            a["artifact_sha256"] = row.get("artifact_sha256")
            auth_ctl.state.emit(
                "finding.created",
                finding_id=finding_id,
                tool_id=tool_id,
                confirmation="SCANNER_REPORTED_NOT_CONFIRMED",
                alert=a.get("alert") or a.get("template_id") or a.get("type"),
                observation_id=row.get("observation_id"),
                artifact_sha256=row.get("artifact_sha256"),
            )
        all_alerts.extend(alerts)

        entry = {
            "tool_id": tool_id,
            "ok": bool(row.get("ok")),
            "status": row.get("status"),
            "error": row.get("error"),
            "arguments": row.get("arguments"),
            "registry_arguments": row.get("registry_arguments"),
            "mapping_reason": row.get("mapping_reason"),
            "argv": argv,
            "executable": (argv[0] if argv else None),
            "exit_code": row.get("exit_code"),
            "started_at": row.get("started_at"),
            "finished_at": row.get("finished_at"),
            "tool_version": row.get("tool_version"),
            "execution_id": row.get("execution_id"),
            "observation_id": row.get("observation_id"),
            "artifact_sha256": row.get("artifact_sha256"),
            "cas_persisted": bool(row.get("cas_persisted")),
            "evidence_persistence_failed": bool(row.get("evidence_persistence_failed")),
            "scanners_executed": bool(row.get("scanners_executed")),
            "is_simulation": bool(row.get("is_simulation")),
            "stdout_len": len(str(row.get("stdout") or "")),
            "stderr_len": len(str(row.get("stderr") or "")),
            "stdout_preview": str(row.get("stdout") or "")[:2000],
            "stderr_preview": str(row.get("stderr") or "")[:1000],
            "alerts_n": len(alerts),
            "alerts": alerts,
            "authorization_id": row.get("authorization_id"),
        }
        # Persist full stdout/stderr sidecars
        if row.get("execution_id"):
            (raw_dir / f"{tool_id}.{row['execution_id']}.stdout.txt").write_text(
                str(row.get("stdout") or ""), encoding="utf-8", errors="replace"
            )
            (raw_dir / f"{tool_id}.{row['execution_id']}.stderr.txt").write_text(
                str(row.get("stderr") or ""), encoding="utf-8", errors="replace"
            )
            (raw_dir / f"{tool_id}.{row['execution_id']}.meta.json").write_text(
                json.dumps(entry, indent=2, default=str), encoding="utf-8"
            )
        results.append(entry)

        if not row.get("ok"):
            # Stop immediately on auth/scope/CAS/execution failure
            if row.get("evidence_persistence_failed"):
                stopped_reason = "evidence_persistence_failed"
            else:
                stopped_reason = str(row.get("error") or row.get("status") or "execution_failed")
            break

    cc = build_event_stream(
        auth_events=auth_ctl.state.events,
        ooda={
            "multi_step": sum(1 for r in results if r.get("ok")) > 1,
            "executions": executor.executions,
            "completed_tools": [r["tool_id"] for r in results if r.get("ok")],
        },
        verification={
            "findings": [
                {
                    "finding_id": a.get("finding_id"),
                    "title": a.get("alert") or a.get("template_id") or a.get("type"),
                    "verification_status": "SCANNER_REPORTED",
                    "severity": a.get("severity") or a.get("risk") or "info",
                    "observation_reference": a.get("observation_id"),
                    "raw_evidence_reference": a.get("artifact_sha256"),
                }
                for a in all_alerts
            ],
            "human_review_queue": [
                {"finding_id": a.get("finding_id"), "reason": "human_confirmation_required"}
                for a in all_alerts
            ],
        },
        report={"schema_version": "websec_phase9_3_live_pilot_report_v1.0.0", "7_evidence": [
            {
                "execution_id": r.get("execution_id"),
                "artifact_sha256": r.get("artifact_sha256"),
                "observation_id": r.get("observation_id"),
                "tool_id": r.get("tool_id"),
            }
            for r in results
            if r.get("artifact_sha256")
        ]},
        assessment_activity=assessment.activity,
    )

    n_ok = sum(1 for r in results if r.get("ok"))
    pack = {
        "schema_version": "websec_phase9_3_controlled_live_pilot_v1.0.0",
        "created_at": utc_now(),
        "ok": n_ok == len(PILOT_PROPOSALS) and stopped_reason is None,
        "stopped_reason": stopped_reason,
        "target_scope": LAB_TARGET,
        "pilot_tools": list(PILOT_LAB_PLAN),
        "deferred_tools": ["lynis_audit", "prowler_scan", "nikto_scan"],
        "gates": gates,
        "lab_preflight": lab,
        "cas_preflight": cas,
        "authorization": {
            "authorization_id": agent_auth.authorization_id,
            "approval_ref": agent_auth.approval_ref,
            "issuer": agent_auth.issuer,
            "owner": agent_auth.owner,
            "allow_real_scanner_execution": agent_auth.allow_real_scanner_execution,
            "approved_tool_ids": list(agent_auth.approved_tool_ids),
            "approved_urls": list(agent_auth.approved_urls),
            "model_cannot_issue_authorization": True,
        },
        "session_id": auth_ctl.state.session_id,
        "assessment_id": assessment.assessment_id,
        "executions": results,
        "n_completed_ok": n_ok,
        "n_planned": len(PILOT_PROPOSALS),
        "scanner_alerts": all_alerts,
        "n_scanner_alerts": len(all_alerts),
        "cas_integrity": [
            {
                "tool_id": r.get("tool_id"),
                "execution_id": r.get("execution_id"),
                "observation_id": r.get("observation_id"),
                "artifact_sha256": r.get("artifact_sha256"),
                "cas_persisted": r.get("cas_persisted"),
                "evidence_persistence_failed": r.get("evidence_persistence_failed"),
            }
            for r in results
        ],
        "command_center_events": {
            "n_events": cc.get("n_events"),
            "n_backend_originated": cc.get("n_backend_originated"),
            "events_by_channel": cc.get("events_by_channel"),
        },
        "safety_compliance": {
            "exact_lab_target_only": True,
            "no_additional_ports": True,
            "no_external_targets": True,
            "lynis_prowler_disabled": True,
            "no_gpu_inference": True,
            "no_strategy_b": True,
            "no_exploits_or_intrusive": True,
            "human_confirmation_only": True,
            "alerts_not_labeled_confirmed": True,
        },
        "limitations": [
            "Scanner-reported alerts are not confirmed vulnerabilities.",
            "Human confirmation remains human-only.",
            "ZAP AF used limited spider only to seed the passive scanner (no activeScan).",
            "Nuclei restricted to http/misconfiguration templates with intrusive tags excluded.",
            "Not production-ready; single authorized lab pilot.",
            "No GPU inference; Model Chat infer gate untouched.",
        ],
        "honesty": {
            "live_scanners_executed": any(r.get("scanners_executed") for r in results),
            "gpu_inference": False,
            "production_ready": False,
            "independent_expert_gt": False,
        },
    }

    (out_dir / "PILOT_RESULT.json").write_text(
        json.dumps(pack, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "EXECUTIONS.json").write_text(
        json.dumps(results, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "CAS_INTEGRITY.json").write_text(
        json.dumps(pack["cas_integrity"], indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "SCANNER_ALERTS.json").write_text(
        json.dumps(all_alerts, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "CC_EVENT_STREAM.json").write_text(
        json.dumps(cc, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "AUTHORIZATION.json").write_text(
        json.dumps(pack["authorization"], indent=2, default=str), encoding="utf-8"
    )

    md = _pilot_markdown(pack)
    (out_dir / "LIVE_PILOT_REPORT.md").write_text(md, encoding="utf-8")
    (out_dir / "STATUS.md").write_text(
        f"# Phase 9.3 LIVE Pilot Status\n\n"
        f"ok={pack['ok']}\n"
        f"n_completed_ok={n_ok}/{len(PILOT_PROPOSALS)}\n"
        f"stopped_reason={stopped_reason}\n"
        f"scanners_executed={pack['honesty']['live_scanners_executed']}\n"
        f"gpu_inference=false\n"
        f"alerts_confirmed=false (human-only)\n",
        encoding="utf-8",
    )
    # Close LIVE gates after pilot session (do not leave env open)
    os.environ.pop("WEBSEC_MILESTONE_A_LIVE", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    pack["gates_closed_after_pilot"] = True
    return pack


def _pilot_markdown(pack: dict[str, Any]) -> str:
    lines = [
        "# Phase 9.3 — Controlled LIVE Pilot Report",
        "",
        f"**Result:** {'PASS' if pack.get('ok') else 'PARTIAL/FAIL'} "
        f"({pack.get('n_completed_ok')}/{pack.get('n_planned')} tools OK)",
        f"**Target:** `{pack.get('target_scope')}`",
        f"**Stopped reason:** `{pack.get('stopped_reason')}`",
        "",
        "## Safety",
        "",
        "- Exact lab target only; no external hosts/ports",
        "- Lynis/Prowler disabled",
        "- No GPU inference",
        "- Scanner alerts are **not** confirmed vulnerabilities",
        "",
        "## Executions",
        "",
    ]
    for r in pack.get("executions") or []:
        lines.extend(
            [
                f"### {r.get('tool_id')}",
                f"- status: `{r.get('status')}` ok={r.get('ok')}",
                f"- argv: `{r.get('argv')}`",
                f"- args: `{json.dumps(r.get('arguments'))}`",
                f"- registry_args: `{json.dumps(r.get('registry_arguments'))}`",
                f"- mapping: `{r.get('mapping_reason')}`",
                f"- exit_code: `{r.get('exit_code')}`",
                f"- version: `{r.get('tool_version')}`",
                f"- execution_id: `{r.get('execution_id')}`",
                f"- observation_id: `{r.get('observation_id')}`",
                f"- artifact_sha256: `{r.get('artifact_sha256')}`",
                f"- cas_persisted: `{r.get('cas_persisted')}`",
                f"- scanners_executed: `{r.get('scanners_executed')}`",
                f"- alerts: {r.get('alerts_n')}",
                "",
            ]
        )
    lines.extend(
        [
            "## Scanner-reported alerts (NOT confirmed)",
            "",
            f"Count: {pack.get('n_scanner_alerts')}",
            "",
            "## Limitations",
            "",
        ]
    )
    for lim in pack.get("limitations") or []:
        lines.append(f"- {lim}")
    return "\n".join(lines) + "\n"
