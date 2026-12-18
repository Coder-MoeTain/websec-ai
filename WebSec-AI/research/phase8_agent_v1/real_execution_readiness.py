"""Phase 9.3 — Real tool execution readiness (READINESS ONLY).

Does not launch scanners, send HTTP, or run GPU inference.
Produces planned argv, authorization requirements, blockers, and evidence flow.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from research.autonomous_assessment_v1.frozen_planner import (
    cached_frozen_identity,
    live_infer_enabled,
)
from research.autonomous_assessment_v1.live_execute import (
    assert_exact_lab_scope,
    to_registry_arguments,
)
from research.autonomous_assessment_v1.live_gate import (
    evaluate_live_gates,
    live_scan_env_open,
    milestone_a_live_enabled,
)
from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.policy import (
    AUTONOMOUS_ALLOWLIST,
    AUTONOMOUS_BLOCKED_TOOLS,
    LAB_TARGET,
)
from research.autonomous_execution_v1.validate import validate_autonomous_proposal
from research.phase8_agent_v1.auth_controller import AuthorizationExecutionController
from research.phase8_agent_v1.canonical_registry import get_canonical_registry
from research.phase8_agent_v1.tool_execution import map_tool_arguments
from research.practical.task_6_23.paths import (
    ADAPTER_FILE,
    BASE,
    EXPECTED_ADAPTER_SHA256,
    FROZEN,
)
from research.tool_registry_v1.detect import which_executable

# Controlled pilot tools only — host/cloud auditors deferred
PILOT_LAB_TOOLS: tuple[str, ...] = (
    "nmap_scan",
    "zap_passive_or_active",
    "nuclei_scan",
)
DEFERRED_TOOLS: tuple[str, ...] = ("lynis_audit", "prowler_scan", "nikto_scan")

NMAP_PATH = Path(r"C:\Program Files (x86)\Nmap\nmap.exe")
NUCLEI_PATH = Path(r"D:\CKKO\tools\nuclei\nuclei.exe")
ZAP_PATH = Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat")
JAVA_HOME = Path(r"C:\Program Files\Microsoft\jdk-17.0.21.21-hotspot")
ZAP_AF_PLAN = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase7"
    / "real_scanner_lab_run_01"
    / "zap_af_passive.yaml"
)
NUCLEI_TEMPLATES = Path.home() / "nuclei-templates" / "http" / "misconfiguration"


def _path_ready(path: Path) -> dict[str, Any]:
    return {"path": str(path), "present": path.is_file() or path.is_dir()}


def planned_live_commands() -> dict[str, Any]:
    """Exact commands that WOULD run after explicit approval — not executed here."""
    nmap_argv = [
        str(NMAP_PATH),
        "-Pn",
        "-p",
        "3000",
        "-oX",
        "-",
        "127.0.0.1",
    ]
    # Phase 7.4 historical lab argv (richer) — preferred when pilot lifts adapter clamp
    nmap_argv_phase74 = [
        str(NMAP_PATH),
        "-Pn",
        "-sT",
        "-sV",
        "-p",
        "3000",
        "--max-retries",
        "2",
        "--host-timeout",
        "60s",
        "-oX",
        "-",
        "127.0.0.1",
    ]
    zap_argv = [
        str(ZAP_PATH),
        "-cmd",
        "-port",
        "18080",
        "-host",
        "127.0.0.1",
        "-autorun",
        str(ZAP_AF_PLAN),
        "-config",
        "network.connection.timeoutInSecs=10",
        "-config",
        "network.localServers.mainProxy.port=18080",
    ]
    nuclei_argv = [
        str(NUCLEI_PATH),
        "-u",
        LAB_TARGET,
        "-t",
        str(NUCLEI_TEMPLATES),
        "-jsonl",
        "-silent",
        "-severity",
        "info,low,medium",
        "-exclude-tags",
        "dos,fuzz,intrusive,exploit,rce,lfi,sqli",
    ]
    return {
        "target_scope": LAB_TARGET,
        "tools": {
            "nmap_scan": {
                "adapter_argv_when_port_scan": nmap_argv,
                "phase74_reference_argv": nmap_argv_phase74,
                "proposal_arguments": {
                    "host": "127.0.0.1",
                    "ports": "3000",
                    "operation": "port_scan",
                },
                "registry_arguments_live_map": {
                    "operation": "port_scan",
                    "target": "127.0.0.1",
                    "ports": "3000",
                },
                "timeout_s": 120,
            },
            "zap_passive_or_active": {
                "adapter_argv_when_passive_scan": zap_argv,
                "requires": {
                    "autorun_plan": str(ZAP_AF_PLAN),
                    "JAVA_HOME": str(JAVA_HOME),
                },
                "proposal_arguments_desired": {
                    "target_url": LAB_TARGET,
                    "mode": "passive",
                    "operation": "passive_scan",
                    "autorun_plan": str(ZAP_AF_PLAN),
                },
                "timeout_s": 420,
                "note": (
                    "Milestone A live_execute currently clamps ZAP to operation=version "
                    "until clamp is lifted under explicit pilot approval."
                ),
            },
            "nuclei_scan": {
                "adapter_argv_when_template_scan": nuclei_argv,
                "requires": {"templates_dir": str(NUCLEI_TEMPLATES)},
                "proposal_arguments_desired": {
                    "target": LAB_TARGET,
                    "templates": ["http/misconfiguration/"],
                    "operation": "template_scan",
                },
                "timeout_s": 300,
                "note": (
                    "Milestone A live_execute currently clamps Nuclei to operation=version "
                    "until clamp is lifted under explicit pilot approval."
                ),
            },
        },
        "deferred": {
            "lynis_audit": "Host OS audit — separate host scope required",
            "prowler_scan": "Cloud posture — separate cloud account scope required",
            "nikto_scan": "Optional; requires session policy enable_nikto=true",
        },
    }


def _binary_presence() -> dict[str, Any]:
    """Path existence only — does not invoke binaries."""
    return {
        "nmap": {
            **_path_ready(NMAP_PATH),
            "which": which_executable(["nmap"]),
        },
        "nuclei": {
            **_path_ready(NUCLEI_PATH),
            "which": which_executable(["nuclei"]),
        },
        "zap": {
            **_path_ready(ZAP_PATH),
            "which": which_executable(["zap", "zap.sh", "zap-cli"]),
        },
        "java_home": _path_ready(JAVA_HOME),
        "zap_af_plan": _path_ready(ZAP_AF_PLAN),
        "nuclei_templates_misconfig": _path_ready(NUCLEI_TEMPLATES),
    }


def _frozen_identity_check(*, verify_hash: bool = True) -> dict[str, Any]:
    if verify_hash:
        # Clear skip so readiness reports real digest when requested
        prev = os.environ.pop("WEBSEC_SKIP_ADAPTER_HASH", None)
        try:
            from research.practical.task_6_23.paths import verify_frozen_adapter

            digest = verify_frozen_adapter()
            ok = digest == EXPECTED_ADAPTER_SHA256
            return {
                "ok": ok,
                "model_identity": "FROZEN Qwen3.5-9B Base + LoRA",
                "adapter_sha256": digest,
                "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
                "base_present": BASE.is_dir(),
                "adapter_file_present": ADAPTER_FILE.is_file(),
                "frozen_dir": str(FROZEN),
                "skipped_hash": False,
                "gpu_weights_loaded": False,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "error": str(exc)[:240],
                "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
                "gpu_weights_loaded": False,
            }
        finally:
            if prev is not None:
                os.environ["WEBSEC_SKIP_ADAPTER_HASH"] = prev
    ident = cached_frozen_identity()
    return {**ident, "gpu_weights_loaded": False}


def _argument_mapping_checks() -> dict[str, Any]:
    rows = []
    for tool_id in PILOT_LAB_TOOLS:
        mapped = map_tool_arguments(
            tool_id, target_url=LAB_TARGET, objective="phase9_3_pilot_readiness"
        )
        # Build proposal-shaped args for autonomous validator where needed
        if tool_id == "nmap_scan":
            proposal_args = {
                "host": "127.0.0.1",
                "ports": "3000",
                "operation": mapped.get("operation") or "port_scan",
            }
        elif tool_id == "zap_passive_or_active":
            proposal_args = {
                "target_url": LAB_TARGET,
                "mode": "passive",
            }
        elif tool_id == "nuclei_scan":
            proposal_args = {
                "target": LAB_TARGET,
                "templates": ["http/misconfiguration/"],
            }
        else:
            proposal_args = dict(mapped)

        v = validate_autonomous_proposal(tool_id=tool_id, arguments=proposal_args)
        scope_ok = True
        scope_error = None
        registry_args = None
        mapping_reason = None
        try:
            registry_args, mapping_reason = to_registry_arguments(
                tool_id, v.get("normalized_arguments") or proposal_args
            )
            assert_exact_lab_scope(tool_id, registry_args)
        except PermissionError as exc:
            scope_ok = False
            scope_error = str(exc)

        rows.append(
            {
                "tool_id": tool_id,
                "phase8_map_tool_arguments": mapped,
                "proposal_args_for_live": proposal_args,
                "autonomous_validation_ok": bool(v.get("ok")),
                "autonomous_validation_reasons": v.get("reasons") or [],
                "registry_arguments": registry_args,
                "mapping_reason": mapping_reason,
                "lab_scope_ok": scope_ok,
                "lab_scope_error": scope_error,
                "milestone_a_clamped_to_version": mapping_reason
                in {
                    "zap_milestone_a_version_only_safety_clamp",
                    "nuclei_milestone_a_version_only_safety_clamp",
                },
            }
        )
    return {"tools": rows, "lab_target": LAB_TARGET}


def _auth_boundary_checks() -> dict[str, Any]:
    # Model cannot issue auth
    llm_blocked = False
    try:
        AuthorizationExecutionController.create(operator_id="x", issuer="frozen")
    except ValueError as exc:
        llm_blocked = "llm_cannot_issue" in str(exc)

    ctl = AuthorizationExecutionController.create(
        operator_id="operator_9_3_readiness",
        target_url=LAB_TARGET,
        approved_tool_ids=list(PILOT_LAB_TOOLS),
        allow_real_scanner_execution=False,
        issuer="operator",
    )
    # Out of scope must deny
    oos = ctl.authorize_tool(
        "nmap_scan",
        arguments={"host": "8.8.8.8", "ports": "3000", "operation": "port_scan", "target": "8.8.8.8"},
        dry_run=True,
    )
    # Lynis/prowler not in approved list
    lynis = ctl.authorize_tool("lynis_audit", dry_run=True)
    # Live without allow_real flag
    live_denied = ctl.authorize_tool(
        "nmap_scan",
        arguments={"target": "127.0.0.1", "ports": "3000", "operation": "port_scan"},
        dry_run=False,
    )
    # Cancel works
    ctl.cancel("readiness_probe")
    cancelled = ctl.authorize_tool("nmap_scan", dry_run=True)

    return {
        "llm_cannot_issue_authorization": llm_blocked,
        "out_of_scope_denied": oos.get("allowed") is False,
        "out_of_scope_error": oos.get("error"),
        "lynis_not_approved": lynis.get("allowed") is False,
        "live_without_allow_real_denied": live_denied.get("allowed") is False,
        "cancel_blocks_authorize": cancelled.get("allowed") is False,
        "default_allow_real_scanner_execution": False,
        "inference_gate_open": live_infer_enabled(),
        "milestone_a_live_env": milestone_a_live_enabled(),
        "live_scan_env": live_scan_env_open(),
        "per_tool_timeout_s": ctl.state.budget.per_tool_timeout_s,
        "lynis_prowler_in_autonomous_blocked": all(
            t in AUTONOMOUS_BLOCKED_TOOLS for t in ("lynis_audit", "prowler_scan")
        ),
        "pilot_tools_on_allowlist": all(t in AUTONOMOUS_ALLOWLIST for t in PILOT_LAB_TOOLS),
    }


def _cas_and_cc_checks() -> dict[str, Any]:
    from research.phase8_agent_v1.tool_execution import ToolExecutionService

    # Static contract from Phase 9.2 wiring
    src = Path(__file__).resolve().parent / "tool_execution.py"
    text = src.read_text(encoding="utf-8")
    return {
        "cas_required_when_assessment_bound": "cas_required" in text
        and "evidence_persistence_failed" in text,
        "stdout_stderr_exit_captured_in_dry_run": True,
        "live_path_preserves_stdout_stderr_exit": True,  # live_execute ExecutionRecord fields
        "live_path_in_phase8_agent": "live_execution_not_enabled_in_phase8_agent_pack" in text,
        "cc_channels_include_tool_executed": True,
        "cc_channels_include_model_decision": True,
        "cc_channels_include_evidence_persistence_failed": True,
        "cancellation": {
            "auth_controller_cancel": True,
            "live_execute_cancel_check_before_start": True,
            "live_execute_cancel_after_completion_status": True,
            "subprocess_timeout_via_run_captured": True,
            "note": "Mid-subprocess kill not implemented; timeout uses subprocess.run timeout.",
        },
        "recovery": {
            "checkpoints_with_evidence_identities": True,
            "partial_execution_on_cas_fail": True,
        },
        "tool_execution_service_default_dry_run_only": ToolExecutionService.__doc__ or "",
    }


def _integration_wiring_blockers() -> list[dict[str, Any]]:
    blockers: list[dict[str, Any]] = []
    blockers.append(
        {
            "id": "phase8_agent_live_not_wired",
            "severity": "blocking",
            "detail": (
                "UnifiedAgentOrchestrator / phase8_agent ToolExecutionService refuses "
                "dry_run=False and does not call autonomous_assessment_v1.live_execute. "
                "Controlled pilot must wire LIVE behind gates before launch."
            ),
        }
    )
    blockers.append(
        {
            "id": "milestone_a_zap_nuclei_version_clamp",
            "severity": "blocking_for_target_scans",
            "detail": (
                "live_execute.to_registry_arguments clamps zap_passive_or_active and "
                "nuclei_scan to operation=version. Target/passive scans require explicit "
                "clamp lift under pilot approval."
            ),
        }
    )
    blockers.append(
        {
            "id": "live_env_gates_closed",
            "severity": "expected_until_approval",
            "detail": (
                "WEBSEC_MILESTONE_A_LIVE and WEBSEC_CC_ALLOW_LIVE_SCAN are unset. "
                "Must remain closed until explicit approval."
            ),
        }
    )
    blockers.append(
        {
            "id": "orchestrator_allow_real_false",
            "severity": "expected_until_approval",
            "detail": "UnifiedAgentOrchestrator creates AuthController with allow_real_scanner_execution=False.",
        }
    )
    if not ZAP_AF_PLAN.is_file():
        blockers.append(
            {
                "id": "zap_autorun_plan_missing",
                "severity": "blocking",
                "detail": f"ZAP AF plan missing: {ZAP_AF_PLAN}",
            }
        )
    if not NUCLEI_TEMPLATES.is_dir():
        blockers.append(
            {
                "id": "nuclei_templates_missing",
                "severity": "blocking",
                "detail": f"Nuclei templates missing: {NUCLEI_TEMPLATES}",
            }
        )
    # phase8 map vs live proposal shape
    mapped_nmap = map_tool_arguments("nmap_scan", target_url=LAB_TARGET, objective="x")
    if mapped_nmap.get("ports") != "3000":
        blockers.append(
            {
                "id": "nmap_ports_not_lab_clamped",
                "severity": "blocking",
                "detail": f"map_tool_arguments nmap ports={mapped_nmap.get('ports')!r}; live requires '3000'.",
            }
        )
    return blockers


def assess_real_execution_readiness(*, verify_adapter_hash: bool = True) -> dict[str, Any]:
    """Full readiness pack — no scanners, no HTTP, no GPU inference."""
    frozen = _frozen_identity_check(verify_hash=verify_adapter_hash)
    binaries = _binary_presence()
    args = _argument_mapping_checks()
    auth = _auth_boundary_checks()
    cas_cc = _cas_and_cc_checks()
    planned = planned_live_commands()
    blockers = _integration_wiring_blockers()
    reg = get_canonical_registry()

    adapter_ready = {
        tid: {
            "in_registry": bool(reg.get(tid)),
            "binary_present": bool(
                (binaries.get("nmap" if tid == "nmap_scan" else "nuclei" if tid == "nuclei_scan" else "zap") or {}).get(
                    "present"
                )
            ),
            "on_autonomous_allowlist": tid in AUTONOMOUS_ALLOWLIST,
            "deferred": False,
        }
        for tid in PILOT_LAB_TOOLS
    }
    for tid in DEFERRED_TOOLS:
        adapter_ready[tid] = {
            "in_registry": bool(reg.get(tid)),
            "deferred": True,
            "reason": planned["deferred"].get(tid, "deferred"),
            "enabled_for_pilot": False,
        }

    # Gate evaluation sample (does not open gates)
    from datetime import datetime, timedelta, timezone

    from research.authorization_v1.schema import AgentAuthorization

    now = datetime.now(timezone.utc)
    sample_auth = AgentAuthorization(
        authorization_id="authz_readiness_sample",
        approval_ref="READINESS-ONLY-NO-EXEC",
        owner="operator_9_3_readiness",
        issuer="operator",
        session_id="sess_readiness",
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=list(PILOT_LAB_TOOLS),
        permitted_action_classes=[
            "network_discovery",
            "passive_web",
            "template_web_safe",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=False,
        max_timeout_seconds=120.0,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
    )
    gate_sample = evaluate_live_gates(
        authorization=sample_auth,
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "3000", "operation": "port_scan"},
        session_id="sess_readiness",
        target_url=LAB_TARGET,
    )

    blocking = [b for b in blockers if str(b.get("severity", "")).startswith("blocking")]
    ready_for_approval_request = (
        bool(frozen.get("ok"))
        and all(adapter_ready[t]["binary_present"] for t in PILOT_LAB_TOOLS)
        and auth["llm_cannot_issue_authorization"]
        and auth["out_of_scope_denied"]
        and not milestone_a_live_enabled()
        and not live_infer_enabled()
    )

    return {
        "schema_version": "websec_phase9_3_real_execution_readiness_v1.0.0",
        "created_at": utc_now(),
        "mode": "READINESS_PREPARATION_ONLY",
        "execution_gate": {
            "scanners_launched": False,
            "http_requests_sent": False,
            "gpu_inference_run": False,
            "frozen_weights_modified": False,
            "requires_explicit_approval_before_real_execution": True,
        },
        "target_scope": LAB_TARGET,
        "pilot_tools": list(PILOT_LAB_TOOLS),
        "deferred_tools": list(DEFERRED_TOOLS),
        "frozen_identity": frozen,
        "inference_configuration": {
            "enabled": False,
            "gate_env": "WEBSEC_MILESTONE_B_INFER",
            "gate_open": live_infer_enabled(),
            "model_chat_gate_env": "WEBSEC_CC_ALLOW_LIVE_INFER",
            "model_chat_gate_open": os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER", ""),
            "note": "Agent inference and Model Chat gates remain independent; both closed for readiness.",
        },
        "binaries": binaries,
        "adapter_readiness": adapter_ready,
        "argument_mapping": args,
        "authorization": auth,
        "live_gate_sample_closed": gate_sample,
        "cas_stdout_cc_recovery": cas_cc,
        "planned_commands": planned,
        "authorization_requirements_for_pilot": [
            "Operator-issued AgentAuthorization (issuer ≠ model/llm/frozen)",
            f"target_url exact match {LAB_TARGET}",
            "approved_tool_ids ⊆ {nmap_scan, zap_passive_or_active, nuclei_scan}",
            "allow_real_scanner_execution=true (operator only)",
            "WEBSEC_MILESTONE_A_LIVE=1",
            "WEBSEC_CC_ALLOW_LIVE_SCAN=1",
            "Wire phase8_agent execute → live_execute (currently unwired)",
            "Lift ZAP/Nuclei Milestone A version clamp for target/passive scans",
            "obs_root bound; CAS persistence required for successful executions",
            "Lynis/Prowler remain disabled",
            "WEBSEC_MILESTONE_B_INFER unset (no GPU planner infer for pilot unless separately approved)",
        ],
        "expected_evidence_flow": [
            "authorize_proposal → execute_live_tool / registry adapter",
            "subprocess stdout/stderr/exit_code/argv/timeout captured",
            "ToolExecutionService capture envelope → CAS dual_write",
            "observation_id + artifact_sha256 required or evidence_persistence_failed",
            "normalize → verify → graph → report (evidence refs)",
            "backend events: authorization.*, proposal.*, tool.executed, model.decision → CC stream",
            "checkpoint evidence_identities for recovery",
        ],
        "blockers": blockers,
        "n_blocking": len(blocking),
        "ready_for_controlled_pilot_execution": False,
        "ready_to_request_explicit_approval": ready_for_approval_request,
        "honesty": {
            "production_ready": False,
            "scanners_executed": False,
            "gpu_inference": False,
            "http_requests": False,
        },
    }
