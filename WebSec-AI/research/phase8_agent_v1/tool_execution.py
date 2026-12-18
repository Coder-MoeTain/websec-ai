"""Phase 8.23 — Complete Tool Execution Integration (offline/DRY_RUN default).

Captures stdout/stderr/exit, timeout, cancellation hooks, observation/CAS hooks.
LIVE real scanners only when AuthController allows + env gates (not opened here).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import uuid4

# AssessmentRecord typed loosely to avoid circular imports at module load

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.auth_controller import AuthorizationExecutionController
from research.phase8_agent_v1.canonical_registry import ASSESSMENT_TOOL_IDS, get_canonical_registry


def map_tool_arguments(tool_id: str, *, target_url: str, objective: str = "") -> dict[str, Any]:
    """Deterministic argument mapping for assessment tools."""
    base = target_url.rstrip("/")
    host = base.replace("http://", "").replace("https://", "").split("/")[0]
    # Lab scope: nmap ports must be exactly "3000" for live_execute assert_exact_lab_scope.
    lab_host = host.split(":")[0]
    if lab_host in {"127.0.0.1", "localhost"}:
        lab_host = "127.0.0.1"
    mapping = {
        "echo_probe": {"operation": "echo", "message": f"probe:{objective[:80]}"},
        "nmap_scan": {
            # LIVE validate_autonomous_proposal allows only host/ports/operation
            "operation": "port_scan",
            "host": lab_host,
            "ports": "3000",
        },
        # LIVE allowlists: zap={target_url,mode}, nuclei={target,templates}, nikto={target}
        "zap_passive_or_active": {"target_url": base, "mode": "passive"},
        # LIVE to_registry_arguments requires http/misconfiguration/ prefix for real scan
        "nuclei_scan": {
            "target": base,
            "templates": ["http/misconfiguration/"],
        },
        "nikto_scan": {"target": base},
        "lynis_audit": {"operation": "audit_system"},
        "prowler_scan": {"operation": "cis_scan", "provider": "aws", "account_ref": "lab"},
    }
    return dict(mapping.get(tool_id, {"operation": "detect"}))


def _simulate_tool_output(tool_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """DRY_RUN simulated stdout — labeled simulation, never silent LIVE."""
    payload = {
        "schema_version": "websec_phase8_23_simulated_output_v1.0.0",
        "tool_id": tool_id,
        "arguments": arguments,
        "is_simulation": True,
        "findings_hint": [],
    }
    if tool_id == "nmap_scan":
        payload["findings_hint"] = [
            {"type": "open_port", "port": 3000, "service": "http"},
            {"type": "open_port", "port": 80, "service": "http"},
        ]
        stdout = "Nmap simulated: 127.0.0.1 ports 80,3000 open (DRY_RUN)\n"
    elif tool_id in {"zap_passive_or_active", "nuclei_scan", "nikto_scan"}:
        payload["findings_hint"] = [
            {
                "type": "web_alert",
                "name": "Missing Security Header",
                "severity": "low",
                "url": arguments.get("target_url"),
            }
        ]
        stdout = f"{tool_id} simulated passive/web alert (DRY_RUN)\n"
    elif tool_id == "lynis_audit":
        payload["findings_hint"] = [{"type": "host_suggestion", "id": "AUTH-9262", "severity": "info"}]
        stdout = "Lynis simulated audit suggestion (DRY_RUN)\n"
    elif tool_id == "prowler_scan":
        payload["findings_hint"] = [{"type": "cloud_check", "id": "extra703", "severity": "info"}]
        stdout = "Prowler simulated check (DRY_RUN)\n"
    else:
        stdout = f"echo_probe: {arguments.get('message', '')}\n"
    raw = json.dumps(payload, indent=2).encode("utf-8")
    return {
        "stdout": stdout,
        "stderr": "",
        "exit_code": 0,
        "payload": payload,
        "raw_bytes": raw,
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
    }


class ToolExecutionService:
    """Execute approved tools under auth controller; default DRY_RUN simulation."""

    def __init__(
        self,
        auth: AuthorizationExecutionController,
        *,
        assessment: Any | None = None,
        require_prior_authorization: bool = False,
    ):
        self.auth = auth
        self.registry = get_canonical_registry()
        self.executions: list[dict[str, Any]] = []
        self.assessment = assessment
        # When True, caller must pass authorization_gate from AuthController
        self.require_prior_authorization = require_prior_authorization

    def execute(
        self,
        tool_id: str,
        *,
        arguments: dict[str, Any] | None = None,
        dry_run: bool = True,
        cancel_requested: bool = False,
        authorization_gate: dict[str, Any] | None = None,
        proposal_id: str | None = None,
    ) -> dict[str, Any]:
        if cancel_requested or self.auth.state.cancelled:
            return {"ok": False, "error": "cancelled", "tool_id": tool_id}

        args = arguments or map_tool_arguments(
            tool_id, target_url=self.auth.state.target_url, objective=""
        )
        # Execution boundary: authorization must allow this tool/args
        if authorization_gate is not None:
            gate = authorization_gate
            if not gate.get("allowed"):
                return {"ok": False, "error": gate.get("error") or "not_authorized", "gate": gate, "tool_id": tool_id}
        elif self.require_prior_authorization:
            return {
                "ok": False,
                "error": "authorization_gate_required_before_execution",
                "tool_id": tool_id,
            }
        else:
            gate = self.auth.authorize_tool(tool_id, arguments=args, dry_run=dry_run)
            if not gate.get("allowed"):
                return {"ok": False, "error": gate.get("error"), "gate": gate, "tool_id": tool_id}

        if not dry_run:
            return self._execute_live(
                tool_id,
                args=args,
                gate=gate,
                proposal_id=proposal_id,
            )

        sim = _simulate_tool_output(tool_id, args)
        execution_id = f"exec_{uuid4().hex[:16]}"
        observation_id = f"obs_{uuid4().hex[:16]}"
        self.auth.record_tool_call()
        row = {
            "schema_version": "websec_phase8_23_execution_v1.0.0",
            "ok": True,
            "tool_ran_ok": True,
            "execution_id": execution_id,
            "observation_id": observation_id,
            "tool_id": tool_id,
            "arguments": args,
            "stdout": sim["stdout"],
            "stderr": sim["stderr"],
            "exit_code": sim["exit_code"],
            "artifact_sha256": sim["artifact_sha256"],
            "is_simulation": True,
            "scanners_executed": False,
            "authorization_id": gate.get("authorization_id"),
            "authorization_enforced": True,
            "proposal_id": proposal_id,
            "timeout_s": gate.get("timeout_s"),
            "started_at": utc_now(),
            "finished_at": utc_now(),
            "status": "DRY_RUN_SIMULATED",
            "findings_hint": sim["payload"].get("findings_hint") or [],
            "raw_payload": sim["payload"],
            "cas_persisted": False,
            "evidence_persistence_failed": False,
            "partial_execution": False,
            "recovery": None,
        }
        # Persist to Observation/CAS when assessment+obs_root wired (Phase 9.1/9.2)
        cas_required = self.assessment is not None and getattr(
            self.assessment, "obs_root", None
        )
        if cas_required:
            from research.phase8_agent_v1.integration_wiring import persist_execution_to_cas

            cas_result = persist_execution_to_cas(self.assessment, row)
            if not cas_result.get("persisted"):
                # Successful tool run without verified CAS is not fully completed
                row["evidence_persistence_failed"] = True
                row["partial_execution"] = True
                row["ok"] = False
                row["status"] = "EVIDENCE_PERSISTENCE_FAILED"
                row["error"] = "evidence_persistence_failed"
                row["recovery"] = {
                    "execution_id": execution_id,
                    "tool_id": tool_id,
                    "proposal_id": proposal_id,
                    "authorization_id": gate.get("authorization_id"),
                    "observation_id": row.get("observation_id"),
                    "local_content_sha256": row.get("local_content_sha256")
                    or sim.get("artifact_sha256"),
                    "cas_receipt": row.get("cas_receipt"),
                    "cas_error": (cas_result.get("receipt") or {}).get("errors")
                    or cas_result.get("error"),
                    "action": "retry_cas_dual_write_or_resume_from_partial",
                    "stdout_preserved": True,
                    "stderr_preserved": True,
                }
                self.auth.state.emit(
                    "tool.evidence_persistence_failed",
                    execution_id=execution_id,
                    tool_id=tool_id,
                    proposal_id=proposal_id,
                    recovery=row["recovery"],
                )

        self.executions.append(row)
        self.auth.state.emit(
            "tool.executed",
            execution_id=execution_id,
            tool_id=tool_id,
            proposal_id=proposal_id,
            is_simulation=True,
            artifact_sha256=row.get("artifact_sha256"),
            observation_id=row.get("observation_id"),
            cas_persisted=bool(row.get("cas_persisted")),
            evidence_persistence_failed=bool(row.get("evidence_persistence_failed")),
            authorization_id=gate.get("authorization_id"),
            fully_completed=bool(row.get("ok")) and not row.get("evidence_persistence_failed"),
        )
        return row

    def _execute_live(
        self,
        tool_id: str,
        *,
        args: dict[str, Any],
        gate: dict[str, Any],
        proposal_id: str | None,
    ) -> dict[str, Any]:
        """Authorized LIVE path via autonomous_assessment_v1.live_execute.

        Requires Milestone A + LIVE_SCAN env gates, operator allow_real flag,
        and a bound AgentAuthorization on the assessment (or agent_authorization).
        """
        from research.autonomous_assessment_v1.live_gate import (
            evaluate_live_gates,
            live_scan_env_open,
            milestone_a_live_enabled,
        )
        from research.autonomous_assessment_v1.live_execute import (
            execute_live_tool,
            to_registry_arguments,
        )
        from research.autonomous_execution_v1.validate import validate_autonomous_proposal
        from research.autonomous_execution_v1.policy import AUTONOMOUS_BLOCKED_TOOLS, LAB_TARGET

        if tool_id in AUTONOMOUS_BLOCKED_TOOLS or tool_id in {
            "lynis_audit",
            "prowler_scan",
        }:
            return {
                "ok": False,
                "error": "tool_disabled_for_live_pilot",
                "tool_id": tool_id,
                "gate": gate,
            }
        if not self.auth.state.allow_real_scanner_execution:
            return {
                "ok": False,
                "error": "real_scanner_execution_not_allowed",
                "tool_id": tool_id,
                "gate": gate,
            }
        if not milestone_a_live_enabled() or not live_scan_env_open():
            return {
                "ok": False,
                "error": "live_env_gates_closed",
                "tool_id": tool_id,
                "hint": "Requires WEBSEC_MILESTONE_A_LIVE=1 and WEBSEC_CC_ALLOW_LIVE_SCAN=1",
                "gate": gate,
            }
        if self.auth.state.target_url.rstrip("/") != LAB_TARGET.rstrip("/"):
            return {
                "ok": False,
                "error": "target_out_of_scope",
                "tool_id": tool_id,
                "target_url": self.auth.state.target_url,
            }

        agent_auth = getattr(self, "agent_authorization", None)
        if agent_auth is None and self.assessment is not None:
            agent_auth = getattr(self.assessment, "authorization", None)
        if agent_auth is None:
            return {
                "ok": False,
                "error": "agent_authorization_required_for_live",
                "tool_id": tool_id,
            }

        # Revalidate typed proposal immediately before subprocess
        pre = validate_autonomous_proposal(tool_id=tool_id, arguments=args)
        if not pre["ok"]:
            self.auth.state.emit(
                "tool.execution_failed",
                tool_id=tool_id,
                proposal_id=proposal_id,
                error="pre_live_validation_failed",
                reasons=pre.get("reasons"),
            )
            return {
                "ok": False,
                "error": "pre_live_validation_failed",
                "reasons": pre.get("reasons"),
                "tool_id": tool_id,
                "gate": gate,
            }

        # Gate check uses mapped registry argv (includes required operation) —
        # proposal schema may omit operation for zap/nuclei allowlist shape.
        try:
            registry_args_preview, mapping_preview = to_registry_arguments(
                tool_id, pre["normalized_arguments"]
            )
        except PermissionError as exc:
            self.auth.state.emit(
                "tool.execution_failed",
                tool_id=tool_id,
                proposal_id=proposal_id,
                error="live_argument_mapping_blocked",
                reasons=[str(exc)],
            )
            return {
                "ok": False,
                "error": "live_argument_mapping_blocked",
                "reasons": [str(exc)],
                "tool_id": tool_id,
                "gate": gate,
            }

        gates = evaluate_live_gates(
            authorization=agent_auth,
            tool_id=tool_id,
            arguments=registry_args_preview,
            session_id=agent_auth.session_id,
            target_url=self.auth.state.target_url,
        )
        if not gates.get("subprocess_allowed"):
            self.auth.state.emit(
                "tool.execution_failed",
                tool_id=tool_id,
                proposal_id=proposal_id,
                error="live_gates_blocked",
                reasons=gates.get("reasons"),
                mapping_reason=mapping_preview,
            )
            return {
                "ok": False,
                "error": "live_gates_blocked",
                "reasons": gates.get("reasons"),
                "mapping_reason": mapping_preview,
                "registry_arguments": registry_args_preview,
                "tool_id": tool_id,
                "gate": gate,
            }

        assessment_id = getattr(self.assessment, "assessment_id", None) or self.auth.state.session_id
        obs_root = getattr(self.assessment, "obs_root", None) if self.assessment else None
        if not obs_root:
            return {
                "ok": False,
                "error": "obs_root_required_for_live_cas",
                "tool_id": tool_id,
            }

        self.auth.state.emit(
            "tool.execution_started",
            tool_id=tool_id,
            proposal_id=proposal_id,
            authorization_id=gate.get("authorization_id"),
            arguments=pre["normalized_arguments"],
            target_url=LAB_TARGET,
            is_simulation=False,
        )
        self.auth.record_tool_call()
        timeout = float(gate.get("timeout_s") or self.auth.state.budget.per_tool_timeout_s)
        if tool_id == "zap_passive_or_active":
            timeout = max(timeout, 420.0)
        elif tool_id == "nuclei_scan":
            timeout = max(timeout, 300.0)

        execution = execute_live_tool(
            tool_id=tool_id,
            arguments=pre["normalized_arguments"],
            fingerprint=str(pre.get("fingerprint") or ""),
            authorization=agent_auth,
            assessment_id=str(assessment_id),
            proposal={"proposal_id": proposal_id} if proposal_id else None,
            rationale="phase9_3_controlled_live_pilot",
            obs_root=obs_root,
            timeout_seconds=timeout,
            cancel_check=lambda: self.auth.state.cancelled,
        )

        tool_ran_ok = execution.status in {"COMPLETED", "CANCELLED_AFTER_COMPLETION"}
        cas_persisted = bool(execution.artifact_sha256) and bool(execution.observation_id)
        # live_execute already dual-writes via registry capture when obs_root set
        if tool_ran_ok and not cas_persisted:
            row_status = "EVIDENCE_PERSISTENCE_FAILED"
            ok = False
            error = "evidence_persistence_failed"
            self.auth.state.emit(
                "tool.evidence_persistence_failed",
                execution_id=execution.execution_id,
                tool_id=tool_id,
                proposal_id=proposal_id,
            )
        elif execution.status in {"BLOCKED", "FAILED", "TIMEOUT", "TOOL_NOT_INSTALLED", "CANCELLED"}:
            row_status = execution.status
            ok = False
            error = execution.error
            self.auth.state.emit(
                "tool.execution_failed",
                execution_id=execution.execution_id,
                tool_id=tool_id,
                proposal_id=proposal_id,
                status=execution.status,
                error=execution.error,
            )
        else:
            row_status = execution.status
            ok = tool_ran_ok and cas_persisted
            error = execution.error
            if cas_persisted:
                self.auth.state.emit(
                    "observation.captured",
                    execution_id=execution.execution_id,
                    observation_id=execution.observation_id,
                    artifact_sha256=execution.artifact_sha256,
                    tool_id=tool_id,
                )

        row = {
            "schema_version": "websec_phase9_3_live_execution_v1.0.0",
            "ok": ok,
            "tool_ran_ok": tool_ran_ok,
            "execution_id": execution.execution_id,
            "observation_id": execution.observation_id,
            "tool_id": tool_id,
            "arguments": dict(execution.arguments),
            "registry_arguments": dict(execution.registry_arguments or {}),
            "mapping_reason": execution.mapping_reason,
            "stdout": execution.stdout or "",
            "stderr": execution.stderr or "",
            "exit_code": execution.exit_code,
            "artifact_sha256": execution.artifact_sha256,
            "artifact_ref": getattr(execution, "artifact_ref", None),
            "is_simulation": False,
            "scanners_executed": bool(execution.scanners_executed),
            "authorization_id": execution.authorization_id or gate.get("authorization_id"),
            "authorization_enforced": True,
            "proposal_id": proposal_id,
            "timeout_s": timeout,
            "started_at": execution.started_at,
            "finished_at": execution.finished_at,
            "status": row_status if not (tool_ran_ok and not cas_persisted) else "EVIDENCE_PERSISTENCE_FAILED",
            "error": error,
            "tool_version": execution.tool_version,
            "findings_hint": [],
            "cas_persisted": cas_persisted,
            "evidence_persistence_failed": bool(tool_ran_ok and not cas_persisted),
            "partial_execution": bool(tool_ran_ok and not cas_persisted),
            "recovery": None,
            "mode": "LIVE",
            "executable_argv": (execution.registry_arguments or {}),
            "execution_kind": "REAL_TOOL",
        }
        if tool_ran_ok:
            from research.phase8_agent_v1.scanner_findings import extract_findings_hints
            import os
            from pathlib import Path

            zap_dirs: list[Path] = []
            env_raw = os.environ.get("WEBSEC_ZAP_REPORT_DIR")
            if env_raw:
                zap_dirs.append(Path(env_raw))
            if self.assessment is not None:
                od = getattr(self.assessment, "out_dir", None) or getattr(
                    self.assessment, "output_dir", None
                )
                if od:
                    zap_dirs.append(Path(od) / "raw")
                    zap_dirs.append(Path(od))
            row["findings_hint"] = extract_findings_hints(
                tool_id,
                execution.stdout or "",
                execution=row,
                zap_report_dirs=zap_dirs,
            )
        if row["evidence_persistence_failed"]:
            row["recovery"] = {
                "execution_id": execution.execution_id,
                "tool_id": tool_id,
                "stdout_preserved": True,
                "stderr_preserved": True,
                "action": "retry_cas_or_resume_from_partial",
            }
        if self.assessment is not None and cas_persisted:
            self.assessment.cas_receipts.append(
                {
                    "ok": True,
                    "observation_id": execution.observation_id,
                    "artifact_sha256": execution.artifact_sha256,
                    "execution_id": execution.execution_id,
                    "tool_id": tool_id,
                    "source": "live_execute_registry_capture",
                }
            )

        self.executions.append(row)
        self.auth.state.emit(
            "tool.executed",
            execution_id=execution.execution_id,
            tool_id=tool_id,
            proposal_id=proposal_id,
            is_simulation=False,
            artifact_sha256=row.get("artifact_sha256"),
            observation_id=row.get("observation_id"),
            cas_persisted=cas_persisted,
            evidence_persistence_failed=bool(row.get("evidence_persistence_failed")),
            authorization_id=row.get("authorization_id"),
            exit_code=execution.exit_code,
            status=row["status"],
            fully_completed=ok,
            scanners_executed=bool(execution.scanners_executed),
        )
        return row

    def supported_assessment_tools(self) -> list[str]:
        return [t for t in ASSESSMENT_TOOL_IDS if self.registry.get(t)]

    def integration_matrix(self) -> dict[str, Any]:
        rows = []
        for tid in self.supported_assessment_tools():
            spec = self.registry.get(tid)
            kind = getattr(spec, "tool_kind", None) if spec else None
            kind_s = getattr(kind, "value", str(kind)) if kind is not None else "unknown"
            # Capability classification; default execution remains OFFLINE/DRY_RUN
            if str(kind_s).upper() in {"REAL", "REAL_TOOL", "SCANNER"}:
                report_kind = "REAL_TOOL"
            elif str(kind_s).upper() in {"MOCK", "MOCK_TOOL"}:
                report_kind = "MOCK_TOOL"
            else:
                report_kind = "OFFLINE_TOOL"
            rows.append(
                {
                    "tool_id": tid,
                    "domain": None,
                    "argument_mapping": True,
                    "stdout_stderr_capture": True,
                    "exit_code_handling": True,
                    "timeout_supported": True,
                    "cancellation_supported": True,
                    "observation_integration": True,
                    "cas_artifact_sha256": True,
                    "failure_recovery": "retry_via_ooda_replan",
                    "live_default": False,
                    "dry_run_default": True,
                    "tool_kind_registry": kind_s,
                    "execution_kind_default": "OFFLINE_TOOL",
                    "execution_kind_capability": report_kind,
                    "adapter": getattr(spec, "adapter", None) if spec else None,
                    "note": "Version checks / DRY_RUN / mocks are not real assessments.",
                }
            )
        # fix domain
        for r in rows:
            info = next((t for t in self.registry.assessment_tools() if t["tool_id"] == r["tool_id"]), {})
            r["domain"] = info.get("assessment_domain")
        return {
            "schema_version": "websec_phase8_23_integration_matrix_v1.0.0",
            "tools": rows,
            "n_tools": len(rows),
        }
