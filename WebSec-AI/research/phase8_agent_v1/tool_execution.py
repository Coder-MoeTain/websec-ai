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
            "operation": "port_scan",
            "target": lab_host,
            "host": lab_host,
            "ports": "3000",
        },
        "zap_passive_or_active": {"operation": "passive_scan", "target_url": base},
        "nuclei_scan": {"operation": "template_scan", "target_url": base},
        "nikto_scan": {"operation": "scan", "target_url": base},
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
            # Phase 8.23: LIVE path exists only via existing live_execute + env gates.
            # This package refuses silent LIVE to keep offline safety.
            return {
                "ok": False,
                "error": "live_execution_not_enabled_in_phase8_agent_pack",
                "hint": "Use autonomous_assessment_v1.live_execute under WEBSEC_MILESTONE_A_LIVE + auth",
                "tool_id": tool_id,
                "gate": gate,
            }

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

    def supported_assessment_tools(self) -> list[str]:
        return [t for t in ASSESSMENT_TOOL_IDS if self.registry.get(t)]

    def integration_matrix(self) -> dict[str, Any]:
        rows = []
        for tid in self.supported_assessment_tools():
            spec = self.registry.get(tid)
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
                    "adapter": getattr(spec, "adapter", None) if spec else None,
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
