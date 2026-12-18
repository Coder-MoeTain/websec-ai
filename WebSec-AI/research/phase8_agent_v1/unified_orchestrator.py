"""Phase 8.21 / 9.1 / 9.2 — Unified Agent Orchestrator.

Wires canonical registry, FROZEN model planner → typed proposals →
authorization → execution → OODA feedback. CAS persistence via ToolExecutionService.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.auth_controller import (
    AuthorizationExecutionController,
    ExecutionBudget,
)
from research.phase8_agent_v1.canonical_registry import get_canonical_registry
from research.phase8_agent_v1.model_planner_adapter import FrozenModelPlannerAdapter
from research.phase8_agent_v1.ooda_loop import OODAReplanLoop
from research.phase8_agent_v1.tool_execution import ToolExecutionService


class TypedToolProposal:
    def __init__(
        self,
        *,
        tool_id: str,
        arguments: dict[str, Any],
        rationale: str,
        attribution: str = "DETERMINISTIC_FALLBACK",
        provenance: dict[str, Any] | None = None,
        schema_valid: bool = True,
    ):
        self.proposal_id = f"prop_{uuid4().hex[:12]}"
        self.tool_id = tool_id
        self.arguments = arguments
        self.rationale = rationale
        self.attribution = attribution
        self.provenance = provenance or {}
        self.schema_valid = schema_valid
        self.created_at = utc_now()
        self.status = "PENDING"
        self.authorization_gate: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "tool_id": self.tool_id,
            "arguments": self.arguments,
            "rationale": self.rationale,
            "attribution": self.attribution,
            "schema_valid": self.schema_valid,
            "provenance": self.provenance,
            "created_at": self.created_at,
            "status": self.status,
            "authorization_allowed": (
                None
                if self.authorization_gate is None
                else bool(self.authorization_gate.get("allowed"))
            ),
            "schema_version": "websec_typed_tool_proposal_v1.0.0",
        }


class UnifiedAgentOrchestrator:
    """Session-scoped agent brain loop (offline-first)."""

    def __init__(
        self,
        *,
        operator_id: str,
        objective: str,
        target_url: str = "http://127.0.0.1:3000",
        budget: ExecutionBudget | None = None,
        dry_run: bool = True,
        assessment: Any | None = None,
        model_planner: FrozenModelPlannerAdapter | None = None,
        enable_model_inference: bool = False,
    ):
        self.objective = objective
        self.dry_run = dry_run
        self.assessment = assessment
        self.registry = get_canonical_registry()
        self.auth = AuthorizationExecutionController.create(
            operator_id=operator_id,
            target_url=target_url,
            allow_real_scanner_execution=False,
            budget=budget or ExecutionBudget(max_iterations=6, max_tool_calls=12),
        )
        self.executor = ToolExecutionService(
            self.auth,
            assessment=assessment,
            require_prior_authorization=True,
        )
        self.ooda = OODAReplanLoop(self.auth, self.executor)
        # Inference stays off unless caller + Milestone B gate both allow
        self.model_planner = model_planner or FrozenModelPlannerAdapter(
            enable_inference=False if not enable_model_inference else None,
            raw_store_dir=getattr(assessment, "obs_root", None),
        )
        self.proposals: list[TypedToolProposal] = []
        self.model_feedback: list[dict[str, Any]] = []
        self.model_decisions: list[dict[str, Any]] = []
        self.session = {
            "orchestrator_id": f"orch_{uuid4().hex[:12]}",
            "session_id": self.auth.state.session_id,
            "assessment_id": getattr(assessment, "assessment_id", None),
            "objective": objective,
            "target_url": target_url,
            "created_at": utc_now(),
            "status": "READY",
            "model_inference_enabled": bool(self.model_planner.enable_inference),
        }

    def _emit_model_decision(self, decision: dict[str, Any]) -> None:
        self.model_decisions.append(decision)
        self.auth.state.emit(
            "model.decision",
            decision_id=(decision.get("provenance") or {}).get("decision_id"),
            attribution=decision.get("attribution"),
            tool_id=decision.get("tool_id"),
            executable=bool(decision.get("executable")),
            schema_valid=decision.get("schema_valid"),
            error=decision.get("error"),
            model_identity=(decision.get("provenance") or {}).get("model_identity"),
            adapter_sha256=(decision.get("provenance") or {}).get("adapter_sha256"),
            latency_ms=(decision.get("provenance") or {}).get("latency_ms"),
            token_usage=(decision.get("provenance") or {}).get("token_usage"),
            raw_output_ref=(decision.get("provenance") or {}).get("raw_output_ref"),
            gpu_inference=bool((decision.get("provenance") or {}).get("gpu_inference")),
            cannot_grant_authorization=True,
        )

    def _plan_next_proposal(self) -> dict[str, Any]:
        """Model planner → schema check → TypedToolProposal (auth still separate)."""
        if not self.ooda.stages or self.ooda.stages[-1].get("stage") != "ORIENT":
            last = self.executor.executions[-1] if self.executor.executions else None
            self.ooda.observe(last)
            self.ooda.orient()
        ooda_decision = self.ooda.decide()
        remaining = list(ooda_decision.get("remaining") or [])
        fallback_tool = ooda_decision.get("next_tool_id")

        decision = self.model_planner.decide(
            objective=self.objective,
            target_url=self.auth.state.target_url,
            completed_tools=list(self.ooda.completed),
            remaining_tools=remaining,
            evidence_tail=list(self.ooda.evidence),
            approved_tool_ids=list(self.auth.state.approved_tool_ids),
            fallback_tool_id=fallback_tool,
            fallback_reason=str(ooda_decision.get("reason") or "ooda_decide"),
        )
        self._emit_model_decision(decision)

        if not decision.get("executable") or not decision.get("tool_id"):
            return {
                "ok": False,
                "error": decision.get("error") or "no_remaining_tools",
                "decision": decision,
                "ooda_decision": ooda_decision,
            }

        # Schema already validated inside adapter; refuse if somehow invalid
        if decision.get("schema_valid") is False and decision.get("attribution") == "MODEL_PROPOSAL":
            return {
                "ok": False,
                "error": "schema_validation_required_before_authorization",
                "decision": decision,
            }

        prop = TypedToolProposal(
            tool_id=str(decision["tool_id"]),
            arguments=dict(decision.get("arguments") or {}),
            rationale=str(decision.get("rationale") or "planner"),
            attribution=str(decision.get("attribution") or "DETERMINISTIC_FALLBACK"),
            provenance=dict(decision.get("provenance") or {}),
            schema_valid=bool(decision.get("schema_valid", True)),
        )
        self.proposals.append(prop)
        self.auth.state.emit("proposal.created", **prop.to_dict())
        return {
            "ok": True,
            "proposal": prop.to_dict(),
            "decision": decision,
            "ooda_decision": ooda_decision,
        }

    def propose_next(self) -> dict[str, Any]:
        return self._plan_next_proposal()

    def authorize_proposal(self, proposal_id: str) -> dict[str, Any]:
        """Authorization boundary — must run before execute_proposal.

        Model/planner cannot create or grant authorization.
        """
        prop = next((p for p in self.proposals if p.proposal_id == proposal_id), None)
        if not prop:
            return {"ok": False, "error": "proposal_not_found"}
        if not prop.schema_valid:
            return {"ok": False, "error": "schema_validation_required_before_authorization"}
        # Strip any illicit auth fields that might have been smuggled into arguments
        cleaned = {
            k: v
            for k, v in prop.arguments.items()
            if k
            not in {
                "authorization_id",
                "approved_tool_ids",
                "issuer",
                "allow_real_scanner_execution",
                "grant_authorization",
            }
        }
        prop.arguments = cleaned
        gate = self.auth.authorize_tool(
            prop.tool_id, arguments=prop.arguments, dry_run=self.dry_run
        )
        prop.authorization_gate = gate
        prop.status = "AUTHORIZED" if gate.get("allowed") else "DENIED"
        self.auth.state.emit(
            "proposal.authorized" if gate.get("allowed") else "proposal.denied",
            proposal_id=proposal_id,
            tool_id=prop.tool_id,
            attribution=prop.attribution,
            **{k: gate.get(k) for k in ("allowed", "error", "authorization_id", "risk_level")},
        )
        return {"ok": bool(gate.get("allowed")), "gate": gate, "proposal": prop.to_dict()}

    def execute_proposal(self, proposal_id: str) -> dict[str, Any]:
        prop = next((p for p in self.proposals if p.proposal_id == proposal_id), None)
        if not prop:
            return {"ok": False, "error": "proposal_not_found"}
        if prop.authorization_gate is None:
            return {"ok": False, "error": "proposal_not_authorized_yet"}
        if not prop.authorization_gate.get("allowed"):
            return {
                "ok": False,
                "error": "authorization_denied",
                "gate": prop.authorization_gate,
            }

        result = self.executor.execute(
            prop.tool_id,
            arguments=prop.arguments,
            dry_run=self.dry_run,
            authorization_gate=prop.authorization_gate,
            proposal_id=prop.proposal_id,
        )
        persistence_failed = bool(result.get("evidence_persistence_failed"))
        if persistence_failed:
            prop.status = "EVIDENCE_PERSISTENCE_FAILED"
        elif result.get("ok"):
            prop.status = "EXECUTED"
        else:
            prop.status = "FAILED"

        feedback = {
            "proposal_id": proposal_id,
            "tool_id": prop.tool_id,
            "ok": bool(result.get("ok")),
            "tool_ran_ok": bool(result.get("tool_ran_ok", result.get("ok"))),
            "observation_id": result.get("observation_id"),
            "artifact_sha256": result.get("artifact_sha256"),
            "cas_persisted": bool(result.get("cas_persisted")),
            "evidence_persistence_failed": persistence_failed,
            "stdout_preview": (result.get("stdout") or "")[:300],
            "error": result.get("error"),
            "fed_back_at": utc_now(),
            "attribution": prop.attribution,
        }
        self.model_feedback.append(feedback)
        self.auth.state.emit("proposal.result_fed_back", **feedback)

        # Fully completed only when tool ok AND (no CAS required OR CAS persisted)
        fully_ok = bool(result.get("ok")) and not persistence_failed
        if not fully_ok:
            self.ooda.replan_after_failure(
                prop.tool_id,
                str(result.get("error") or ("evidence_persistence_failed" if persistence_failed else "failed")),
            )
            # Preserve partial execution / recovery info in evidence trail
            self.ooda.evidence.append(
                {
                    "execution_id": result.get("execution_id"),
                    "observation_id": result.get("observation_id"),
                    "tool_id": prop.tool_id,
                    "artifact_sha256": result.get("artifact_sha256"),
                    "cas_persisted": bool(result.get("cas_persisted")),
                    "evidence_persistence_failed": persistence_failed,
                    "partial_execution": bool(result.get("partial_execution")),
                    "recovery": result.get("recovery"),
                    "findings_hint": result.get("findings_hint") or [],
                }
            )
        else:
            if prop.tool_id not in self.ooda.completed:
                self.ooda.completed.append(prop.tool_id)
            self.ooda.evidence.append(
                {
                    "execution_id": result.get("execution_id"),
                    "observation_id": result.get("observation_id"),
                    "tool_id": prop.tool_id,
                    "artifact_sha256": result.get("artifact_sha256"),
                    "cas_persisted": bool(result.get("cas_persisted")),
                    "findings_hint": result.get("findings_hint") or [],
                }
            )
            self.ooda._stage(  # noqa: SLF001 — record ACT without re-executing
                "ACT",
                tool_id=prop.tool_id,
                result_ok=True,
                execution=result,
                via="typed_proposal",
                proposal_id=proposal_id,
                attribution=prop.attribution,
            )
        return {"ok": fully_ok, "result": result, "feedback": feedback}

    def run_autonomous(self) -> dict[str, Any]:
        """Coherent loop: Observe→Orient→Decide(model)→Propose→Authorize→Execute→Feedback."""
        self.session["status"] = "RUNNING"
        last = None
        steps = 0
        limit = self.auth.state.budget.max_iterations
        while steps < limit:
            if self.auth.state.cancelled:
                break
            self.auth.record_iteration()

            planned = self._plan_next_proposal()
            if not planned.get("ok"):
                break

            prop_id = planned["proposal"]["proposal_id"]
            authz = self.authorize_proposal(prop_id)
            if not authz.get("ok"):
                tool_id = planned["proposal"]["tool_id"]
                self.ooda.replan_after_failure(tool_id, str(authz.get("error") or "denied"))
                steps += 1
                continue

            exe = self.execute_proposal(prop_id)
            last = exe.get("result") if isinstance(exe.get("result"), dict) else last
            steps += 1
            if len(self.ooda.completed) >= len(self.ooda.plan):
                break

        run = {
            "schema_version": "websec_phase8_24_ooda_run_v1.0.0",
            "ok": True,
            "n_steps": steps,
            "completed_tools": list(self.ooda.completed),
            "failed": list(self.ooda.failed),
            "n_stages": len(self.ooda.stages),
            "stages": self.ooda.stages,
            "evidence": self.ooda.evidence,
            "executions": list(self.executor.executions),
            "multi_step": len(self.ooda.completed) > 1,
            "dry_run": self.dry_run,
            "typed_proposals_used": True,
            "authorization_before_execution": True,
            "model_planner_used": True,
            "model_inference_enabled": bool(self.model_planner.enable_inference),
            "n_model_decisions": len(self.model_decisions),
        }
        self.session["status"] = "COMPLETED" if run.get("ok") else "FAILED"
        return {
            "schema_version": "websec_phase8_21_unified_orchestrator_v1.0.0",
            "session": self.session,
            "registry": self.registry.snapshot(),
            "auth": self.auth.to_dict(),
            "ooda": run,
            "n_proposals": len(self.proposals),
            "n_feedback": len(self.model_feedback),
            "model_feedback": self.model_feedback,
            "model_decisions": self.model_decisions,
            "frozen_identity": self.model_planner.verify_adapter_identity(),
            "proposals": [p.to_dict() for p in self.proposals],
            "integration_matrix": self.executor.integration_matrix(),
        }
