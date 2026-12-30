"""Phase 8.21 / 9.1 / 9.2 — Unified Agent Orchestrator.

Wires canonical registry, FROZEN model planner → typed proposals →
authorization → execution → OODA feedback. CAS persistence via ToolExecutionService.
"""

from __future__ import annotations

from typing import Any, Callable
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.auth_controller import (
    AuthorizationExecutionController,
    ExecutionBudget,
)
from research.phase8_agent_v1.canonical_registry import get_canonical_registry
from research.phase8_agent_v1.model_planner_adapter import FrozenModelPlannerAdapter
from research.phase8_agent_v1.ooda_loop import OODAReplanLoop
from research.phase8_agent_v1.autonomous_termination import evaluate_termination
from research.phase8_agent_v1.tool_execution import ToolExecutionService


def classify_execution_kind(result: dict[str, Any], *, dry_run: bool) -> str:
    """Distinguish REAL_TOOL / MOCK_TOOL / OFFLINE_TOOL. Never inflate DRY_RUN as LIVE."""
    if result.get("is_simulation") or dry_run:
        return "OFFLINE_TOOL"
    if result.get("mock") or result.get("execution_mode") == "MOCK":
        return "MOCK_TOOL"
    if result.get("scanners_executed") or result.get("live"):
        return "REAL_TOOL"
    return "OFFLINE_TOOL"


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
        plan: tuple[str, ...] | list[str] | None = None,
        allow_real_scanner_execution: bool = False,
        agent_authorization: Any | None = None,
        approved_tool_ids: list[str] | None = None,
        cancel_check: Callable[[], bool] | None = None,
        executor_factory: Callable[..., ToolExecutionService] | None = None,
    ):
        self.objective = objective
        self.dry_run = dry_run
        self.assessment = assessment
        self._cancel_check = cancel_check
        self.registry = get_canonical_registry()
        tools = list(approved_tool_ids) if approved_tool_ids is not None else (
            list(plan) if plan is not None else None
        )
        self.auth = AuthorizationExecutionController.create(
            operator_id=operator_id,
            target_url=target_url,
            approved_tool_ids=tools,
            allow_real_scanner_execution=bool(allow_real_scanner_execution),
            budget=budget or ExecutionBudget(max_iterations=6, max_tool_calls=12),
        )
        self.executor = (executor_factory or ToolExecutionService)(
            self.auth,
            assessment=assessment,
            require_prior_authorization=True,
        )
        if agent_authorization is not None:
            self.executor.agent_authorization = agent_authorization
        self.ooda = OODAReplanLoop(
            self.auth, self.executor, plan=tuple(plan) if plan is not None else None
        )
        # Inference stays off unless caller + Milestone B gate both allow
        self.model_planner = model_planner or FrozenModelPlannerAdapter(
            enable_inference=False if not enable_model_inference else None,
            raw_store_dir=getattr(assessment, "obs_root", None),
        )
        self.proposals: list[TypedToolProposal] = []
        self.model_feedback: list[dict[str, Any]] = []
        self.model_decisions: list[dict[str, Any]] = []
        self.analyze_tail: list[dict[str, Any]] = []
        self.session = {
            "orchestrator_id": f"orch_{uuid4().hex[:12]}",
            "session_id": self.auth.state.session_id,
            "assessment_id": getattr(assessment, "assessment_id", None),
            "objective": objective,
            "target_url": target_url,
            "created_at": utc_now(),
            "status": "READY",
            "model_inference_enabled": bool(self.model_planner.enable_inference),
            "bounded_session_autonomy": True,
            "per_tool_manual_approval_required": False,
            "human_confirm_findings_required": True,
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
        # Drop already-completed tools from remaining (duplicate prevention)
        remaining = [t for t in remaining if t not in self.ooda.completed]
        fallback_tool = remaining[0] if remaining else None

        planner_context = self.build_planner_context()
        decision = self.model_planner.decide(
            objective=self.objective,
            target_url=self.auth.state.target_url,
            completed_tools=list(self.ooda.completed),
            remaining_tools=remaining,
            evidence_tail=list(self.ooda.evidence),
            approved_tool_ids=list(self.auth.state.approved_tool_ids),
            fallback_tool_id=fallback_tool,
            fallback_reason=str(ooda_decision.get("reason") or "ooda_decide"),
            planner_context=planner_context,
        )
        self._emit_model_decision(decision)

        if decision.get("action") in {"STOP", "ABSTAIN"}:
            pass  # handled below after attribution checks
        elif not decision.get("executable") or not decision.get("tool_id"):
            return {
                "ok": False,
                "error": decision.get("error") or "no_remaining_tools",
                "decision": decision,
                "ooda_decision": ooda_decision,
            }

        # Schema already validated inside adapter; refuse if somehow invalid
        if decision.get("schema_valid") is False and decision.get("attribution") in {
            "MODEL_SELECTED",
            "MODEL_PROPOSAL",
        }:
            return {
                "ok": False,
                "error": "schema_validation_required_before_authorization",
                "decision": decision,
            }

        # Model STOP / ABSTAIN — terminate planning without fabricating a tool
        if decision.get("action") in {"STOP", "ABSTAIN"}:
            self.auth.state.emit(
                "agent.replanned",
                action=decision.get("action"),
                attribution=decision.get("attribution"),
                rationale=decision.get("rationale"),
                cannot_grant_authorization=True,
            )
            return {
                "ok": False,
                "stop": True,
                "action": decision.get("action"),
                "error": None,
                "decision": decision,
                "ooda_decision": ooda_decision,
            }

        if not decision.get("tool_id"):
            return {
                "ok": False,
                "error": decision.get("error") or "no_tool_selected",
                "decision": decision,
            }

        # Duplicate execution prevention for already-completed tools
        if str(decision["tool_id"]) in self.ooda.completed:
            self.ooda.replan_after_failure(
                str(decision["tool_id"]), "duplicate_execution_prevented"
            )
            self.auth.state.emit(
                "agent.replanned",
                reason="duplicate_execution_prevented",
                tool_id=decision["tool_id"],
                attribution=decision.get("attribution"),
            )
            return {
                "ok": False,
                "error": "duplicate_execution_prevented",
                "decision": decision,
            }

        attribution = str(decision.get("attribution") or "DETERMINISTIC_FALLBACK")
        # Fallback proposals use map_tool_arguments — treat as schema-valid for auth.
        # Model-invalid schema_valid=False must not block a validated deterministic fallback.
        schema_valid = bool(decision.get("schema_valid", True))
        if attribution == "DETERMINISTIC_FALLBACK" and decision.get("executable"):
            schema_valid = True
        prop = TypedToolProposal(
            tool_id=str(decision["tool_id"]),
            arguments=dict(decision.get("arguments") or {}),
            rationale=str(decision.get("rationale") or "planner"),
            attribution=attribution,
            provenance=dict(decision.get("provenance") or {}),
            schema_valid=schema_valid,
        )
        self.proposals.append(prop)
        self.auth.state.emit("proposal.created", **prop.to_dict())
        return {
            "ok": True,
            "proposal": prop.to_dict(),
            "decision": decision,
            "ooda_decision": ooda_decision,
        }

    def build_planner_context(self) -> dict[str, Any]:
        """Evidence-grounded context for FROZEN planning (no invented facts)."""
        budget = self.auth.state.budget
        remaining_budget = {
            "max_iterations": budget.max_iterations,
            "iterations_used": self.auth.state.iterations,
            "iterations_remaining": max(0, budget.max_iterations - self.auth.state.iterations),
            "max_tool_calls": budget.max_tool_calls,
            "tool_calls_used": self.auth.state.tool_calls,
            "tool_calls_remaining": max(0, budget.max_tool_calls - self.auth.state.tool_calls),
        }
        available = [
            t
            for t in self.registry.assessment_tools()
            if t["tool_id"] in self.auth.state.approved_tool_ids
        ]
        schemas = [
            {
                "tool_id": t["tool_id"],
                "input_schema": t.get("input_schema"),
                "risk_level": t.get("risk_level"),
                "tool_kind": t.get("tool_kind"),
                "execution_mode": t.get("execution_mode"),
            }
            for t in available
        ]
        findings_hints = []
        for e in self.executor.executions:
            for h in e.get("findings_hint") or []:
                findings_hints.append(
                    {
                        "tool_id": e.get("tool_id"),
                        "type": h.get("type"),
                        "observation_id": e.get("observation_id"),
                        "artifact_sha256": e.get("artifact_sha256"),
                    }
                )
        gaps = []
        for tid in self.ooda.plan:
            if tid not in self.ooda.completed:
                gaps.append({"gap": "tool_not_yet_executed", "tool_id": tid})
        if any(e.get("evidence_persistence_failed") for e in self.executor.executions):
            gaps.append({"gap": "cas_persistence_failed", "action": "do_not_treat_as_success"})
        return {
            "objective": self.objective,
            "authorized_target": self.auth.state.target_url,
            "previous_failures": list(self.ooda.failed),
            "remaining_budget": remaining_budget,
            "existing_findings_hints": findings_hints[-20:],
            "unresolved_evidence_gaps": gaps,
            "available_tools": [t["tool_id"] for t in available],
            "tool_schemas": schemas,
            "analyze_tail": list(self.analyze_tail[-8:]),
            "model_feedback_tail": list(self.model_feedback[-8:]),
            "bounded_session_autonomy": True,
            "cannot_mark_confirmed": True,
        }

    def propose_next(self) -> dict[str, Any]:
        return self._plan_next_proposal()

    def propose_operator_selected(
        self,
        tool_id: str,
        *,
        arguments: dict[str, Any] | None = None,
        rationale: str = "operator_selected",
    ) -> dict[str, Any]:
        """Operator-forced next tool — attribution OPERATOR_SELECTED (not AI)."""
        if tool_id in self.ooda.completed:
            return {"ok": False, "error": "duplicate_execution_prevented"}
        args = arguments or {}
        from research.phase8_agent_v1.tool_execution import map_tool_arguments

        if not args:
            args = map_tool_arguments(
                tool_id, target_url=self.auth.state.target_url, objective=self.objective
            )
        prop = TypedToolProposal(
            tool_id=tool_id,
            arguments=args,
            rationale=rationale,
            attribution="OPERATOR_SELECTED",
            provenance={
                "source": "operator",
                "cannot_grant_authorization": True,
                "created_at": utc_now(),
            },
            schema_valid=True,
        )
        self.proposals.append(prop)
        self.auth.state.emit("proposal.created", **prop.to_dict())
        self.auth.state.emit(
            "model.decision",
            attribution="OPERATOR_SELECTED",
            tool_id=tool_id,
            executable=True,
            note="Not an AI-selected decision",
        )
        return {"ok": True, "proposal": prop.to_dict()}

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
            "authorization.checked",
            proposal_id=proposal_id,
            tool_id=prop.tool_id,
            attribution=prop.attribution,
            allowed=bool(gate.get("allowed")),
            error=gate.get("error"),
            authorization_id=gate.get("authorization_id"),
            risk_level=gate.get("risk_level"),
            dry_run=self.dry_run,
            issuer_is_model=False,
        )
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

        self.auth.state.emit(
            "tool.execution_started",
            proposal_id=proposal_id,
            tool_id=prop.tool_id,
            attribution=prop.attribution,
            dry_run=self.dry_run,
            authorization_id=(prop.authorization_gate or {}).get("authorization_id"),
        )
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

        execution_kind = classify_execution_kind(result, dry_run=self.dry_run)
        result["execution_kind"] = execution_kind

        self.auth.state.emit(
            "tool.execution_completed",
            proposal_id=proposal_id,
            tool_id=prop.tool_id,
            ok=bool(result.get("ok")),
            execution_kind=execution_kind,
            observation_id=result.get("observation_id"),
            artifact_sha256=result.get("artifact_sha256"),
            cas_persisted=bool(result.get("cas_persisted")),
            evidence_persistence_failed=persistence_failed,
            exit_code=result.get("exit_code"),
            attribution=prop.attribution,
            is_simulation=bool(result.get("is_simulation")),
        )
        if result.get("observation_id"):
            self.auth.state.emit(
                "observation.captured",
                observation_id=result.get("observation_id"),
                artifact_sha256=result.get("artifact_sha256"),
                tool_id=prop.tool_id,
                execution_id=result.get("execution_id"),
                cas_persisted=bool(result.get("cas_persisted")),
            )

        feedback = {
            "proposal_id": proposal_id,
            "tool_id": prop.tool_id,
            "ok": bool(result.get("ok")),
            "tool_ran_ok": bool(result.get("tool_ran_ok", result.get("ok"))),
            "observation_id": result.get("observation_id"),
            "artifact_sha256": result.get("artifact_sha256"),
            "cas_persisted": bool(result.get("cas_persisted")),
            "evidence_persistence_failed": persistence_failed,
            "execution_kind": execution_kind,
            "stdout_preview": (result.get("stdout") or "")[:300],
            "error": result.get("error"),
            "fed_back_at": utc_now(),
            "attribution": prop.attribution,
        }
        self.model_feedback.append(feedback)
        self.auth.state.emit("proposal.result_fed_back", **feedback)

        # ANALYZE — evidence-grounded summary fed into next DECIDE context (no GPU)
        analyze = {
            "stage": "ANALYZE",
            "tool_id": prop.tool_id,
            "execution_id": result.get("execution_id"),
            "observation_id": result.get("observation_id"),
            "artifact_sha256": result.get("artifact_sha256"),
            "authorization_id": result.get("authorization_id")
            or (prop.authorization_gate or {}).get("authorization_id"),
            "cas_persisted": bool(result.get("cas_persisted")),
            "evidence_persistence_failed": persistence_failed,
            "findings_hint_n": len(result.get("findings_hint") or []),
            "findings_hint": (result.get("findings_hint") or [])[:5],
            "execution_kind": execution_kind,
            "exit_code": result.get("exit_code"),
            "attribution": prop.attribution,
            "note": "Deterministic evidence analyze — GPU evidence reasoning gated separately.",
        }
        self.analyze_tail.append(analyze)
        self.ooda.stages.append({**analyze, "timestamp": utc_now()})
        self.auth.state.emit("evidence.analyzed", **analyze)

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
        """OODA: Observe→Orient→Decide→Authorize→Act→Capture→Analyze→Replan."""
        self.session["status"] = "RUNNING"
        self.auth.state.emit(
            "agent.initialized",
            orchestrator_id=self.session["orchestrator_id"],
            session_id=self.session["session_id"],
            assessment_id=self.session.get("assessment_id"),
            objective=self.objective,
            target_url=self.auth.state.target_url,
            dry_run=self.dry_run,
            model_inference_enabled=bool(self.model_planner.enable_inference),
            canonical_runtime="phase10_unified",
        )
        last = None
        steps = 0
        stop_reason: str | None = None
        blocked = False
        limit = self.auth.state.budget.max_iterations
        while steps < limit:
            if self.auth.state.cancelled or (self._cancel_check and self._cancel_check()):
                self.auth.state.cancelled = True
                stop_reason = "cancelled"
                blocked = True
                self.auth.state.emit("assessment.blocked", reason="cancelled")
                break
            self.auth.record_iteration()

            planned = self._plan_next_proposal()
            if planned.get("stop"):
                action = str(planned.get("action") or "STOP")
                # ABSTAIN with remaining unexecuted authorized tools → continue via fallback
                # once, rather than ending the lab session empty-handed.
                remaining = [t for t in self.ooda.plan if t not in self.ooda.completed]
                if action == "ABSTAIN" and remaining and steps < limit:
                    fb = remaining[0]
                    from research.phase8_agent_v1.tool_execution import map_tool_arguments

                    prop = TypedToolProposal(
                        tool_id=fb,
                        arguments=map_tool_arguments(
                            fb, target_url=self.auth.state.target_url, objective=self.objective
                        ),
                        rationale="abstain_override_deterministic_lab_progress",
                        attribution="DETERMINISTIC_FALLBACK",
                        provenance={
                            "note": "Model ABSTAIN ignored while authorized tools remain; fallback continues lab plan.",
                            "model_action": "ABSTAIN",
                        },
                        schema_valid=True,
                    )
                    self.proposals.append(prop)
                    self.auth.state.emit("proposal.created", **prop.to_dict())
                    self.auth.state.emit(
                        "agent.replanned",
                        reason="abstain_with_remaining_tools_fallback",
                        tool_id=fb,
                    )
                    planned = {"ok": True, "proposal": prop.to_dict()}
                else:
                    term = evaluate_termination(
                        completed_tools=list(self.ooda.completed),
                        failed=list(self.ooda.failed),
                        evidence=list(self.ooda.evidence),
                        plan=list(self.ooda.plan),
                        iterations_used=steps,
                        max_iterations=limit,
                        cancelled=False,
                        blocked=False,
                        model_action=action,
                    )
                    stop_reason = str(term.get("reason") or action or "model_stop")
                    break
            if not planned.get("ok"):
                stop_reason = str(planned.get("error") or "planning_exhausted")
                if planned.get("error") in {
                    "duplicate_execution_prevented",
                }:
                    self.auth.state.emit(
                        "agent.replanned",
                        reason=planned.get("error"),
                    )
                    steps += 1
                    continue
                break

            prop_id = planned["proposal"]["proposal_id"]
            authz = self.authorize_proposal(prop_id)
            if not authz.get("ok"):
                tool_id = planned["proposal"]["tool_id"]
                err = str(authz.get("error") or "denied")
                self.ooda.replan_after_failure(tool_id, err)
                self.auth.state.emit("agent.replanned", reason=err, tool_id=tool_id)
                if err in {
                    "authorization_not_bound",
                    "session_cancelled",
                    "target_out_of_scope",
                }:
                    blocked = True
                    stop_reason = err
                    self.auth.state.emit("assessment.blocked", reason=err)
                    break
                steps += 1
                continue

            exe = self.execute_proposal(prop_id)
            last = exe.get("result") if isinstance(exe.get("result"), dict) else last
            if exe.get("feedback", {}).get("evidence_persistence_failed"):
                self.auth.state.emit(
                    "agent.replanned",
                    reason="cas_persistence_failed",
                    tool_id=planned["proposal"]["tool_id"],
                )
            steps += 1

            cas_fail_n = sum(
                1
                for e in self.executor.executions
                if e.get("evidence_persistence_failed")
            )
            term = evaluate_termination(
                completed_tools=list(self.ooda.completed),
                failed=list(self.ooda.failed),
                evidence=list(self.ooda.evidence),
                plan=list(self.ooda.plan),
                iterations_used=steps,
                max_iterations=limit,
                cancelled=bool(self.auth.state.cancelled),
                blocked=False,
                model_action=None,
                cas_failures=cas_fail_n,
            )
            if term.get("should_stop"):
                stop_reason = str(term.get("reason"))
                self.auth.state.emit(
                    "agent.replanned",
                    reason="autonomous_termination",
                    termination=term,
                )
                break

        if stop_reason is None:
            stop_reason = "iteration_budget_exhausted"

        attr_counts: dict[str, int] = {}
        for p in self.proposals:
            attr_counts[p.attribution] = attr_counts.get(p.attribution, 0) + 1
        for d in self.model_decisions:
            if d.get("action") in {"STOP", "ABSTAIN"}:
                a = str(d.get("attribution") or "MODEL_SELECTED")
                attr_counts[a] = attr_counts.get(a, 0) + 1

        run = {
            "schema_version": "websec_phase10_ooda_run_v1.0.0",
            "ok": not blocked,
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
            "stop_reason": stop_reason,
            "blocked": blocked,
            "attribution_counts": attr_counts,
            "loop": "OBSERVE→ORIENT→DECIDE→AUTHORIZE→ACT→CAPTURE→ANALYZE→REPLAN",
        }
        self.session["status"] = "BLOCKED" if blocked else "COMPLETED"
        if not blocked:
            self.auth.state.emit(
                "assessment.completed",
                stop_reason=stop_reason,
                n_steps=steps,
                completed_tools=list(self.ooda.completed),
                dry_run=self.dry_run,
                any_finding_confirmed=False,
            )
        return {
            "schema_version": "websec_phase10_unified_orchestrator_v1.0.0",
            "session": self.session,
            "registry": self.registry.snapshot(),
            "auth": self.auth.to_dict(),
            "ooda": run,
            "n_proposals": len(self.proposals),
            "n_feedback": len(self.model_feedback),
            "model_feedback": self.model_feedback,
            "model_decisions": self.model_decisions,
            "analyze_tail": self.analyze_tail,
            "frozen_identity": self.model_planner.verify_adapter_identity(),
            "proposals": [p.to_dict() for p in self.proposals],
            "integration_matrix": self.executor.integration_matrix(),
            "canonical_runtime": True,
            "gpu_inference": False,
            "bounded_session_autonomy": True,
        }
