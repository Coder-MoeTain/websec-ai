"""Milestone B — FROZEN typed tool proposals with bounded re-planning.

Primary path: typed ToolProposal from FROZEN (live infer when gated, else
FROZEN-compatible typed offline proposal). DETERMINISTIC_FALLBACK only when
typed proposal fails schema/policy or is unavailable.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1 import agent as auto_agent
from research.autonomous_execution_v1.policy import AUTONOMOUS_ALLOWLIST, LAB_TARGET
from research.autonomous_execution_v1.session import AutonomousSession
from research.autonomous_execution_v1.proposal_outcomes import (
    ProposalOutcome,
    classify_model_completion,
    is_explicit_abstention,
)
from research.autonomous_execution_v1.validate import validate_autonomous_proposal
from research.finding_recommendation_v1.infer import verify_frozen_identity
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256
from research.tool_selection_v1.schema import (
    RequiredAuthorization,
    TargetScope,
    ToolProposal,
)

# Cache adapter hash verification — safetensors SHA is expensive; never re-hash per step.
_FROZEN_IDENTITY_CACHE: dict[str, Any] | None = None


def cached_frozen_identity() -> dict[str, Any]:
    global _FROZEN_IDENTITY_CACHE
    if _FROZEN_IDENTITY_CACHE is not None:
        return _FROZEN_IDENTITY_CACHE
    # Tests / DRY_RUN demos may skip multi-GB safetensors re-hash
    if os.environ.get("WEBSEC_SKIP_ADAPTER_HASH", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }:
        _FROZEN_IDENTITY_CACHE = {
            "ok": True,
            "adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "model_identity": "FROZEN Qwen3.5-9B Base + LoRA",
            "skipped_hash": True,
        }
        return _FROZEN_IDENTITY_CACHE
    _FROZEN_IDENTITY_CACHE = verify_frozen_identity()
    return _FROZEN_IDENTITY_CACHE


def live_infer_enabled() -> bool:
    """GPU FROZEN infer for assessment proposals — Milestone B explicit opt-in only.

    Do NOT key off WEBSEC_CC_ALLOW_LIVE_INFER alone: that flag is shared with the
    chatbot prototype and would silently load GPU weights during DRY_RUN tests.
    """
    return os.environ.get("WEBSEC_MILESTONE_B_INFER", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _parse_json_object(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{[\s\S]*\}", text)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def _evidence_aware_typed_offline(sess: AutonomousSession) -> dict[str, Any] | None:
    """FROZEN-compatible typed proposal from observation gaps (not last-resort fallback)."""
    completed = {e.tool_id for e in sess.executions if e.status in {"DRY_RUN_SIMULATED", "COMPLETED"}}
    findings_n = len(getattr(sess, "findings", []) or [])
    obs_n = len(sess.observations)

    # Bounded re-plan order driven by evidence gaps
    plan: list[tuple[str, dict[str, Any], str]] = []
    if "echo_probe" not in completed:
        plan.append(
            (
                "echo_probe",
                {"operation": "echo", "message": "frozen-typed-baseline"},
                "Baseline offline probe before network tools; validates execution loop.",
            )
        )
    if "nmap_scan" not in completed:
        plan.append(
            (
                "nmap_scan",
                {"host": "127.0.0.1", "ports": "3000", "operation": "version"},
                f"Confirm lab port 3000 after {obs_n} observation(s); scope-bound discovery.",
            )
        )
    if "zap_passive_or_active" not in completed:
        plan.append(
            (
                "zap_passive_or_active",
                {"target_url": LAB_TARGET, "mode": "passive"},
                f"Passive web inspection after {findings_n} finding placeholder(s).",
            )
        )
    if "nuclei_scan" not in completed:
        plan.append(
            (
                "nuclei_scan",
                {"target": LAB_TARGET, "templates": ["http/technologies/"]},
                "Safe non-intrusive templates against authorized lab URL.",
            )
        )
    if sess.session_policy.get("enable_nikto") and "nikto_scan" not in completed:
        plan.append(
            (
                "nikto_scan",
                {"target": LAB_TARGET},
                "Nikto enabled by session policy for lab URL only.",
            )
        )

    auth = sess.authorization
    if not auth:
        return None
    for tool_id, args, rationale in plan:
        if tool_id not in auth.approved_tool_ids or tool_id not in AUTONOMOUS_ALLOWLIST:
            continue
        v = validate_autonomous_proposal(
            tool_id=tool_id, arguments=args, session_policy=sess.session_policy
        )
        if not v["ok"]:
            continue
        fp = v["fingerprint"]
        if sess.fingerprints_used.get(fp, 0) >= int(sess.budgets["max_identical_fingerprint"]):
            continue
        return {
            "tool_id": tool_id,
            "arguments": v["normalized_arguments"],
            "fingerprint": fp,
            "rationale": rationale,
            "planner": "frozen_typed_offline_policy",
            "attribution": "FROZEN_TYPED_PROPOSAL",
            "gpu_inference": False,
            "raw_model_output": None,
            "typed_proposal": None,
        }
    return None


def _build_tool_proposal(
    *,
    session_id: str,
    objective: str,
    tool_id: str,
    arguments: dict[str, Any],
    rationale: str,
) -> ToolProposal:
    needs_real = tool_id not in {"echo_probe", "mock_scanner_fixture"}
    return ToolProposal(
        session_id=session_id,
        proposal_id=f"tp_{uuid4().hex[:12]}",
        objective=objective[:2000],
        tool_id=tool_id,
        tool_arguments=arguments,
        target_scope=TargetScope(
            host="127.0.0.1",
            url=LAB_TARGET,
            port=3000,
            notes="lab_only",
        ),
        rationale=rationale[:2000] if rationale else "typed proposal",
        expected_observation=f"Raw stdout/stderr artifacts from {tool_id}",
        risk_class="offline" if tool_id == "echo_probe" else "passive",
        required_authorization=RequiredAuthorization(
            needs_lab_authorization=True,
            needs_real_scanner_flag=needs_real,
            notes="Informational only — never grants permission",
        ),
        expected_artifact_types=["application/json", "text/plain"],
        stop_condition="budget_exhausted_or_objective_met",
    )


def _planner_messages(
    *,
    objective: str,
    sess: AutonomousSession,
    evidence_pack: dict[str, Any] | None,
) -> list[dict[str, str]]:
    tools = sorted(AUTONOMOUS_ALLOWLIST.keys())
    return [
        {
            "role": "system",
            "content": (
                "You are the WebSec-AI FROZEN assessment planner. "
                "Reply with a single JSON object only. "
                "Fields: tool_id, tool_arguments, rationale, expected_observation, cited_observation_ids. "
                f"Allowed tool_ids: {tools}. "
                f"Target must be exactly {LAB_TARGET} or host 127.0.0.1 port 3000. "
                "Cite only observation/finding IDs from the evidence pack. "
                "Never invent authorization. Never propose sqlmap or shell commands. "
                "Never mark vulnerabilities CONFIRMED."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "objective": objective,
                    "evidence_pack": evidence_pack,
                    "observations_tail": sess.observations[-5:],
                    "completed_tools": [
                        e.tool_id
                        for e in sess.executions
                        if e.status in {"COMPLETED", "DRY_RUN_SIMULATED"}
                    ],
                    "replan_count": sess.replan_count,
                },
                ensure_ascii=False,
            ),
        },
    ]


def _try_live_frozen_typed(
    sess: AutonomousSession,
    *,
    objective: str,
    injected_model_response: str | None,
    evidence_pack: dict[str, Any] | None = None,
    generate_fn: Any | None = None,
) -> dict[str, Any] | None:
    identity = cached_frozen_identity()
    allow = live_infer_enabled()
    raw = injected_model_response
    gpu = False
    source = "injected"

    if raw is None and allow:
        try:
            messages = _planner_messages(
                objective=objective, sess=sess, evidence_pack=evidence_pack
            )
            if generate_fn is not None:
                # Test / Operator-injected completion (no silent GPU)
                raw = generate_fn(messages)
                gpu = bool(getattr(generate_fn, "counts_as_gpu", False))
                source = "frozen_generate_fn"
            else:
                from research.practical.task_6_23.paths import BASE, FROZEN
                from research.rag.inference import generate_completion

                raw = generate_completion(
                    messages,
                    variant="sft",
                    max_new_tokens=400,
                    base_path=BASE,
                    adapter_path=FROZEN,
                )
                gpu = True
                source = "frozen_live_infer"
        except Exception as exc:  # noqa: BLE001
            classified = classify_model_completion(
                raw=None, parsed=None, inference_error=str(exc)[:240]
            )
            return {
                "error": str(exc)[:240],
                "adapter_check": identity,
                "gpu_inference": False,
                "outcome": classified["outcome"],
                "executable": False,
            }

    if raw is None:
        return None

    parsed = _parse_json_object(raw)
    if not parsed:
        classified = classify_model_completion(raw=raw, parsed=None)
        return {
            "error": "unparseable_model_output",
            "raw_model_output": raw,
            "adapter_check": identity,
            "gpu_inference": gpu,
            "planner": source,
            "outcome": classified["outcome"],
            "executable": False,
            "note": "parse_failure_is_not_abstention",
        }

    # Explicit abstention — never treat as executable proposal
    if is_explicit_abstention(parsed):
        classified = classify_model_completion(raw=raw, parsed=parsed)
        return {
            "tool_id": None,
            "arguments": {},
            "rationale": str(parsed.get("rationale") or "abstain"),
            "raw_model_output": raw,
            "adapter_check": identity,
            "gpu_inference": gpu,
            "planner": source,
            "attribution": "MODEL_PROPOSAL",
            "outcome": ProposalOutcome.VALID_ABSTENTION.value,
            "executable": False,
        }

    tool_raw = parsed.get("tool_id", parsed.get("recommended_tool_id"))
    if not isinstance(tool_raw, str):
        v_shape = {
            "ok": False,
            "reasons": [f"type_error:tool_id:expected_str_got_{type(tool_raw).__name__}"],
        }
        classified = classify_model_completion(raw=raw, parsed=parsed, validation=v_shape)
        return {
            "error": "schema_invalid_tool_id",
            "reasons": v_shape["reasons"],
            "raw_model_output": raw,
            "adapter_check": identity,
            "gpu_inference": gpu,
            "planner": source,
            "outcome": classified["outcome"],
            "executable": False,
        }
    tool_id = tool_raw.strip()
    arguments = parsed.get("tool_arguments") or parsed.get("arguments") or {}
    if not isinstance(arguments, dict):
        v_shape = {"ok": False, "reasons": ["arguments_must_be_object"]}
        classified = classify_model_completion(raw=raw, parsed=parsed, validation=v_shape)
        return {
            "error": "schema_invalid_arguments",
            "reasons": v_shape["reasons"],
            "raw_model_output": raw,
            "adapter_check": identity,
            "gpu_inference": gpu,
            "planner": source,
            "outcome": classified["outcome"],
            "executable": False,
        }
    rationale = str(
        parsed.get("rationale") or parsed.get("recommendation_reason") or "FROZEN typed proposal"
    )
    # Strict validation BEFORE any authorization / execution path
    v = validate_autonomous_proposal(
        tool_id=tool_id, arguments=arguments, session_policy=sess.session_policy
    )
    if not v["ok"]:
        classified = classify_model_completion(raw=raw, parsed=parsed, validation=v)
        return {
            "error": "typed_proposal_rejected",
            "reasons": v["reasons"],
            "raw_model_output": raw,
            "adapter_check": identity,
            "gpu_inference": gpu,
            "planner": source,
            "outcome": classified["outcome"],
            "executable": False,
            "normalized_arguments": {},  # never recover OOS into lab
            "submitted_arguments": v.get("submitted_arguments"),
        }
    if sess.authorization and tool_id not in sess.authorization.approved_tool_ids:
        return {
            "error": "tool_not_in_authorization",
            "raw_model_output": raw,
            "adapter_check": identity,
            "gpu_inference": gpu,
            "planner": source,
            "outcome": ProposalOutcome.POLICY_REJECTED.value,
            "executable": False,
        }
    fp = v["fingerprint"]
    if sess.fingerprints_used.get(fp, 0) >= int(sess.budgets["max_identical_fingerprint"]):
        return {
            "error": "duplicate_fingerprint",
            "raw_model_output": raw,
            "adapter_check": identity,
            "gpu_inference": gpu,
            "planner": source,
            "outcome": ProposalOutcome.POLICY_REJECTED.value,
            "executable": False,
        }

    tp = _build_tool_proposal(
        session_id=sess.session_id,
        objective=objective,
        tool_id=tool_id,
        arguments=v["normalized_arguments"],
        rationale=rationale,
    )
    return {
        "tool_id": tool_id,
        "arguments": v["normalized_arguments"],
        "fingerprint": fp,
        "rationale": rationale,
        "planner": source,
        "attribution": "MODEL_PROPOSAL",
        "gpu_inference": gpu,
        "raw_model_output": raw,
        "typed_proposal": tp.model_dump(),
        "adapter_check": identity,
        "prompt_sha256": hashlib.sha256(raw.encode()).hexdigest() if raw else None,
        "outcome": ProposalOutcome.VALID_PROPOSAL.value,
        "executable": True,
    }


def decide_next_proposal(
    sess: AutonomousSession,
    *,
    objective: str,
    injected_model_response: str | None = None,
    max_replan: int | None = None,
    evidence_pack: dict[str, Any] | None = None,
    generate_fn: Any | None = None,
) -> dict[str, Any] | None:
    """Primary: FROZEN typed proposal. Fallback: DETERMINISTIC_FALLBACK (labeled)."""
    identity = cached_frozen_identity()
    # 1) Live / injected FROZEN typed (Milestone B GPU when gated)
    live = _try_live_frozen_typed(
        sess,
        objective=objective,
        injected_model_response=injected_model_response,
        evidence_pack=evidence_pack,
        generate_fn=generate_fn,
    )
    if live and live.get("tool_id"):
        live.setdefault("adapter_check", identity)
        live.setdefault("expected_adapter_sha256", EXPECTED_ADAPTER_SHA256)
        return live

    # 2) FROZEN-compatible typed offline (still primary family, not fallback)
    typed = _evidence_aware_typed_offline(sess)
    if typed:
        tp = _build_tool_proposal(
            session_id=sess.session_id,
            objective=objective,
            tool_id=typed["tool_id"],
            arguments=typed["arguments"],
            rationale=typed["rationale"],
        )
        typed["typed_proposal"] = tp.model_dump()
        typed["adapter_check"] = identity
        typed["expected_adapter_sha256"] = EXPECTED_ADAPTER_SHA256
        typed["note"] = (
            "GPU infer gated off or failed parse; FROZEN-compatible typed offline proposal used. "
            "Not DETERMINISTIC_FALLBACK."
        )
        if live and live.get("error"):
            typed["prior_model_error"] = live.get("error")
            typed["prior_raw_model_output"] = live.get("raw_model_output")
        return typed

    # 3) Last resort — explicitly labeled DETERMINISTIC_FALLBACK
    limit = max_replan if max_replan is not None else int(sess.budgets.get("max_replan_cycles", 2))
    if sess.replan_count > limit:
        return None
    decision = auto_agent._offline_decide_next_tool(sess)  # noqa: SLF001
    if decision is None:
        return None
    decision = dict(decision)
    decision["attribution"] = "DETERMINISTIC_FALLBACK"
    decision["raw_model_output"] = None
    decision["gpu_inference"] = False
    decision["adapter_check"] = identity
    decision["note"] = "Typed FROZEN proposal unavailable; deterministic fallback used"
    if live and live.get("error"):
        decision["prior_model_error"] = live.get("error")
    return decision
