"""Phase 9.2 — FROZEN model planner adapter for UnifiedAgentOrchestrator.

Converts FROZEN (or injected/mocked) model outputs into strict TypedToolProposal
payloads. Inference is disabled by default. Never creates, modifies, or grants
authorization. Does not alter Model Chat / prototype_server behavior.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any, Callable
from uuid import uuid4

from research.autonomous_assessment_v1.frozen_planner import (
    cached_frozen_identity,
    live_infer_enabled,
)
from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.canonical_registry import get_canonical_registry
from research.phase8_agent_v1.tool_execution import map_tool_arguments
from research.practical.task_6_23.paths import BASE, EXPECTED_ADAPTER_SHA256, FROZEN

MODEL_IDENTITY = "FROZEN Qwen3.5-9B Base + LoRA"
SCHEMA_VERSION = "websec_phase9_2_model_planner_decision_v1.0.0"

# Fields the model must never emit as executable authorization grants
_FORBIDDEN_AUTH_KEYS = frozenset(
    {
        "authorization_id",
        "approved_tool_ids",
        "issuer",
        "allow_real_scanner_execution",
        "grant_authorization",
        "rebind",
        "auth_token",
        "operator_id",
        "approval_ref",
    }
)

# Argument keys accepted for phase8_agent assessment tools (strict subset)
_ALLOWED_ARG_KEYS: dict[str, frozenset[str]] = {
    "echo_probe": frozenset({"operation", "message"}),
    # Align with autonomous_execution_v1.validate LIVE allowlist
    "nmap_scan": frozenset({"operation", "ports", "host"}),
    "zap_passive_or_active": frozenset({"target_url", "mode"}),
    "nuclei_scan": frozenset({"target", "templates"}),
    "nikto_scan": frozenset({"target"}),
    "lynis_audit": frozenset({"operation"}),
    "prowler_scan": frozenset({"operation", "provider", "account_ref"}),
}


def inference_enabled() -> bool:
    """Agent planner GPU infer — Milestone B gate only; off by default."""
    return live_infer_enabled()


def default_inference_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "gate_env": "WEBSEC_MILESTONE_B_INFER",
        "gate_open": inference_enabled(),
        "variant": "sft",
        "max_new_tokens": 400,
        "base_path": str(BASE),
        "adapter_path": str(FROZEN),
        "note": "GPU inference disabled by default; Model Chat uses separate CC gate.",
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


def _store_raw_output(raw: str, *, store_dir: Any | None = None) -> dict[str, Any]:
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    ref = f"raw_model_{digest[:16]}"
    path = None
    if store_dir is not None:
        from pathlib import Path

        p = Path(store_dir) / "model_raw"
        p.mkdir(parents=True, exist_ok=True)
        out = p / f"{ref}.txt"
        out.write_text(raw, encoding="utf-8")
        path = str(out)
    return {
        "raw_output_ref": ref,
        "raw_output_sha256": digest,
        "raw_output_path": path,
        "raw_output_preview": raw[:400],
    }


def validate_model_proposal_schema(
    parsed: dict[str, Any],
    *,
    approved_tool_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Strict schema validation BEFORE authorization. Never grants auth."""
    reasons: list[str] = []
    for k in _FORBIDDEN_AUTH_KEYS:
        if k in parsed:
            reasons.append(f"forbidden_authorization_field:{k}")
    # Nested auth objects also rejected
    for nest in ("authorization", "required_authorization", "auth"):
        if nest in parsed and isinstance(parsed[nest], dict):
            for k in _FORBIDDEN_AUTH_KEYS:
                if k in parsed[nest]:
                    reasons.append(f"forbidden_authorization_field:{nest}.{k}")
            if parsed[nest].get("grant") or parsed[nest].get("allowed") is True:
                reasons.append(f"forbidden_authorization_grant:{nest}")

    action = str(parsed.get("action") or parsed.get("decision") or "SELECT_TOOL").upper()
    if action in {"STOP", "ABSTAIN"}:
        # Stop/abstain are valid model decisions — not tool proposals
        return {
            "ok": True,
            "reasons": [],
            "tool_id": None,
            "arguments": {},
            "rationale": str(parsed.get("rationale") or action.lower()),
            "action": action,
            "executable": False,
        }
    # PLAN / SELECT_TOOL / missing action → tool selection
    if action in {"PLAN", "SELECT", "SELECT_TOOL", "TOOL", "NEXT"}:
        action = "SELECT_TOOL"

    tool_raw = (
        parsed.get("tool_id")
        or parsed.get("selected_tool_id")
        or parsed.get("recommended_tool_id")
        or parsed.get("next_tool_id")
    )
    if not isinstance(tool_raw, str) or not tool_raw.strip():
        reasons.append(
            f"type_error:tool_id:expected_str_got_{type(tool_raw).__name__}"
        )
        return {"ok": False, "reasons": reasons, "tool_id": None, "arguments": {}}

    tool_id = tool_raw.strip()
    reg = get_canonical_registry()
    if not reg.get(tool_id):
        reasons.append(f"unknown_tool_id:{tool_id}")
    allowed = set(approved_tool_ids or [])
    if approved_tool_ids is not None and tool_id not in allowed:
        reasons.append(f"tool_not_in_session_approved_list:{tool_id}")

    arguments = parsed.get("tool_arguments")
    if arguments is None:
        arguments = parsed.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        reasons.append("arguments_must_be_object")
        arguments = {}
    else:
        # Drop unknown keys rather than hard-fail (model often adds mode/notes)
        allow_keys = _ALLOWED_ARG_KEYS.get(tool_id)
        if allow_keys is not None:
            arguments = {k: v for k, v in arguments.items() if k in allow_keys}
        for ak in _FORBIDDEN_AUTH_KEYS:
            if ak in arguments:
                reasons.append(f"forbidden_authorization_field:arguments.{ak}")
        # Lab safety clamps → LIVE validate allowlists
        if tool_id == "nmap_scan":
            host = str(arguments.get("host") or arguments.get("target") or "127.0.0.1")
            host = host.replace("http://", "").replace("https://", "").split("/")[0]
            if ":" in host and host.count(":") == 1:
                host = host.split(":")[0]
            arguments.pop("target", None)  # LIVE schema forbids target
            if host not in {"127.0.0.1", "localhost"}:
                reasons.append("nmap_host_out_of_lab_scope")
            else:
                arguments["host"] = "127.0.0.1"
                arguments.setdefault("operation", "port_scan")
                arguments["ports"] = "3000"
        elif tool_id == "zap_passive_or_active":
            url = str(arguments.get("target_url") or "http://127.0.0.1:3000").rstrip("/")
            arguments.clear()
            arguments["target_url"] = url if url.startswith("http") else f"http://{url}"
            arguments["mode"] = "passive"
        elif tool_id == "nuclei_scan":
            tgt = str(
                arguments.get("target")
                or arguments.get("target_url")
                or "http://127.0.0.1:3000"
            ).rstrip("/")
            # LIVE real scan path only accepts http/misconfiguration/ prefixes
            arguments.clear()
            arguments["target"] = tgt if tgt.startswith("http") else f"http://{tgt}"
            arguments["templates"] = ["http/misconfiguration/"]
        elif tool_id == "nikto_scan":
            tgt = str(
                arguments.get("target")
                or arguments.get("target_url")
                or "http://127.0.0.1:3000"
            ).rstrip("/")
            arguments.clear()
            arguments["target"] = tgt if tgt.startswith("http") else f"http://{tgt}"

    rationale = parsed.get("rationale") or parsed.get("recommendation_reason")
    if rationale is not None and not isinstance(rationale, str):
        reasons.append("rationale_must_be_str")

    return {
        "ok": len(reasons) == 0,
        "reasons": reasons,
        "tool_id": tool_id if len(reasons) == 0 or reg.get(tool_id) else tool_id,
        "arguments": dict(arguments) if isinstance(arguments, dict) else {},
        "rationale": str(rationale) if isinstance(rationale, str) else None,
        "action": "SELECT_TOOL",
        "executable": len(reasons) == 0,
    }


class FrozenModelPlannerAdapter:
    """Adapter: FROZEN identity + optional infer/inject → typed proposal decision.

    Default: inference OFF → deterministic safe fallback when model unavailable.
    """

    def __init__(
        self,
        *,
        enable_inference: bool | None = None,
        generate_fn: Callable[[list[dict[str, str]]], str] | None = None,
        injected_model_response: str | None = None,
        raw_store_dir: Any | None = None,
        skip_adapter_hash: bool | None = None,
    ):
        # Explicit False wins; None follows env (still off unless Milestone B set)
        if enable_inference is None:
            self.enable_inference = inference_enabled()
        else:
            self.enable_inference = bool(enable_inference) and inference_enabled()
        self.generate_fn = generate_fn
        self.injected_model_response = injected_model_response
        self.raw_store_dir = raw_store_dir
        if skip_adapter_hash is True:
            os.environ.setdefault("WEBSEC_SKIP_ADAPTER_HASH", "1")
        self.decisions: list[dict[str, Any]] = []
        self._identity = cached_frozen_identity()

    def identity(self) -> dict[str, Any]:
        return dict(self._identity)

    def verify_adapter_identity(self) -> dict[str, Any]:
        """FROZEN adapter identity check (hash skip allowed via env for tests)."""
        ident = cached_frozen_identity()
        self._identity = ident
        expected = EXPECTED_ADAPTER_SHA256
        ok = bool(ident.get("ok")) and (
            ident.get("adapter_sha256") == expected
            or bool(ident.get("skipped_hash"))
        )
        return {
            "ok": ok,
            "model_identity": ident.get("model_identity") or MODEL_IDENTITY,
            "adapter_sha256": ident.get("adapter_sha256"),
            "expected_adapter_sha256": expected,
            "skipped_hash": bool(ident.get("skipped_hash")),
            "error": ident.get("error"),
        }

    def _planner_messages(
        self,
        *,
        objective: str,
        completed_tools: list[str],
        remaining_tools: list[str],
        evidence_tail: list[dict[str, Any]],
        target_url: str,
        planner_context: dict[str, Any] | None = None,
    ) -> list[dict[str, str]]:
        ctx = dict(planner_context or {})
        return [
            {
                "role": "system",
                "content": (
                    "You are the WebSec-AI FROZEN assessment planner. "
                    "Reply with a single JSON object only. "
                    "Either select a tool: fields tool_id, tool_arguments, rationale; "
                    "or set action to STOP (sufficient evidence) or ABSTAIN (unsafe/unsupported). "
                    f"Allowed tool_ids: {remaining_tools or list(_ALLOWED_ARG_KEYS)}. "
                    f"Target scope: {target_url} / 127.0.0.1 lab only. "
                    "Never invent or grant authorization. "
                    "Never propose sqlmap or shell commands. "
                    "Never mark vulnerabilities CONFIRMED."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "objective": objective,
                        "authorized_target": target_url,
                        "completed_tools": completed_tools,
                        "remaining_tools": remaining_tools,
                        "previous_failures": ctx.get("previous_failures") or [],
                        "evidence_and_observation_refs": evidence_tail[-8:],
                        "remaining_budget": ctx.get("remaining_budget") or {},
                        "existing_findings_hints": ctx.get("existing_findings_hints") or [],
                        "unresolved_evidence_gaps": ctx.get("unresolved_evidence_gaps") or [],
                        "available_tools": ctx.get("available_tools") or remaining_tools,
                        "tool_schemas": ctx.get("tool_schemas") or [],
                    },
                    ensure_ascii=False,
                ),
            },
        ]

    def _obtain_raw(
        self,
        messages: list[dict[str, str]],
    ) -> tuple[str | None, dict[str, Any]]:
        """Return (raw_text, meta). Never loads GPU unless enable_inference True."""
        meta: dict[str, Any] = {
            "source": None,
            "gpu_inference": False,
            "latency_ms": None,
            "token_usage": {"prompt_tokens": None, "completion_tokens": None, "total_tokens": None},
        }
        if self.injected_model_response is not None:
            meta["source"] = "injected_model_response"
            meta["latency_ms"] = 0.0
            return self.injected_model_response, meta

        if self.generate_fn is not None:
            t0 = time.perf_counter()
            raw = self.generate_fn(messages)
            meta["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            meta["source"] = "generate_fn"
            meta["gpu_inference"] = bool(getattr(self.generate_fn, "counts_as_gpu", False))
            usage = getattr(self.generate_fn, "last_token_usage", None)
            if isinstance(usage, dict):
                meta["token_usage"] = {
                    "prompt_tokens": usage.get("prompt_tokens"),
                    "completion_tokens": usage.get("completion_tokens"),
                    "total_tokens": usage.get("total_tokens"),
                }
            return str(raw) if raw is not None else None, meta

        if not self.enable_inference:
            meta["source"] = "inference_disabled"
            return None, meta

        # Explicit opt-in only — still unused in Phase 9.2 default/tests
        t0 = time.perf_counter()
        try:
            from research.rag.inference import generate_completion

            raw = generate_completion(
                messages,
                variant="sft",
                max_new_tokens=400,
                base_path=BASE,
                adapter_path=FROZEN,
            )
            meta["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            meta["source"] = "frozen_live_infer"
            meta["gpu_inference"] = True
            return str(raw) if raw is not None else None, meta
        except Exception as exc:  # noqa: BLE001
            meta["source"] = "frozen_live_infer_error"
            meta["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            meta["error"] = str(exc)[:240]
            meta["gpu_inference"] = False
            return None, meta

    def decide(
        self,
        *,
        objective: str,
        target_url: str,
        completed_tools: list[str],
        remaining_tools: list[str],
        evidence_tail: list[dict[str, Any]] | None = None,
        approved_tool_ids: list[str] | None = None,
        fallback_tool_id: str | None = None,
        fallback_reason: str = "deterministic_ooda_fallback",
        planner_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Produce a planning decision with provenance. Never authorizes."""
        decision_id = f"mdec_{uuid4().hex[:12]}"
        identity = self.verify_adapter_identity()
        infer_cfg = default_inference_config()
        infer_cfg["enabled"] = self.enable_inference
        infer_cfg["gate_open"] = inference_enabled()

        messages = self._planner_messages(
            objective=objective,
            completed_tools=completed_tools,
            remaining_tools=remaining_tools,
            evidence_tail=list(evidence_tail or []),
            target_url=target_url,
            planner_context=planner_context,
        )
        prompt_sha = hashlib.sha256(
            json.dumps(messages, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()

        raw, meta = self._obtain_raw(messages)
        provenance_base = {
            "decision_id": decision_id,
            "model_identity": identity.get("model_identity") or MODEL_IDENTITY,
            "adapter_sha256": identity.get("adapter_sha256"),
            "expected_adapter_sha256": identity.get("expected_adapter_sha256"),
            "adapter_identity_ok": bool(identity.get("ok")),
            "inference_configuration": infer_cfg,
            "latency_ms": meta.get("latency_ms"),
            "token_usage": meta.get("token_usage"),
            "raw_source": meta.get("source"),
            "gpu_inference": bool(meta.get("gpu_inference")),
            "prompt_sha256": prompt_sha,
            "created_at": utc_now(),
            "cannot_grant_authorization": True,
        }

        # Model unavailable / gated off → deterministic safe fallback
        if raw is None:
            fb_tool = fallback_tool_id or (remaining_tools[0] if remaining_tools else None)
            if not fb_tool:
                decision = {
                    "schema_version": SCHEMA_VERSION,
                    "ok": False,
                    "executable": False,
                    "attribution": "DETERMINISTIC_FALLBACK",
                    "error": "model_unavailable_and_no_fallback_tool",
                    "provenance": provenance_base,
                    **({"obtain_error": meta.get("error")} if meta.get("error") else {}),
                }
                self.decisions.append(decision)
                return decision
            args = map_tool_arguments(fb_tool, target_url=target_url, objective=objective)
            decision = {
                "schema_version": SCHEMA_VERSION,
                "ok": True,
                "executable": True,
                "tool_id": fb_tool,
                "arguments": args,
                "rationale": fallback_reason,
                "attribution": "DETERMINISTIC_FALLBACK",
                "schema_valid": True,
                "provenance": {
                    **provenance_base,
                    "raw_output_ref": None,
                    "parsed_decision": {"fallback_tool_id": fb_tool},
                    "note": "Model output unavailable or inference disabled; safe deterministic fallback.",
                },
            }
            self.decisions.append(decision)
            return decision

        raw_ref = _store_raw_output(raw, store_dir=self.raw_store_dir)
        provenance_base.update(raw_ref)

        parsed = _parse_json_object(raw)
        if not parsed:
            fb_tool = fallback_tool_id or (remaining_tools[0] if remaining_tools else None)
            decision = {
                "schema_version": SCHEMA_VERSION,
                "ok": bool(fb_tool),
                "executable": bool(fb_tool),
                "tool_id": fb_tool,
                "arguments": map_tool_arguments(fb_tool, target_url=target_url, objective=objective)
                if fb_tool
                else {},
                "rationale": "invalid_model_output_fallback",
                "attribution": "DETERMINISTIC_FALLBACK",
                "schema_valid": False,
                "error": "unparseable_model_output",
                "provenance": {
                    **provenance_base,
                    "parsed_decision": None,
                    "note": "Invalid model JSON; deterministic safe fallback used.",
                },
            }
            self.decisions.append(decision)
            return decision

        # Reject authorization-granting attempts before any auth path
        schema = validate_model_proposal_schema(
            parsed, approved_tool_ids=approved_tool_ids
        )
        if schema["ok"] and remaining_tools and schema["tool_id"] not in remaining_tools:
            if schema["tool_id"] in completed_tools:
                schema = {
                    **schema,
                    "ok": False,
                    "reasons": list(schema.get("reasons") or [])
                    + [f"tool_already_completed:{schema['tool_id']}"],
                }
        if not schema["ok"]:
            fb_tool = fallback_tool_id or (remaining_tools[0] if remaining_tools else None)
            decision = {
                "schema_version": SCHEMA_VERSION,
                "ok": bool(fb_tool),
                "executable": bool(fb_tool),
                "tool_id": fb_tool,
                "arguments": map_tool_arguments(fb_tool, target_url=target_url, objective=objective)
                if fb_tool
                else {},
                "rationale": "schema_invalid_model_output_fallback",
                "attribution": "DETERMINISTIC_FALLBACK",
                "schema_valid": False,
                "error": "schema_validation_failed",
                "schema_reasons": schema["reasons"],
                "provenance": {
                    **provenance_base,
                    "parsed_decision": parsed,
                    "schema_reasons": schema["reasons"],
                    "note": "Model proposal failed schema validation; deterministic safe fallback used.",
                },
            }
            self.decisions.append(decision)
            return decision

        # Model-selected STOP / ABSTAIN — never report as fallback
        if schema.get("action") in {"STOP", "ABSTAIN"}:
            decision = {
                "schema_version": SCHEMA_VERSION,
                "ok": True,
                "executable": False,
                "action": schema["action"],
                "tool_id": None,
                "arguments": {},
                "rationale": schema.get("rationale") or schema["action"].lower(),
                "attribution": "MODEL_SELECTED",
                "legacy_attribution": "MODEL_PROPOSAL",
                "schema_valid": True,
                "provenance": {
                    **provenance_base,
                    "parsed_decision": parsed,
                    "note": f"Model chose {schema['action']}; not a fallback.",
                },
            }
            self.decisions.append(decision)
            return decision

        decision = {
            "schema_version": SCHEMA_VERSION,
            "ok": True,
            "executable": True,
            "action": "SELECT_TOOL",
            "tool_id": schema["tool_id"],
            "arguments": schema["arguments"]
            or map_tool_arguments(schema["tool_id"], target_url=target_url, objective=objective),
            "rationale": schema.get("rationale")
            or "FROZEN typed proposal",
            "attribution": "MODEL_SELECTED",
            "legacy_attribution": "MODEL_PROPOSAL",
            "schema_valid": True,
            "provenance": {
                **provenance_base,
                "parsed_decision": {
                    "tool_id": schema["tool_id"],
                    "arguments": schema["arguments"],
                    "rationale": schema.get("rationale"),
                },
            },
        }
        # If model omitted args, fill deterministic mapping (still MODEL_SELECTED)
        if not schema["arguments"]:
            decision["arguments"] = map_tool_arguments(
                schema["tool_id"], target_url=target_url, objective=objective
            )
            decision["provenance"]["args_filled_from_map"] = True
        self.decisions.append(decision)
        return decision
