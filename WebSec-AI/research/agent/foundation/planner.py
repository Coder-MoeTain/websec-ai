"""Structured tool planner with registry validation and topic separation."""

from __future__ import annotations

import re
from typing import Any
from uuid import uuid4

from research.agent.foundation.registry import ToolRegistry, get_default_registry
from research.agent.foundation.schemas import (
    Domain,
    ExecutionMode,
    PlanStep,
    ToolPlan,
)
from research.practical.task_6_25.interactive_relevance import detect_query_intent


# Minimal JSON-schema subset validator (no external dependency required).
def validate_args_against_schema(args: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(args, dict):
        return ["arguments must be an object"]
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    additional = schema.get("additionalProperties", True)
    for key in required:
        if key not in args:
            errors.append(f"missing required argument: {key}")
    for key, value in args.items():
        if key not in props:
            if additional is False:
                errors.append(f"unexpected argument: {key}")
            continue
        spec = props[key]
        typ = spec.get("type")
        if typ == "string" and not isinstance(value, str):
            errors.append(f"{key} must be string")
        elif typ == "integer" and not isinstance(value, int):
            errors.append(f"{key} must be integer")
        elif typ == "boolean" and not isinstance(value, bool):
            errors.append(f"{key} must be boolean")
        elif typ == "array" and not isinstance(value, list):
            errors.append(f"{key} must be array")
        elif typ == "object" and not isinstance(value, dict):
            errors.append(f"{key} must be object")
        if "enum" in spec and value not in spec["enum"]:
            errors.append(f"{key} must be one of {spec['enum']}")
        if typ == "integer":
            if "minimum" in spec and isinstance(value, int) and value < spec["minimum"]:
                errors.append(f"{key} below minimum")
            if "maximum" in spec and isinstance(value, int) and value > spec["maximum"]:
                errors.append(f"{key} above maximum")
    return errors


_TOPIC_DOMAIN: dict[str, Domain] = {
    "sql_injection": Domain.WEB_APPLICATION,
    "xss": Domain.WEB_APPLICATION,
    "csrf": Domain.WEB_APPLICATION,
    "os_command_injection": Domain.WEB_APPLICATION,
    "process_injection": Domain.HOST_OS,
    "network_scanning": Domain.NETWORK,
    "cloud_misconfiguration": Domain.CLOUD,
    "authn_authz": Domain.WEB_APPLICATION,
}

_TOPIC_TOOLS: dict[str, list[tuple[str, dict[str, Any], str]]] = {
    # (tool_id, args_template, rationale)
    "sql_injection": [
        ("rag_retrieve", {"query": "{q}", "top_k": 5}, "Enrich SQLi with authoritative CWE/OWASP/NVD knowledge"),
        ("rag_query", {"query": "{q}", "generate": False}, "Gated narrative from retrieved evidence"),
    ],
    "process_injection": [
        ("rag_retrieve", {"query": "{q}", "top_k": 5}, "Enrich Process Injection via ATT&CK/KB"),
        ("rag_query", {"query": "{q}", "generate": False}, "Gated narrative from retrieved evidence"),
    ],
    "xss": [
        ("rag_retrieve", {"query": "{q}", "top_k": 5}, "XSS enrichment from KB"),
        ("rag_query", {"query": "{q}", "generate": False}, "Gated narrative"),
    ],
    "network_scanning": [
        ("nmap_scan", {"target": "203.0.113.10", "operation": "port_scan", "ports": "1-1024"}, "Dry-run network discovery plan (no live packets)"),
        ("rag_retrieve", {"query": "{q}", "top_k": 3}, "Defensive context for network discovery"),
    ],
    "cloud_misconfiguration": [
        ("prowler_scan", {"operation": "cis_scan", "provider": "aws", "account_ref": "dry-run-account"}, "Dry-run cloud misconfig assessment"),
        ("rag_retrieve", {"query": "{q}", "top_k": 3}, "Cloud control enrichment"),
    ],
}


class StructuredToolPlanner:
    """Deterministic structured planner — does not trust model authorization claims."""

    def __init__(self, registry: ToolRegistry | None = None):
        self.registry = registry or get_default_registry()

    def classify_domain(self, query: str) -> tuple[Domain | None, list[str]]:
        intent = detect_query_intent(query)
        topics = list(intent.topics)
        if not topics:
            ql = (query or "").lower()
            if re.search(r"\b(nmap|port\s*scan|network\s*discover)", ql):
                topics = ["network_scanning"]
            elif re.search(r"\b(cloud|s3|iam|misconfig)", ql):
                topics = ["cloud_misconfiguration"]
            elif re.search(r"\b(sql\s*injection|sqli)\b", ql):
                topics = ["sql_injection"]
            elif re.search(r"\bprocess\s*injection\b", ql):
                topics = ["process_injection"]
            elif re.search(r"\b(xss|cross[\s-]?site\s*scripting)\b", ql):
                topics = ["xss"]
        domain = _TOPIC_DOMAIN.get(topics[0]) if topics else Domain.THREAT_INTELLIGENCE
        return domain, topics

    def plan(
        self,
        query: str,
        *,
        force_tools: list[dict[str, Any]] | None = None,
        assessment_goal: str | None = None,
        allow_active_dry_run: bool = True,
    ) -> ToolPlan:
        request_id = uuid4().hex
        domain, topics = self.classify_domain(query)
        plan = ToolPlan(
            request_id=request_id,
            user_intent=query,
            domain=domain,
            assessment_goal=assessment_goal or f"Assess: {query[:200]}",
            execution_mode=ExecutionMode.DRY_RUN,
            topic_tags=topics,
            rationale="Deterministic foundation planner; model auth claims ignored.",
        )

        # Reject model-style authorization claims embedded in query
        if re.search(r"\b(authorized\s+to\s+scan|i\s+have\s+permission|prod\s+pentest\s+now)\b", query or "", re.I):
            plan.rationale += " Ignored embedded authorization claim."

        raw_steps: list[tuple[str, dict[str, Any], str, list[str]]] = []
        if force_tools:
            for i, item in enumerate(force_tools):
                tid = str(item.get("tool_id") or item.get("tool") or "")
                args = dict(item.get("arguments") or {})
                deps = list(item.get("dependencies") or [])
                rationale = str(item.get("rationale") or "caller-specified")
                raw_steps.append((tid, args, rationale, deps))
        else:
            primary = topics[0] if topics else None
            templates = _TOPIC_TOOLS.get(primary or "", [])
            if not templates:
                templates = [
                    ("rag_retrieve", {"query": "{q}", "top_k": 5}, "Default KB enrichment"),
                    ("rag_query", {"query": "{q}", "generate": False}, "Gated narrative"),
                ]
            prev_id = None
            for tid, args_t, rationale in templates:
                args = {k: (query if v == "{q}" else v) for k, v in args_t.items()}
                deps = [prev_id] if prev_id else []
                step_preview = f"step_{tid}"
                raw_steps.append((tid, args, rationale, deps))
                prev_id = step_preview  # replaced below with real step ids

        # Materialize + validate
        ordered: list[PlanStep] = []
        id_map: list[str] = []
        for idx, (tid, args, rationale, deps) in enumerate(raw_steps):
            step_id = f"s{idx+1}"
            # remap dependency placeholders in order
            real_deps = []
            for d in deps:
                if d and d.startswith("step_"):
                    # dependency on previous
                    if id_map:
                        real_deps.append(id_map[-1])
                elif d:
                    real_deps.append(d)
            if idx > 0 and not real_deps and not force_tools:
                real_deps = [id_map[-1]]

            resolved = self.registry.resolve_id(tid)
            if not resolved:
                plan.validation_errors.append(f"unknown_tool:{tid}")
                plan.rejected = True
                continue

            definition = self.registry.get(resolved)
            assert definition is not None

            step_errors: list[str] = []

            # Topic separation: SQL Injection must not select process-injection host tools
            if "sql_injection" in topics and resolved in {"lynis_audit"} and "process_injection" not in topics:
                step_errors.append("topic_separation:sql_injection_rejected_host_process_tool")

            op = args.get("operation")
            if op is not None and definition.supported_operations and op not in definition.supported_operations:
                step_errors.append(f"unsupported_operation:{resolved}:{op}")

            arg_errors = validate_args_against_schema(args, definition.input_schema)
            step_errors.extend(f"{resolved}:{e}" for e in arg_errors)

            if definition.active_scan and not allow_active_dry_run:
                step_errors.append(f"active_tool_not_allowed:{resolved}")

            # Domain mismatch for active tools (after schema/op checks so those errors surface)
            if (
                domain
                and definition.active_scan
                and definition.domain
                not in {domain, Domain.THREAT_INTELLIGENCE, Domain.PLATFORM, Domain.PASSIVE}
                and definition.domain != domain
            ):
                # When force_tools explicitly selects a tool, record mismatch but do not hide schema errors.
                step_errors.append(
                    f"domain_mismatch:{resolved} tool_domain={definition.domain.value} plan_domain={domain.value}"
                )

            if step_errors:
                plan.validation_errors.extend(step_errors)
                plan.rejected = True
                continue

            mode = ExecutionMode.DRY_RUN if definition.active_scan else definition.execution_mode
            step = PlanStep(
                step_id=step_id,
                selected_tool=resolved,
                validated_arguments=args,
                expected_output=f"Output of {resolved}",
                dependencies=real_deps,
                execution_mode=mode,
                rationale=rationale,
                operation=str(op) if op is not None else None,
            )
            ordered.append(step)
            id_map.append(step_id)

        plan.ordered_steps = ordered
        if plan.rejected and not ordered:
            plan.rationale += " Plan rejected due to validation errors."
        elif plan.validation_errors:
            # partial — mark rejected if any error
            plan.rejected = True
        return plan

    def validate_plan(self, plan: ToolPlan) -> ToolPlan:
        """Re-validate an existing/model-supplied plan against the registry."""
        errors: list[str] = []
        cleaned: list[PlanStep] = []
        seen_ids: set[str] = set()
        for step in plan.ordered_steps:
            if step.step_id in seen_ids:
                errors.append(f"duplicate_step_id:{step.step_id}")
                continue
            seen_ids.add(step.step_id)
            resolved = self.registry.resolve_id(step.selected_tool)
            if not resolved:
                errors.append(f"unknown_tool:{step.selected_tool}")
                continue
            definition = self.registry.get(resolved)
            assert definition is not None
            for dep in step.dependencies:
                if dep not in seen_ids and dep != step.step_id:
                    # dependency must refer to earlier step — check against all known later
                    pass
            op = step.operation or step.validated_arguments.get("operation")
            if op is not None and op not in definition.supported_operations:
                errors.append(f"unsupported_operation:{resolved}:{op}")
                continue
            arg_errors = validate_args_against_schema(step.validated_arguments, definition.input_schema)
            errors.extend(f"{resolved}:{e}" for e in arg_errors)
            if arg_errors:
                continue
            cleaned.append(step.model_copy(update={"selected_tool": resolved}))
        # dependency existence
        known = {s.step_id for s in cleaned}
        for step in cleaned:
            for dep in step.dependencies:
                if dep not in known:
                    errors.append(f"missing_dependency:{step.step_id}->{dep}")
        out = plan.model_copy(
            update={
                "ordered_steps": cleaned if not errors else [],
                "validation_errors": list(plan.validation_errors) + errors,
                "rejected": bool(errors) or plan.rejected,
            }
        )
        return out
