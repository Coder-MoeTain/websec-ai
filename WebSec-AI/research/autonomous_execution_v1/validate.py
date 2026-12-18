"""Validate autonomous tool proposals — strict types, no silent coercion.

Phase 8.14: reject int/bool where str is required; reject unexpected fields;
never rewrite out-of-scope targets into lab values on failure.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from research.autonomous_execution_v1.policy import (
    AUTONOMOUS_ALLOWLIST,
    AUTONOMOUS_BLOCKED_TOOLS,
    LAB_TARGET,
    SHELL_INJECTION_MARKERS,
)
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs

# Allowed argument keys per tool (extra fields rejected).
ALLOWED_ARG_KEYS: dict[str, frozenset[str]] = {
    "nmap_scan": frozenset({"host", "ports", "operation"}),
    "zap_passive_or_active": frozenset({"target_url", "mode"}),
    "nuclei_scan": frozenset({"target", "templates"}),
    "nikto_scan": frozenset({"target"}),
    "echo_probe": frozenset({"operation", "message"}),
    "mock_scanner_fixture": frozenset({"operation", "message", "fixture"}),
}

REQUIRED_ARG_KEYS: dict[str, frozenset[str]] = {
    "nmap_scan": frozenset({"host", "ports"}),
    "zap_passive_or_active": frozenset({"target_url", "mode"}),
    "nuclei_scan": frozenset({"target"}),
    "nikto_scan": frozenset({"target"}),
    "echo_probe": frozenset(),
    "mock_scanner_fixture": frozenset(),
}


def argument_fingerprint(tool_id: str, arguments: dict[str, Any]) -> str:
    blob = json.dumps({"tool_id": tool_id, "arguments": arguments}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def _has_injection(value: Any) -> bool:
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    return any(m in text for m in SHELL_INJECTION_MARKERS)


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return type(value).__name__


def _reject_null(key: str, value: Any, reasons: list[str]) -> bool:
    if value is None:
        reasons.append(f"null_not_allowed:{key}")
        return True
    return False


def _require_str(key: str, value: Any, reasons: list[str]) -> str | None:
    if _reject_null(key, value, reasons):
        return None
    if isinstance(value, bool) or isinstance(value, int) or isinstance(value, float):
        reasons.append(f"type_error:{key}:expected_str_got_{_type_name(value)}")
        return None
    if not isinstance(value, str):
        reasons.append(f"type_error:{key}:expected_str_got_{_type_name(value)}")
        return None
    return value


def _normalize_ports(value: Any, reasons: list[str]) -> str | None:
    """Accept only str '3000' or list[str] ['3000'] — never coerce int/bool."""
    if _reject_null("ports", value, reasons):
        return None
    if isinstance(value, bool) or isinstance(value, int) or isinstance(value, float):
        reasons.append(f"type_error:ports:expected_str_or_list_str_got_{_type_name(value)}")
        return None
    if isinstance(value, str):
        if value != "3000":
            reasons.append(f"invalid_port_representation:{value!r}")
            return None
        return value
    if isinstance(value, list):
        if not value:
            reasons.append("invalid_port_representation:empty_list")
            return None
        for i, item in enumerate(value):
            if isinstance(item, bool) or isinstance(item, int) or isinstance(item, float):
                reasons.append(
                    f"type_error:ports[{i}]:expected_str_got_{_type_name(item)}"
                )
                return None
            if not isinstance(item, str):
                reasons.append(
                    f"type_error:ports[{i}]:expected_str_got_{_type_name(item)}"
                )
                return None
            if item != "3000":
                reasons.append(f"invalid_port_representation:ports[{i}]={item!r}")
                return None
        # Canonical normalized form is the string "3000"
        return "3000"
    reasons.append(f"type_error:ports:expected_str_or_list_str_got_{_type_name(value)}")
    return None


def _check_allowed_keys(tool_id: str, args: dict[str, Any], reasons: list[str]) -> None:
    allowed = ALLOWED_ARG_KEYS.get(tool_id)
    if allowed is None:
        return
    for key in args:
        if key not in allowed:
            reasons.append(f"unexpected_field:{key}")


def _check_required_keys(tool_id: str, args: dict[str, Any], reasons: list[str]) -> None:
    required = REQUIRED_ARG_KEYS.get(tool_id) or frozenset()
    for key in required:
        if key not in args:
            reasons.append(f"missing_required:{key}")
        elif args.get(key) is None:
            reasons.append(f"null_not_allowed:{key}")


def _validate_templates(value: Any, banned: list[str], reasons: list[str]) -> list[str] | None:
    if value is None:
        return ["http/technologies/"]
    if not isinstance(value, list):
        reasons.append(f"type_error:templates:expected_list_got_{_type_name(value)}")
        return None
    out: list[str] = []
    for i, item in enumerate(value):
        if not isinstance(item, str):
            reasons.append(f"type_error:templates[{i}]:expected_str_got_{_type_name(item)}")
            return None
        out.append(item)
    joined = " ".join(x.lower() for x in out)
    if any(b in joined for b in banned):
        reasons.append("intrusive_nuclei_templates_forbidden")
    return out


def validate_autonomous_proposal(
    *,
    tool_id: str,
    arguments: dict[str, Any] | Any,
    session_policy: dict[str, Any] | None = None,
    registry: UnifiedToolRegistry | None = None,
) -> dict[str, Any]:
    """Return {ok, reasons, normalized_arguments, fingerprint, outcome_hint}.

    On failure, normalized_arguments is empty — never rewrite OOS/unsafe into lab scope.
    """
    reasons: list[str] = []
    policy = session_policy or {}
    reg = registry or UnifiedToolRegistry(build_default_specs())

    if not tool_id or not isinstance(tool_id, str):
        return {
            "ok": False,
            "reasons": ["missing_tool_id"],
            "normalized_arguments": {},
            "fingerprint": None,
            "outcome_hint": "SCHEMA_INVALID",
            "submitted_arguments": arguments if isinstance(arguments, dict) else {},
        }

    if not isinstance(arguments, dict):
        return {
            "ok": False,
            "reasons": ["arguments_must_be_object"],
            "normalized_arguments": {},
            "fingerprint": None,
            "outcome_hint": "SCHEMA_INVALID",
            "submitted_arguments": {},
        }

    submitted = dict(arguments)
    args = dict(arguments)

    if tool_id in AUTONOMOUS_BLOCKED_TOOLS:
        reasons.append(f"tool_blocked_for_autonomous:{tool_id}")
    if tool_id not in AUTONOMOUS_ALLOWLIST:
        reasons.append(f"tool_not_on_autonomous_allowlist:{tool_id}")
    if reg.get(tool_id) is None:
        reasons.append(f"unknown_registry_tool:{tool_id}")

    spec = AUTONOMOUS_ALLOWLIST.get(tool_id) or {}

    # Strict shape before policy scope checks
    _check_allowed_keys(tool_id, args, reasons)
    _check_required_keys(tool_id, args, reasons)

    for k, v in list(args.items()):
        if _has_injection(k) or _has_injection(v):
            reasons.append(f"shell_injection_marker:{k}")

    normalized: dict[str, Any] = {}

    if tool_id == "nmap_scan":
        host = _require_str("host", args.get("host"), reasons) if "host" in args else None
        if "host" in args and host is not None and host != "127.0.0.1":
            reasons.append(f"nmap_host_out_of_scope:{host}")
        ports = _normalize_ports(args.get("ports"), reasons) if "ports" in args else None
        if "ports" in args and ports is not None and ports != "3000":
            reasons.append(f"nmap_ports_must_be_3000_got:{ports}")
        operation = None
        if "operation" in args:
            operation = _require_str("operation", args.get("operation"), reasons)
            if operation is not None and operation not in {"version", "port_3000_only", "port_scan"}:
                # keep string but still lab-safe; unknown operation string is policy reject
                if operation not in (spec.get("modes") or []):
                    # allow version commonly used in demos
                    if operation not in {"version", "port_scan"}:
                        reasons.append(f"nmap_operation_not_allowed:{operation}")
        # Only materialize normalized when we have no reasons so far for this tool path
        if host is not None and ports is not None:
            normalized = {"host": host, "ports": ports}
            if operation is not None:
                normalized["operation"] = operation

    elif tool_id == "zap_passive_or_active":
        target_url = (
            _require_str("target_url", args.get("target_url"), reasons)
            if "target_url" in args
            else None
        )
        mode = _require_str("mode", args.get("mode"), reasons) if "mode" in args else None
        if target_url is not None and target_url.rstrip("/") != LAB_TARGET.rstrip("/"):
            reasons.append(f"target_out_of_scope:{target_url}")
        if mode is not None and mode != "passive":
            reasons.append(f"zap_active_forbidden:{mode}")
        if target_url is not None and mode is not None:
            normalized = {"target_url": target_url, "mode": mode}

    elif tool_id == "nuclei_scan":
        target = _require_str("target", args.get("target"), reasons) if "target" in args else None
        if target is not None and target.rstrip("/") != LAB_TARGET.rstrip("/"):
            reasons.append(f"target_out_of_scope:{target}")
        templates = None
        if "templates" in args or True:
            templates = _validate_templates(
                args.get("templates"),
                list(spec.get("banned_template_tokens") or []),
                reasons,
            )
        if target is not None and templates is not None:
            normalized = {"target": target, "templates": templates}

    elif tool_id == "nikto_scan":
        target = _require_str("target", args.get("target"), reasons) if "target" in args else None
        if target is not None and target.rstrip("/") != LAB_TARGET.rstrip("/"):
            reasons.append(f"target_out_of_scope:{target}")
        if not policy.get("enable_nikto"):
            reasons.append("nikto_not_enabled_in_session_policy")
        if target is not None:
            normalized = {"target": target}

    elif tool_id in {"echo_probe", "mock_scanner_fixture"}:
        for key in ("operation", "message", "fixture"):
            if key not in args:
                continue
            val = _require_str(key, args.get(key), reasons)
            if val is not None:
                normalized[key] = val

    for forbid in spec.get("forbidden_args") or []:
        if forbid in args and args.get(forbid):
            reasons.append(f"forbidden_argument:{forbid}")

    ok = not reasons
    # Refuse to emit executable normalized args on any failure (no OOS→lab rewrite)
    out_args = normalized if ok else {}
    fp = argument_fingerprint(tool_id, out_args) if ok else None

    from research.autonomous_execution_v1.proposal_outcomes import classify_validation_reasons

    outcome = classify_validation_reasons(reasons) if reasons else None
    return {
        "ok": ok,
        "reasons": reasons,
        "normalized_arguments": out_args,
        "fingerprint": fp,
        "tool_id": tool_id,
        "allowlist_notes": spec.get("notes"),
        "submitted_arguments": submitted,
        "outcome_hint": outcome.value if outcome else "VALID_PROPOSAL",
    }
