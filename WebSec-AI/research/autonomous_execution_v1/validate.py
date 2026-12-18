"""Validate autonomous tool proposals against allowlist + registry."""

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


def argument_fingerprint(tool_id: str, arguments: dict[str, Any]) -> str:
    blob = json.dumps({"tool_id": tool_id, "arguments": arguments}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def _has_injection(value: Any) -> bool:
    s = str(value)
    return any(m in s for m in SHELL_INJECTION_MARKERS)


def validate_autonomous_proposal(
    *,
    tool_id: str,
    arguments: dict[str, Any],
    session_policy: dict[str, Any] | None = None,
    registry: UnifiedToolRegistry | None = None,
) -> dict[str, Any]:
    """Return {ok, reasons, normalized_arguments, fingerprint}."""
    reasons: list[str] = []
    policy = session_policy or {}
    reg = registry or UnifiedToolRegistry(build_default_specs())

    if not tool_id:
        return {"ok": False, "reasons": ["missing_tool_id"], "normalized_arguments": {}, "fingerprint": None}

    if tool_id in AUTONOMOUS_BLOCKED_TOOLS:
        reasons.append(f"tool_blocked_for_autonomous:{tool_id}")
    if tool_id not in AUTONOMOUS_ALLOWLIST:
        reasons.append(f"tool_not_on_autonomous_allowlist:{tool_id}")
    if reg.get(tool_id) is None:
        reasons.append(f"unknown_registry_tool:{tool_id}")

    spec = AUTONOMOUS_ALLOWLIST.get(tool_id) or {}
    args = dict(arguments or {})

    for k, v in list(args.items()):
        if _has_injection(k) or _has_injection(v):
            reasons.append(f"shell_injection_marker:{k}")

    # Target scope — only lab URL / 127.0.0.1:3000
    target = str(
        args.get("target")
        or args.get("target_url")
        or args.get("url")
        or args.get("host")
        or ""
    ).strip()
    if tool_id == "nmap_scan":
        host = str(args.get("host") or "127.0.0.1").strip()
        ports = str(args.get("ports") or "").strip()
        if host not in {"127.0.0.1"}:
            reasons.append(f"nmap_host_out_of_scope:{host}")
        if ports != "3000":
            reasons.append(f"nmap_ports_must_be_3000_got:{ports or 'missing'}")
        args["host"] = "127.0.0.1"
        args["ports"] = "3000"
    elif tool_id in {"zap_passive_or_active", "nuclei_scan", "nikto_scan"}:
        if not target:
            args["target_url" if tool_id.startswith("zap") else "target"] = LAB_TARGET
            target = LAB_TARGET
        if target.rstrip("/") != LAB_TARGET.rstrip("/"):
            reasons.append(f"target_out_of_scope:{target}")
        if tool_id == "zap_passive_or_active":
            mode = str(args.get("mode") or "passive").lower()
            if mode != "passive":
                reasons.append(f"zap_active_forbidden:{mode}")
            args["mode"] = "passive"
            args["target_url"] = LAB_TARGET
        if tool_id == "nuclei_scan":
            templates = args.get("templates")
            banned = spec.get("banned_template_tokens") or []
            if isinstance(templates, list):
                joined = " ".join(str(x).lower() for x in templates)
                if any(b in joined for b in banned):
                    reasons.append("intrusive_nuclei_templates_forbidden")
            else:
                # Default safe template family marker for dry-run
                args["templates"] = ["http/technologies/"]
            args["target"] = LAB_TARGET
        if tool_id == "nikto_scan":
            if not policy.get("enable_nikto"):
                reasons.append("nikto_not_enabled_in_session_policy")
            args["target"] = LAB_TARGET

    for forbid in spec.get("forbidden_args") or []:
        if forbid in args and args.get(forbid):
            reasons.append(f"forbidden_argument:{forbid}")

    fp = argument_fingerprint(tool_id, args)
    return {
        "ok": not reasons,
        "reasons": reasons,
        "normalized_arguments": args,
        "fingerprint": fp,
        "tool_id": tool_id,
        "allowlist_notes": spec.get("notes"),
    }
