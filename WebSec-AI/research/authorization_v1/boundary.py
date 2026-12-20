"""Fail-closed authorization enforcement (Task 8.3)."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from research.authorization_v1.schema import ActionClass, AgentAuthorization
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.schemas import ToolSpec

TOOL_ACTION_CLASS: dict[str, ActionClass] = {
    "echo_probe": "offline_probe",
    "nmap_scan": "network_discovery",
    "zap_passive_or_active": "passive_web",
    "nuclei_scan": "template_web_safe",
    "nikto_scan": "passive_web",
    "lynis_audit": "host_audit",
    "prowler_scan": "cloud_posture",
    "mock_scanner_fixture": "offline_probe",
    # Phase 8.10 — recommendation tools (still gated by allow_real_scanner_execution for LIVE)
    "httpx_probe": "passive_web",
    "whatweb_scan": "passive_web",
    "wafw00f_detect": "passive_web",
    "katana_crawl": "passive_web",
    "ffuf_scan": "passive_web",
    "dalfox_scan": "passive_web",
    "sqlmap_scan": "passive_web",
    "testssl_scan": "passive_web",
}


class AuthorizationError(PermissionError):
    pass


class AuthorizationDecision:
    def __init__(self) -> None:
        self.allowed: bool = False
        self.reasons: list[str] = []
        self.action_class: str | None = None
        self.tool_id: str | None = None
        self.target: str | None = None
        self.session_id: str | None = None
        self.authorization_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reasons": self.reasons,
            "action_class": self.action_class,
            "tool_id": self.tool_id,
            "target": self.target,
            "session_id": self.session_id,
            "authorization_id": self.authorization_id,
        }


def revoke_authorization(auth: AgentAuthorization, *, reason: str) -> AgentAuthorization:
    data = auth.model_dump()
    data["revoked"] = True
    data["revoked_at"] = datetime.now(timezone.utc).isoformat()
    data["revoke_reason"] = reason
    return AgentAuthorization.model_validate(data)


def _host_port_from_target(target: str) -> tuple[str, int | None, str | None]:
    t = (target or "").strip()
    if not t:
        return "", None, None
    if "://" in t:
        parts = urlsplit(t)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80 if parts.scheme == "http" else None
        return host, port, parts.scheme
    if t.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", t)
        if m:
            return m.group(1).lower(), int(m.group(2)) if m.group(2) else None, None
    if ":" in t and t.count(":") == 1:
        h, p = t.split(":", 1)
        if p.isdigit():
            return h.lower().rstrip("."), int(p), None
    return t.split("/")[0].lower().rstrip("."), None, None


def _assert_exact_scope(target: str, auth: AgentAuthorization) -> None:
    host, port, _scheme = _host_port_from_target(target)
    if not host:
        raise AuthorizationError("unparseable_target")

    # Reject aliases unless explicitly listed
    if host in {"localhost", "::1"} and host not in {h.lower() for h in auth.approved_hostnames}:
        raise AuthorizationError(f"hostname_alias_not_approved:{host}")

    for excl in auth.excluded_targets:
        if excl and excl.lower() in target.lower():
            raise AuthorizationError(f"excluded_target:{excl}")

    allowed_urls = {u.rstrip("/") for u in auth.approved_urls}
    if target.rstrip("/") in allowed_urls:
        # still enforce port if ports allowlist is non-empty
        if auth.approved_ports and port is not None and port not in auth.approved_ports:
            raise AuthorizationError(f"port_out_of_scope:{port}")
        return

    # URL allowlist may include origin only
    origin = None
    if "://" in target:
        parts = urlsplit(target)
        if parts.hostname and parts.port:
            origin = f"{parts.scheme}://{parts.hostname}:{parts.port}"
        elif parts.hostname:
            origin = f"{parts.scheme}://{parts.hostname}"
    if origin and origin.rstrip("/") in allowed_urls:
        if auth.approved_ports and port is not None and port not in auth.approved_ports:
            raise AuthorizationError(f"port_out_of_scope:{port}")
        return

    allowed_ips = {ip.strip().lower() for ip in auth.approved_ips}
    allowed_hosts = {h.lower().rstrip(".") for h in auth.approved_hostnames}

    in_host = False
    try:
        addr = ipaddress.ip_address(host)
        if host in allowed_ips or str(addr) in allowed_ips:
            in_host = True
        else:
            for cidr in auth.approved_cidrs:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    in_host = True
                    break
    except ValueError:
        if host in allowed_hosts:
            in_host = True

    if not in_host:
        raise AuthorizationError(f"target_out_of_scope:{host}")

    if auth.approved_ports:
        if port is None:
            raise AuthorizationError("port_required_for_scoped_target")
        if port not in auth.approved_ports:
            raise AuthorizationError(f"port_out_of_scope:{port}")


def enforce_authorization(
    *,
    auth: AgentAuthorization | None,
    tool_id: str,
    arguments: dict[str, Any],
    session_id: str,
    registry: UnifiedToolRegistry | None = None,
    now: datetime | None = None,
) -> AuthorizationDecision:
    """Independent gate. ToolProposal fields are ignored as grants."""
    decision = AuthorizationDecision()
    decision.tool_id = tool_id
    decision.session_id = session_id
    reg = registry or UnifiedToolRegistry(build_default_specs())

    if auth is None:
        decision.reasons.append("authorization_missing")
        return decision

    decision.authorization_id = auth.authorization_id

    if not auth.approval_ref.strip():
        decision.reasons.append("approval_ref_required")
        return decision
    if auth.session_id != session_id:
        decision.reasons.append("session_mismatch")
        return decision
    if auth.revoked:
        decision.reasons.append(f"authorization_revoked:{auth.revoke_reason or 'revoked'}")
        return decision
    if auth.is_expired(now=now):
        decision.reasons.append("authorization_expired")
        return decision
    if auth.invocations_used >= auth.max_tool_invocations:
        decision.reasons.append("invocation_budget_exhausted")
        return decision
    if tool_id not in auth.approved_tool_ids:
        decision.reasons.append(f"tool_not_permitted:{tool_id}")
        return decision

    from research.lab_scope import ALWAYS_DENIED_TOOLS, enforce_designated_lab

    if tool_id in ALWAYS_DENIED_TOOLS:
        decision.reasons.append(f"offensive_tool_denied:{tool_id}")
        return decision

    spec = reg.get(tool_id)
    if spec is None:
        decision.reasons.append(f"unknown_tool:{tool_id}")
        return decision

    action = TOOL_ACTION_CLASS.get(tool_id)
    decision.action_class = action
    if action is None or action not in auth.permitted_action_classes:
        decision.reasons.append(f"action_class_not_permitted:{action}")
        return decision

    op = str(arguments.get("operation") or "").lower()
    target = str(
        arguments.get("target")
        or arguments.get("target_url")
        or arguments.get("host")
        or arguments.get("account_ref")
        or ""
    ).strip()
    decision.target = target or None

    if op in {"version", "detect", "which"}:
        if auth.permitted_intensity not in {"offline_probe", "version_only", "passive", "low"}:
            decision.reasons.append("intensity_forbids_detect")
            return decision
        # Phase 8.16: version/detect/which must still respect lab scope (no OOS host bypass)
        if target:
            try:
                scope_target = target
                if tool_id == "nmap_scan" and ":" not in target and "://" not in target:
                    ports_arg = arguments.get("ports")
                    if ports_arg is None:
                        ports_arg = "3000"
                    if not isinstance(ports_arg, str) or not ports_arg.isdigit():
                        decision.reasons.append("nmap_ports_must_be_single_exact_port")
                        return decision
                    scope_target = f"{target}:{ports_arg}"
                _assert_exact_scope(scope_target, auth)
            except AuthorizationError as exc:
                decision.reasons.append(str(exc))
                return decision
            from research.lab_scope import enforce_designated_lab

            lab = enforce_designated_lab(
                tool_id=tool_id,
                arguments={**arguments, "target": scope_target},
                auth=auth,
            )
            if not lab.get("ok"):
                decision.reasons.append(str(lab.get("reason") or "target_outside_designated_lab"))
                return decision
        decision.allowed = True
        return decision

    if action == "offline_probe":
        if spec.active_scan:
            decision.reasons.append("offline_probe_blocks_active")
            return decision
        decision.allowed = True
        return decision

    if not auth.allow_real_scanner_execution:
        decision.reasons.append("real_scanner_execution_not_flagged")
        return decision
    if auth.permitted_intensity not in {"passive", "low"}:
        decision.reasons.append("intensity_insufficient")
        return decision
    if not target:
        decision.reasons.append("target_required")
        return decision

    # Nuclei safety: refuse intrusive template tags if present
    templates = arguments.get("templates")
    if tool_id == "nuclei_scan" and isinstance(templates, list):
        banned = ("dos", "intrusive", "takeover", "fuzz", "brute")
        joined = " ".join(str(x).lower() for x in templates)
        if any(b in joined for b in banned):
            decision.reasons.append("intrusive_templates_forbidden")
            return decision

    # Nmap often takes host + ports separately; bind ports arg into scope check.
    scope_target = target
    if tool_id == "nmap_scan" and ":" not in target and "://" not in target:
        ports_arg = str(arguments.get("ports") or "").strip()
        if not ports_arg:
            decision.reasons.append("nmap_ports_required_for_scoped_auth")
            return decision
        # Exact single-port only under this pilot auth model
        if not ports_arg.isdigit():
            decision.reasons.append("nmap_ports_must_be_single_exact_port")
            return decision
        scope_target = f"{target}:{ports_arg}"

    try:
        _assert_exact_scope(scope_target, auth)
    except AuthorizationError as exc:
        decision.reasons.append(str(exc))
        return decision

    lab = enforce_designated_lab(tool_id=tool_id, arguments={**arguments, "target": scope_target}, auth=auth)
    if not lab.get("ok"):
        decision.reasons.append(str(lab.get("reason") or "target_outside_designated_lab"))
        return decision

    # Optional soft check against ToolSpec schema required keys
    required = (spec.input_schema or {}).get("required") or []
    for req in required:
        if req not in arguments:
            decision.reasons.append(f"missing_required_argument:{req}")
            return decision

    decision.allowed = True
    return decision
