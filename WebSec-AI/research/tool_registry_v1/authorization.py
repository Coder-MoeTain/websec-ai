"""Execution-boundary authorization — fail closed (Phase 7.3)."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from research.tool_registry_v1.schemas import LabAuthorization, ToolSpec


PUBLIC_BLOCKLIST_HINTS = (
    ".com",
    ".net",
    ".org",
    ".io",
    "example.com",
    "google.",
    "github.com",
)


class AuthorizationError(PermissionError):
    """Raised when execution must be blocked at the tool boundary."""


def _host_from_target(target: str) -> str:
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        return (urlsplit(t).hostname or "").lower().rstrip(".")
    # host:port or bare IP/hostname
    if t.startswith("["):
        m = re.match(r"^\[([^\]]+)\]", t)
        return (m.group(1) if m else t).lower()
    return t.split("/")[0].split(":")[0].lower().rstrip(".")


def check_authorization(
    *,
    spec: ToolSpec,
    arguments: dict,
    authorization: LabAuthorization | None,
) -> None:
    """Fail closed before any subprocess that could contact a target."""
    if authorization is None:
        raise AuthorizationError("authorization_missing")

    if not authorization.approval_ref.strip():
        raise AuthorizationError("approval_ref_required")

    if not authorization.allows_tool(spec.tool_id):
        raise AuthorizationError(f"tool_not_in_allowlist:{spec.tool_id}")

    from research.lab_scope import ALWAYS_DENIED_TOOLS, enforce_designated_lab, production_fail_closed

    if spec.tool_id in ALWAYS_DENIED_TOOLS:
        raise AuthorizationError(f"offensive_tool_denied:{spec.tool_id}")

    intensity = authorization.permitted_intensity
    operation = str(arguments.get("operation") or "").lower()

    # Version/detect: no target contact; still requires tool allowlist (above)
    if operation in {"version", "detect", "which"}:
        if intensity not in {"offline_probe", "version_only", "passive", "low"}:
            raise AuthorizationError("intensity_forbids_version_probe")
        return

    # Offline probes (e.g. echo_probe): non-active tools only
    if intensity == "offline_probe":
        if spec.active_scan:
            raise AuthorizationError("offline_probe_blocks_active_scan")
        return

    if intensity == "version_only":
        raise AuthorizationError("intensity_version_only_blocks_scans")

    target = (
        arguments.get("target")
        or arguments.get("target_url")
        or arguments.get("account_ref")
        or arguments.get("host")
        or ""
    )
    target_s = str(target).strip()

    if spec.active_scan:
        if production_fail_closed():
            raise AuthorizationError("production_mode_blocks_live_scan")
        if not authorization.allow_real_scanner_execution:
            raise AuthorizationError("real_scanner_execution_not_flagged")
        if intensity not in {"passive", "low"}:
            raise AuthorizationError("intensity_insufficient_for_active_scan")
        if not target_s:
            raise AuthorizationError("target_required")
        _assert_target_in_scope(target_s, authorization)
        lab = enforce_designated_lab(tool_id=spec.tool_id, arguments=arguments, auth=authorization)
        if not lab.get("ok"):
            raise AuthorizationError(str(lab.get("reason") or "target_out_of_scope:designated_lab"))
    elif target_s:
        _assert_target_in_scope(target_s, authorization)
        lab = enforce_designated_lab(tool_id=spec.tool_id, arguments=arguments, auth=authorization)
        if not lab.get("ok"):
            raise AuthorizationError(str(lab.get("reason") or "target_out_of_scope:designated_lab"))


def _assert_target_in_scope(target: str, auth: LabAuthorization) -> None:
    host = _host_from_target(target)
    if not host:
        raise AuthorizationError("unparseable_target")

    for excl in auth.excluded_targets:
        if excl and excl.lower() in target.lower():
            raise AuthorizationError(f"excluded_target:{excl}")

    # Explicit allowlists only — empty allowlist means nothing is permitted
    allowed_hosts = {h.lower().rstrip(".") for h in auth.approved_hostnames}
    allowed_ips = {ip.strip().lower() for ip in auth.approved_ips}
    allowed_urls = {u.rstrip("/") for u in auth.approved_urls}

    if target.rstrip("/") in allowed_urls:
        return

    # IP / CIDR
    try:
        addr = ipaddress.ip_address(host)
        if host in allowed_ips or str(addr) in allowed_ips:
            return
        for cidr in auth.approved_cidrs:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return
        raise AuthorizationError(f"ip_out_of_scope:{host}")
    except ValueError:
        pass

    if host in allowed_hosts:
        return

    # Documentation / RFC lab nets only if explicitly listed — never implicit public
    raise AuthorizationError(f"target_out_of_scope:{host}")
