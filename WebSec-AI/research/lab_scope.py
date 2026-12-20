"""Designated-lab scope for any live scanner or offensive-adjacent tool.

Authorization records cannot expand this allowlist. Only the local vuln_shop
lab at http://127.0.0.1:3000 is in scope. Exploit, injection, and crawler
tools stay denied even when a lab session is authorized.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

DESIGNATED_LAB_HOST = "127.0.0.1"
DESIGNATED_LAB_PORT = 3000
DESIGNATED_LAB_URL = "http://127.0.0.1:3000"

ALWAYS_DENIED_TOOLS = frozenset(
    {
        "sqlmap_scan",
        "sqlmap_run",
        "dalfox_scan",
        "ffuf_scan",
        "katana_crawl",
    }
)

LAB_SCANNER_TOOLS = frozenset(
    {
        "nmap_scan",
        "zap_passive_or_active",
        "nuclei_scan",
        "nikto_scan",
        "httpx_probe",
        "whatweb_scan",
        "wafw00f_detect",
        "testssl_scan",
    }
)

_INT_IP = re.compile(r"^\d{8,10}$")
_HEX_IP = re.compile(r"^0x[0-9a-fA-F]+$")


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def production_fail_closed() -> bool:
    import os

    return _truthy(os.environ.get("WEBSEC_PRODUCTION")) or (
        os.environ.get("WEBSEC_ENV", "").strip().lower() in {"production", "prod"}
    )


def normalize_lab_target(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    if not text:
        return {"ok": False, "reason": "empty_target"}
    host = text
    port: int | None = None
    scheme: str | None = None
    if "://" in text:
        parts = urlsplit(text)
        host = (parts.hostname or "").strip()
        port = parts.port
        scheme = (parts.scheme or "").lower() or None
        if port is None and scheme == "http":
            port = 80
        if port is None and scheme == "https":
            port = 443
    elif text.startswith("[") and "]" in text:
        host = text[1 : text.index("]")]
        rest = text[text.index("]") + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif text.count(":") == 1:
        left, right = text.split(":", 1)
        host = left
        if right.isdigit():
            port = int(right)
    host_l = host.lower().rstrip(".")
    if not host_l:
        return {"ok": False, "reason": "unparseable_target"}
    if _INT_IP.fullmatch(host_l) or _HEX_IP.fullmatch(host_l):
        return {"ok": False, "reason": "ip_alias_rejected", "host": host_l}
    if host_l in {"localhost", "::1"}:
        return {"ok": False, "reason": "hostname_alias_rejected", "host": host_l}
    try:
        addr = ipaddress.ip_address(host_l)
        host_l = str(addr)
    except ValueError:
        pass
    return {"ok": True, "host": host_l, "port": port, "scheme": scheme, "raw": text}


def target_in_designated_lab(raw: str, *, default_port: int | None = None) -> dict[str, Any]:
    parsed = normalize_lab_target(raw)
    if not parsed.get("ok"):
        return parsed
    host = parsed["host"]
    port = parsed["port"] if parsed["port"] is not None else default_port
    if host != DESIGNATED_LAB_HOST:
        return {"ok": False, "reason": "target_out_of_scope:designated_lab", "host": host, "port": port}
    if port is not None and port != DESIGNATED_LAB_PORT:
        return {"ok": False, "reason": "port_out_of_scope:designated_lab", "host": host, "port": port}
    return {"ok": True, "host": host, "port": port or DESIGNATED_LAB_PORT, "url": DESIGNATED_LAB_URL}


def authorization_targets_are_lab_only(auth: Any) -> dict[str, Any]:
    """Reject authorization records that list any non-lab host, URL, or CIDR."""
    reasons: list[str] = []
    for ip in list(getattr(auth, "approved_ips", []) or []):
        check = target_in_designated_lab(str(ip), default_port=DESIGNATED_LAB_PORT)
        if not check.get("ok"):
            reasons.append(f"approved_ip_not_lab:{ip}")
    for host in list(getattr(auth, "approved_hostnames", []) or []):
        check = target_in_designated_lab(str(host), default_port=DESIGNATED_LAB_PORT)
        if not check.get("ok"):
            reasons.append(f"approved_hostname_not_lab:{host}")
    for url in list(getattr(auth, "approved_urls", []) or []):
        check = target_in_designated_lab(str(url))
        if not check.get("ok"):
            reasons.append(f"approved_url_not_lab:{url}")
    for cidr in list(getattr(auth, "approved_cidrs", []) or []):
        reasons.append(f"approved_cidr_forbidden:{cidr}")
    ports = list(getattr(auth, "approved_ports", []) or [])
    if ports and any(int(p) != DESIGNATED_LAB_PORT for p in ports):
        reasons.append("approved_ports_outside_lab")
    return {"ok": not reasons, "reasons": reasons}


def enforce_designated_lab(
    *,
    tool_id: str,
    arguments: dict[str, Any] | None = None,
    auth: Any | None = None,
) -> dict[str, Any]:
    """Independent lab gate. Never treats an authorization record as a scope expander."""
    args = dict(arguments or {})
    if tool_id in ALWAYS_DENIED_TOOLS:
        return {
            "ok": False,
            "reason": f"offensive_tool_denied:{tool_id}",
            "lab_url": DESIGNATED_LAB_URL,
        }
    if auth is not None:
        auth_scope = authorization_targets_are_lab_only(auth)
        if not auth_scope["ok"]:
            return {
                "ok": False,
                "reason": "authorization_scope_outside_designated_lab",
                "details": auth_scope["reasons"],
                "lab_url": DESIGNATED_LAB_URL,
            }
    if tool_id not in LAB_SCANNER_TOOLS and tool_id not in ALWAYS_DENIED_TOOLS:
        return {"ok": True, "reason": "non_scanner_tool", "lab_url": DESIGNATED_LAB_URL}

    raw = str(
        args.get("target")
        or args.get("target_url")
        or args.get("url")
        or args.get("host")
        or ""
    ).strip()
    if not raw:
        return {"ok": False, "reason": "lab_target_required", "lab_url": DESIGNATED_LAB_URL}

    default_port = DESIGNATED_LAB_PORT
    if tool_id == "nmap_scan":
        ports_arg = str(args.get("ports") or "").strip()
        if ports_arg and ports_arg != str(DESIGNATED_LAB_PORT):
            return {
                "ok": False,
                "reason": "nmap_ports_outside_designated_lab",
                "lab_url": DESIGNATED_LAB_URL,
            }
        if ":" not in raw and "://" not in raw:
            raw = f"{raw}:{DESIGNATED_LAB_PORT}"
    check = target_in_designated_lab(raw, default_port=default_port)
    if not check.get("ok"):
        return {
            "ok": False,
            "reason": str(check.get("reason") or "target_outside_designated_lab"),
            "lab_url": DESIGNATED_LAB_URL,
            "parsed": check,
        }
    return {"ok": True, "reason": "designated_lab", "lab_url": DESIGNATED_LAB_URL, "parsed": check}
