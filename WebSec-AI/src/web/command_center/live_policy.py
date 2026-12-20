"""Default live-scanner policy for the authorized local research lab.

Feature enablement (``WEBSEC_CC_ALLOW_LIVE_SCAN`` / YAML ``allow_live_scan``) is
independent of ``authorization_v1`` execution authorization. Enabling the feature
does not authorize a scan; every live assessment still needs a valid session-bound
authorization record.

GPU live inference stays off unless explicitly enabled via env/YAML.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from src.paths import CONFIG_DIR

LIVE_SCAN_ENV = "WEBSEC_CC_ALLOW_LIVE_SCAN"
LIVE_INFER_ENV = "WEBSEC_CC_ALLOW_LIVE_INFER"
PRODUCTION_ENV = "WEBSEC_PRODUCTION"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 3000
DEFAULT_PROTOCOL = "http"
DEFAULT_TARGET_URL = "http://127.0.0.1:3000/"
DEFAULT_MAX_TOOL_INVOCATIONS = 8

# Explicitly permitted scanner modes for default live sessions.
PERMITTED_NMAP_MODE = "limited_port_3000_discovery"
PERMITTED_ZAP_MODE = "passive_assessment_only"
PERMITTED_NUCLEI_MODE = "selected_non_intrusive_safe_templates_only"

# Registry tool_id → permitted operation / mode tokens for default live policy.
PERMITTED_MODES: dict[str, frozenset[str]] = {
    "nmap": frozenset({PERMITTED_NMAP_MODE, "safe_lab", "port_3000_only", "port_scan"}),
    "nmap_scan": frozenset({PERMITTED_NMAP_MODE, "safe_lab", "port_3000_only", "port_scan"}),
    "zap": frozenset({PERMITTED_ZAP_MODE, "passive", "passive_only", "passive_scan"}),
    "zap_passive_or_active": frozenset(
        {PERMITTED_ZAP_MODE, "passive", "passive_only", "passive_scan"}
    ),
    "nuclei": frozenset(
        {
            PERMITTED_NUCLEI_MODE,
            "safe_templates",
            "non_intrusive",
            "selected_safe",
            "template_scan",
        }
    ),
    "nuclei_scan": frozenset(
        {
            PERMITTED_NUCLEI_MODE,
            "safe_templates",
            "non_intrusive",
            "selected_safe",
            "template_scan",
        }
    ),
}

DENIED_MODE_TOKENS: frozenset[str] = frozenset(
    {
        "active",
        "active_scan",
        "full_scan",
        "exploit",
        "exploitation",
        "brute",
        "brute_force",
        "dos",
        "denial_of_service",
        "destructive",
        "intrusive",
        "shell",
        "arbitrary_shell",
        "aggressive",
        "all_ports",
        "full_port",
        "external",
    }
)


def _truthy(raw: str | None) -> bool | None:
    if raw is None:
        return None
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off", ""}:
        return False
    return False


def _load_yaml_section() -> dict[str, Any]:
    path = CONFIG_DIR / "default.yaml"
    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}
    section = data.get("command_center_live")
    return section if isinstance(section, dict) else {}


@lru_cache(maxsize=1)
def get_live_policy() -> dict[str, Any]:
    """Resolved live policy: YAML defaults with environment overrides."""
    section = _load_yaml_section()
    target = section.get("default_target") if isinstance(section.get("default_target"), dict) else {}

    host = str(target.get("host") or DEFAULT_HOST)
    port = int(target.get("port") or DEFAULT_PORT)
    protocol = str(target.get("protocol") or DEFAULT_PROTOCOL).lower()
    url = str(target.get("url") or f"{protocol}://{host}:{port}/")

    yaml_scan = section.get("allow_live_scan")
    yaml_infer = section.get("allow_live_infer")
    max_inv = section.get("max_tool_invocations_per_session", DEFAULT_MAX_TOOL_INVOCATIONS)
    try:
        max_invocations = int(max_inv)
    except (TypeError, ValueError):
        max_invocations = DEFAULT_MAX_TOOL_INVOCATIONS

    env_scan = _truthy(os.environ.get(LIVE_SCAN_ENV))
    env_infer = _truthy(os.environ.get(LIVE_INFER_ENV))
    from src.web.auth import production_mode

    production = production_mode()

    # Env wins when set; otherwise YAML (lab default true for scan, false for infer).
    allow_scan = env_scan if env_scan is not None else bool(yaml_scan if yaml_scan is not None else True)
    allow_infer = env_infer if env_infer is not None else bool(yaml_infer if yaml_infer is not None else False)

    # Production mode is fail-closed: LIVE scanners + GPU infer stay off unless
    # an operator explicitly re-opens env gates after WEBSEC_PRODUCTION is cleared.
    if production:
        allow_scan = False
        allow_infer = False

    modes = section.get("permitted_modes") if isinstance(section.get("permitted_modes"), dict) else {}
    denied = section.get("denied") if isinstance(section.get("denied"), list) else list(DENIED_MODE_TOKENS)

    return {
        "allow_live_scan": allow_scan,
        "allow_live_infer": allow_infer,
        "production_mode": production,
        "default_target": {
            "host": host,
            "port": port,
            "protocol": protocol,
            "url": url,
        },
        "max_tool_invocations_per_session": max_invocations,
        "permitted_modes": {
            "nmap": str(modes.get("nmap") or PERMITTED_NMAP_MODE),
            "zap": str(modes.get("zap") or PERMITTED_ZAP_MODE),
            "nuclei": str(modes.get("nuclei") or PERMITTED_NUCLEI_MODE),
        },
        "denied": [str(x) for x in denied],
        "reuse_historical_authorization": bool(section.get("reuse_historical_authorization", False)),
        "config_path": str(CONFIG_DIR / "default.yaml"),
        "disable_hint": (
            f"Production mode ({PRODUCTION_ENV}=1) forces LIVE scan/infer off. "
            f"Lab: set {LIVE_SCAN_ENV}=0 to disable live scanning immediately."
            if production
            else f"Set {LIVE_SCAN_ENV}=0 to disable live scanning immediately."
        ),
    }


def clear_live_policy_cache() -> None:
    get_live_policy.cache_clear()


def set_live_infer_gate(enabled: bool, *, source: str = "settings_ui") -> dict[str, Any]:
    """Operator override for GPU live inference (process env + policy cache).

    Enabling the gate does not by itself start GPU work or authorize scanners.
    Refuses when WEBSEC_PRODUCTION=1 (fail-closed).
    """
    # Read production without relying on cached allow_* (cache may be stale mid-toggle).
    from src.web.auth import production_mode

    if production_mode():
        raise RuntimeError(
            f"{PRODUCTION_ENV}=1 or WEBSEC_ENV=production blocks live-infer gate changes; unset production mode first."
        )
    os.environ[LIVE_INFER_ENV] = "1" if enabled else "0"
    clear_live_policy_cache()
    snap = policy_snapshot_for_api()
    snap["override_source"] = source
    snap["live_infer_gate_open"] = bool(enabled)
    return snap


def live_scan_feature_enabled() -> bool:
    return bool(get_live_policy()["allow_live_scan"])


def live_infer_feature_enabled() -> bool:
    return bool(get_live_policy()["allow_live_infer"])


def default_lab_target_url() -> str:
    return str(get_live_policy()["default_target"]["url"])


def default_max_tool_invocations() -> int:
    return int(get_live_policy()["max_tool_invocations_per_session"])


def is_default_lab_target(url: str) -> bool:
    """True iff URL is exactly the default lab host/port/protocol scope."""
    policy = get_live_policy()
    target = policy["default_target"]
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False
    if (parsed.scheme or "").lower() != str(target["protocol"]).lower():
        return False
    if (parsed.hostname or "").lower() != str(target["host"]).lower():
        return False
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return int(port) == int(target["port"])


def validate_scanner_mode(tool_id: str, mode: str | None) -> tuple[bool, str]:
    """Reject risky / non-permitted scanner modes for default live policy."""
    tid = (tool_id or "").strip().lower()
    raw = (mode or "").strip().lower()
    if not raw:
        return False, "scanner mode is required for live assessments"
    normalized = raw.replace("-", "_").replace(" ", "_")
    for token in DENIED_MODE_TOKENS:
        if token in normalized:
            return False, f"denied scanner mode token: {token}"
    allowed = PERMITTED_MODES.get(tid)
    if allowed is None:
        return False, f"tool not in default live permitted set: {tid}"
    if normalized not in allowed and raw not in allowed:
        return False, f"mode not permitted for {tid} under default live policy"
    return True, "ok"


def validate_live_tool_arguments(tool_id: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    """Enforce default live permitted modes on concrete tool arguments (no execution)."""
    tid = (tool_id or "").strip().lower()
    args = arguments or {}
    operation = str(args.get("operation") or args.get("mode") or "").strip().lower()

    if tid not in PERMITTED_MODES:
        return False, f"tool not permitted under default live policy: {tid}"

    # Explicit mode string if provided (policy-level names).
    mode_hint = args.get("scanner_mode") or args.get("live_mode")
    if mode_hint is not None:
        ok, reason = validate_scanner_mode(tid, str(mode_hint))
        if not ok:
            return ok, reason

    if tid in {"nmap", "nmap_scan"}:
        ports = str(args.get("ports") or "").strip()
        if ports and ports not in {"3000", "T:3000"}:
            return False, "nmap limited to port 3000 under default live policy"
        if operation and operation not in {"port_scan", "version", "detect"}:
            return False, f"nmap operation not permitted: {operation}"
        if operation in {"service_detect"}:
            return False, "nmap service_detect not in default limited discovery mode"
        return True, "ok"

    if tid in {"zap", "zap_passive_or_active"}:
        if operation in {"active", "active_scan", "attack", "ajax_spider"}:
            return False, "zap active/intrusive modes denied under default live policy"
        if operation and operation not in {"passive_scan", "passive", "version", "detect"}:
            return False, f"zap operation not permitted: {operation}"
        return True, "ok"

    if tid in {"nuclei", "nuclei_scan"}:
        templates = args.get("templates") or args.get("template_tags") or []
        if isinstance(templates, str):
            templates = [templates]
        joined = " ".join(str(t).lower() for t in templates)
        for token in ("intrusive", "exploit", "dos", "fuzz", "brute", "rce", "sqli"):
            if token in joined:
                return False, f"nuclei intrusive/denied template token: {token}"
        if operation and operation not in {"template_scan", "version", "detect"}:
            return False, f"nuclei operation not permitted: {operation}"
        return True, "ok"

    return False, f"tool not permitted under default live policy: {tid}"


# Known Phase 8 pilot authorization — must never be reused for live sessions.
HISTORICAL_PILOT_AUTHORIZATION_IDS: frozenset[str] = frozenset(
    {
        "authz_6b417103952043bab3d4c4aa5fd6b8cc",
    }
)
HISTORICAL_PILOT_APPROVAL_REFS: frozenset[str] = frozenset(
    {
        "PHASE8-USER-AUTHORIZED-127.0.0.1:3000",
    }
)


def rejects_historical_authorization(authorization_id: str | None, approval_ref: str | None) -> str | None:
    """Return rejection reason if this is a recorded pilot grant; else None."""
    aid = (authorization_id or "").strip()
    pref = (approval_ref or "").strip()
    if aid in HISTORICAL_PILOT_AUTHORIZATION_IDS:
        return "historical_pilot_authorization_reuse_denied"
    if pref in HISTORICAL_PILOT_APPROVAL_REFS:
        return "historical_pilot_approval_ref_reuse_denied"
    return None


def default_authorization_template(*, operator: str = "command_center_operator") -> dict[str, Any]:
    """Session authorization template for the default lab — not a reusable historical grant."""
    policy = get_live_policy()
    target = policy["default_target"]
    url = str(target["url"])
    return {
        "schema": "authorization_v1",
        "authorized": True,
        "target": url,
        "scope": {
            "hosts": [str(target["host"])],
            "ports": [int(target["port"])],
            "protocols": [str(target["protocol"])],
            "paths": ["/"],
            "methods": ["GET", "HEAD", "OPTIONS"],
        },
        "allowed_tools": ["nmap", "zap", "nuclei"],
        "allowed_actions": [
            "port_discovery_limited",
            "passive_assessment",
            "safe_template_scan",
        ],
        "denied_actions": [
            "exploitation",
            "brute_force",
            "denial_of_service",
            "destructive_requests",
            "arbitrary_shell",
            "intrusive_templates",
            "active_scan",
            "external_targets",
            "other_ports",
        ],
        "constraints": {
            "max_tool_invocations": int(policy["max_tool_invocations_per_session"]),
            "max_requests": 80,
            "rate_limit_rps": 1.0,
            "time_box_minutes": 20,
            "scanner_modes": dict(policy["permitted_modes"]),
            "reuse_historical_authorization": False,
        },
        "approval_ref": "lab_default_policy_requires_fresh_session_auth",
        "operator": operator,
        "notes": (
            "Default live policy template for http://127.0.0.1:3000/ only. "
            "Must be issued as a new session-bound authorization_v1 record; "
            "historical pilot authorizations must not be reused."
        ),
    }


def policy_snapshot_for_api() -> dict[str, Any]:
    """Safe public snapshot for diagnostics (no secrets)."""
    p = get_live_policy()
    return {
        "allow_live_scan": p["allow_live_scan"],
        "allow_live_infer": p["allow_live_infer"],
        "production_mode": bool(p.get("production_mode")),
        "default_target": p["default_target"],
        "max_tool_invocations_per_session": p["max_tool_invocations_per_session"],
        "permitted_modes": p["permitted_modes"],
        "denied": p["denied"],
        "reuse_historical_authorization": p["reuse_historical_authorization"],
        "authorization_required": True,
        "disable_hint": p["disable_hint"],
    }
