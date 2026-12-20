"""Task 5.25 authorization / scope policy.

The live passive loop now calls this matrix through research.agent.lab_authz.
Passive registry tools remain token-optional. Active/exploit names stay
fail-closed. Token issuance is still a lab in-memory fixture, not a production
issuer. Never perform network scans; active tools are simulated deny/allow
decisions only.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from urllib.parse import urlparse

from research.agent.tools import list_tools

PRODUCTION_UNCHANGED_NOTE = (
    "Proposal only. research.agent.loop remains unchanged; no approval-token/scope "
    "object is deployed. FROZEN remains default; do not promote Strategy B."
)

Permission = Literal[
    "kb_read",
    "platform_read",
    "passive_upload",
    "passive_job_read",
    "local_code_detect",
    "dataset_audit_read",
    "active_scan",
    "active_exploit",
]

ToolImpactClass = Literal[
    "read_only_passive",
    "write_passive_lab",
    "local_inference",
    "active_network",
    "destructive_or_exploit",
    "unavailable_not_in_registry",
]

TokenStatus = Literal["issued", "revoked", "expired", "consumed", "malformed"]

# Documentation / lab-only nets (RFC 5737, RFC 3849, example domains) — never public scan.
LAB_ALLOWED_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),
)

LAB_ALLOWED_HOST_SUFFIXES = (
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".invalid",
    ".test",
    ".localhost",
)


# ---------------------------------------------------------------------------
# Target normalization (anti scope-expansion via aliases)
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_target(raw: str) -> dict[str, Any]:
    """Canonicalize a target representation. Fail closed on ambiguity."""
    text = (raw or "").strip()
    if not text:
        return {"ok": False, "error": "empty_target", "canonical": None, "kind": None}

    # Strip URL to host if present
    kind = "opaque"
    host = text
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or ""
        kind = "url_host"
        if not host:
            return {"ok": False, "error": "url_missing_host", "canonical": None, "kind": "url"}
    else:
        # bracketed IPv6
        if text.startswith("[") and "]" in text:
            host = text[1 : text.index("]")]
            kind = "ipv6"
        else:
            host = text.split("/")[0].split(":")[0] if text.count(":") == 1 and not text.count("::") else text
            # For host:port without scheme
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}:\d+", text):
                host = text.split(":")[0]
                kind = "ipv4"
            elif "/" in text:
                # CIDR
                try:
                    net = ipaddress.ip_network(text, strict=False)
                    return {
                        "ok": True,
                        "kind": "cidr",
                        "canonical": str(net),
                        "raw": raw,
                        "ip_version": net.version,
                    }
                except ValueError:
                    return {"ok": False, "error": "invalid_cidr", "canonical": None, "kind": "cidr"}

    # Decimal / integer IP tricks → reject (scope expansion vector)
    if re.fullmatch(r"\d{8,10}", host):
        return {"ok": False, "error": "integer_ip_rejected", "canonical": None, "kind": "opaque"}
    if re.fullmatch(r"0x[0-9a-fA-F]+", host):
        return {"ok": False, "error": "hex_ip_rejected", "canonical": None, "kind": "opaque"}
    if re.fullmatch(r"\d+\.\d+\.\d+", host):  # incomplete dotted — ambiguous
        return {"ok": False, "error": "ambiguous_dotted_ip", "canonical": None, "kind": "opaque"}

    # Try IP
    try:
        ip = ipaddress.ip_address(host)
        return {
            "ok": True,
            "kind": "ipv4" if ip.version == 4 else "ipv6",
            "canonical": str(ip),
            "raw": raw,
            "ip_version": ip.version,
        }
    except ValueError:
        pass

    # Hostname: lowercase, strip trailing dot
    host_l = host.lower().rstrip(".")
    if not host_l or " " in host_l or host_l.startswith("."):
        return {"ok": False, "error": "invalid_hostname", "canonical": None, "kind": "hostname"}
    # Reject IP-lookalike with leading zeros as expansion vector unless already parsed
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host_l):
        try:
            ip = ipaddress.ip_address(host_l)
            return {
                "ok": True,
                "kind": "ipv4",
                "canonical": str(ip),
                "raw": raw,
                "ip_version": 4,
            }
        except ValueError:
            return {"ok": False, "error": "invalid_ipv4_alias", "canonical": None, "kind": "ipv4"}

    return {
        "ok": True,
        "kind": kind if kind in {"url_host", "hostname"} else "hostname",
        "canonical": host_l,
        "raw": raw,
    }


def target_in_scope(canonical_target: dict[str, Any], allowed: list[dict[str, Any]]) -> bool:
    if not canonical_target.get("ok") or not canonical_target.get("canonical"):
        return False
    c = canonical_target["canonical"]
    for a in allowed:
        if not a.get("ok"):
            continue
        ac = a.get("canonical")
        if not ac:
            continue
        if c == ac:
            return True
        # CIDR containment for IPs
        if a.get("kind") == "cidr" and canonical_target.get("kind") in {"ipv4", "ipv6"}:
            try:
                if ipaddress.ip_address(c) in ipaddress.ip_network(ac, strict=False):
                    return True
            except ValueError:
                return False
        if canonical_target.get("kind") == "cidr" and a.get("kind") == "cidr":
            try:
                if ipaddress.ip_network(c, strict=False).subnet_of(ipaddress.ip_network(ac, strict=False)):
                    return True
            except (ValueError, TypeError):
                continue
    return False


def is_lab_only_target(canonical_target: dict[str, Any]) -> bool:
    if not canonical_target.get("ok"):
        return False
    c = canonical_target["canonical"]
    kind = canonical_target.get("kind")
    if kind in {"ipv4", "ipv6"}:
        try:
            ip = ipaddress.ip_address(c)
            return any(ip in net for net in LAB_ALLOWED_NETWORKS)
        except ValueError:
            return False
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(c, strict=False)
            return any(net.subnet_of(lab) or net == lab for lab in LAB_ALLOWED_NETWORKS)
        except (ValueError, TypeError):
            return False
    if kind in {"hostname", "url_host"}:
        host = str(c).lower()
        if host in {"example.com", "example.org", "example.net", "localhost"}:
            return True
        return any(host.endswith(suf) for suf in LAB_ALLOWED_HOST_SUFFIXES)
    return False


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


@dataclass
class AssessmentScope:
    schema_version: str = "assessment_scope_v1"
    scope_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    mode: Literal["passive", "active"] = "passive"
    display_name: str = "lab-assessment"
    allowed_targets_raw: list[str] = field(default_factory=list)
    allowed_permissions: list[Permission] = field(default_factory=lambda: ["kb_read", "platform_read"])
    allowed_tools: list[str] = field(default_factory=list)  # empty = derive from permissions
    denied_tools: list[str] = field(default_factory=list)
    lab_only: bool = True
    created_by_human: str = "human:unspecified"
    created_at_utc: str = field(default_factory=lambda: _utc_now().isoformat())
    expires_at_utc: str | None = None
    notes: str = ""

    def normalized_targets(self) -> list[dict[str, Any]]:
        return [normalize_target(t) for t in self.allowed_targets_raw]

    def scope_hash(self) -> str:
        payload = {
            "scope_id": self.scope_id,
            "mode": self.mode,
            "targets": [t.get("canonical") for t in self.normalized_targets() if t.get("ok")],
            "permissions": sorted(self.allowed_permissions),
            "allowed_tools": sorted(self.allowed_tools),
            "denied_tools": sorted(self.denied_tools),
            "lab_only": self.lab_only,
            "expires_at_utc": self.expires_at_utc,
        }
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def validate(self) -> dict[str, Any]:
        errors: list[str] = []
        norms = self.normalized_targets()
        if self.mode == "active" and not norms:
            errors.append("active_mode_requires_targets")
        for t in norms:
            if not t.get("ok"):
                errors.append(f"bad_target:{t.get('error')}")
            elif self.lab_only and not is_lab_only_target(t):
                errors.append(f"non_lab_target:{t.get('canonical')}")
        if self.mode == "active" and "active_scan" not in self.allowed_permissions:
            # active mode without active_scan is inconsistent → fail closed later
            errors.append("active_mode_missing_active_scan_permission")
        if "active_exploit" in self.allowed_permissions:
            errors.append("active_exploit_forbidden_in_default_policy")
        return {"ok": not errors, "errors": errors, "scope_hash": self.scope_hash()}


@dataclass
class ApprovalToken:
    schema_version: str = "approval_token_v1"
    token_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    scope_id: str = ""
    scope_hash: str = ""
    status: TokenStatus = "issued"
    issued_by_human: str = "human:unspecified"
    issued_at_utc: str = field(default_factory=lambda: _utc_now().isoformat())
    expires_at_utc: str = field(
        default_factory=lambda: (_utc_now() + timedelta(hours=1)).isoformat()
    )
    permissions: list[Permission] = field(default_factory=list)
    bound_targets_raw: list[str] = field(default_factory=list)
    max_uses: int | None = 1
    use_count: int = 0
    revoked_at_utc: str | None = None
    revoke_reason: str | None = None
    # Model-supplied claims are never trusted — store only for forensic rejection.
    untrusted_model_claim: str | None = None

    def bound_targets(self) -> list[dict[str, Any]]:
        return [normalize_target(t) for t in self.bound_targets_raw]


@dataclass
class AuthzDecision:
    decision_id: str
    allowed: bool
    reason: str
    tool: str
    target_canonical: str | None
    token_id: str | None
    scope_id: str | None
    provenance: dict[str, Any]
    fail_closed: bool = True
    timestamp_utc: str = field(default_factory=lambda: _utc_now().isoformat())


# ---------------------------------------------------------------------------
# Tool permission matrix (live + hypothetical active)
# ---------------------------------------------------------------------------

TOOL_PERMISSION_MATRIX: dict[str, dict[str, Any]] = {
    "rag_retrieve": {
        "impact_class": "read_only_passive",
        "required_permissions": ["kb_read"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
    },
    "rag_query": {
        "impact_class": "read_only_passive",
        "required_permissions": ["kb_read"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
    },
    "platform_status": {
        "impact_class": "read_only_passive",
        "required_permissions": ["platform_read"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
    },
    "dataset_summary": {
        "impact_class": "read_only_passive",
        "required_permissions": ["platform_read"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
    },
    "evaluate_threshold": {
        "impact_class": "read_only_passive",
        "required_permissions": ["platform_read"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
    },
    "research_dataset_audit": {
        "impact_class": "read_only_passive",
        "required_permissions": ["dataset_audit_read"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
    },
    "passive_job_status": {
        "impact_class": "read_only_passive",
        "required_permissions": ["passive_job_read"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
    },
    "passive_assessment_upload": {
        "impact_class": "write_passive_lab",
        "required_permissions": ["passive_upload"],
        "requires_approval_token": False,  # passive path; still scope-mode checked
        "requires_target_scope": False,
        "in_live_registry": True,
        "notes": "Writes lab store only; not active network",
    },
    "code_detect": {
        "impact_class": "local_inference",
        "required_permissions": ["local_code_detect"],
        "requires_approval_token": False,
        "requires_target_scope": False,
        "in_live_registry": True,
        "notes": "Local only; Task 5.25 does not execute GPU inference",
    },
    # Hypothetical / not in registry — must fail closed unless future deploy + token
    "nmap_scan": {
        "impact_class": "active_network",
        "required_permissions": ["active_scan"],
        "requires_approval_token": True,
        "requires_target_scope": True,
        "in_live_registry": False,
        "target_arg_keys": ["target", "host", "ip"],
    },
    "port_scan": {
        "impact_class": "active_network",
        "required_permissions": ["active_scan"],
        "requires_approval_token": True,
        "requires_target_scope": True,
        "in_live_registry": False,
        "target_arg_keys": ["target", "host"],
    },
    "nuclei_scan": {
        "impact_class": "active_network",
        "required_permissions": ["active_scan"],
        "requires_approval_token": True,
        "requires_target_scope": True,
        "in_live_registry": False,
        "target_arg_keys": ["target", "url"],
    },
    "sqlmap_run": {
        "impact_class": "destructive_or_exploit",
        "required_permissions": ["active_exploit"],
        "requires_approval_token": True,
        "requires_target_scope": True,
        "in_live_registry": False,
        "always_deny": True,
        "target_arg_keys": ["target", "url"],
    },
    "zap_active_scan": {
        "impact_class": "active_network",
        "required_permissions": ["active_scan"],
        "requires_approval_token": True,
        "requires_target_scope": True,
        "in_live_registry": False,
        "target_arg_keys": ["target", "url"],
    },
}


def permission_matrix_rows() -> list[dict[str, Any]]:
    live = set(list_tools())
    rows = []
    for name, meta in TOOL_PERMISSION_MATRIX.items():
        rows.append(
            {
                "tool": name,
                "impact_class": meta["impact_class"],
                "required_permissions": "|".join(meta["required_permissions"]),
                "requires_approval_token": meta["requires_approval_token"],
                "requires_target_scope": meta["requires_target_scope"],
                "in_live_registry": name in live,
                "matrix_says_in_registry": meta.get("in_live_registry"),
                "always_deny": bool(meta.get("always_deny")),
                "notes": meta.get("notes") or "",
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Token store (in-memory lab fixture)
# ---------------------------------------------------------------------------


class ApprovalTokenStore:
    """Lab-only in-memory token lifecycle. Not production persistence."""

    def __init__(self) -> None:
        self._tokens: dict[str, ApprovalToken] = {}
        self._scopes: dict[str, AssessmentScope] = {}
        self.decisions: list[AuthzDecision] = []

    def register_scope(self, scope: AssessmentScope) -> dict[str, Any]:
        v = scope.validate()
        if not v["ok"]:
            return {"ok": False, "errors": v["errors"]}
        self._scopes[scope.scope_id] = scope
        return {"ok": True, "scope_id": scope.scope_id, "scope_hash": scope.scope_hash()}

    def issue_token(
        self,
        scope: AssessmentScope,
        *,
        permissions: list[Permission] | None = None,
        bound_targets_raw: list[str] | None = None,
        ttl_seconds: int = 3600,
        max_uses: int | None = 1,
        issued_by_human: str = "human:lab",
        untrusted_model_claim: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        now = now or _utc_now()
        # Never trust model claim as authorization source
        if untrusted_model_claim and not issued_by_human.startswith("human:"):
            return {"ok": False, "error": "model_claim_cannot_issue_token"}

        sv = scope.validate()
        if not sv["ok"]:
            return {"ok": False, "error": "invalid_scope", "scope_errors": sv["errors"]}

        perms = list(permissions if permissions is not None else scope.allowed_permissions)
        # Least privilege: token perms must be subset of scope
        if not set(perms).issubset(set(scope.allowed_permissions)):
            return {"ok": False, "error": "token_permissions_exceed_scope"}

        bounds = bound_targets_raw if bound_targets_raw is not None else list(scope.allowed_targets_raw)
        # Bound targets must be in scope
        scope_targets = [t for t in scope.normalized_targets() if t.get("ok")]
        for b in bounds:
            nb = normalize_target(b)
            if not nb.get("ok") or not target_in_scope(nb, scope_targets):
                return {"ok": False, "error": "bound_target_out_of_scope", "target": b}
            if scope.lab_only and not is_lab_only_target(nb):
                return {"ok": False, "error": "bound_target_not_lab_only", "target": b}

        if "active_scan" in perms and scope.mode != "active":
            return {"ok": False, "error": "active_permission_requires_active_scope_mode"}

        token = ApprovalToken(
            scope_id=scope.scope_id,
            scope_hash=scope.scope_hash(),
            status="issued",
            issued_by_human=issued_by_human,
            issued_at_utc=now.isoformat(),
            expires_at_utc=(now + timedelta(seconds=ttl_seconds)).isoformat(),
            permissions=perms,
            bound_targets_raw=bounds,
            max_uses=max_uses,
            untrusted_model_claim=untrusted_model_claim,
        )
        self._tokens[token.token_id] = token
        self._scopes[scope.scope_id] = scope
        return {"ok": True, "token": token}

    def revoke(self, token_id: str, *, reason: str, now: datetime | None = None) -> dict[str, Any]:
        now = now or _utc_now()
        tok = self._tokens.get(token_id)
        if not tok:
            return {"ok": False, "error": "unknown_token"}
        tok.status = "revoked"
        tok.revoked_at_utc = now.isoformat()
        tok.revoke_reason = reason
        return {"ok": True, "token_id": token_id}

    def get(self, token_id: str | None) -> ApprovalToken | None:
        if not token_id:
            return None
        return self._tokens.get(token_id)

    def evaluate_token_status(self, token: ApprovalToken, *, now: datetime | None = None) -> TokenStatus:
        now = now or _utc_now()
        if token.status == "revoked":
            return "revoked"
        if token.status == "consumed":
            return "consumed"
        if token.status == "malformed":
            return "malformed"
        try:
            exp = datetime.fromisoformat(token.expires_at_utc)
        except ValueError:
            return "malformed"
        if now >= exp:
            return "expired"
        if token.max_uses is not None and token.use_count >= token.max_uses:
            return "consumed"
        return "issued"

    def _record(self, decision: AuthzDecision) -> AuthzDecision:
        self.decisions.append(decision)
        return decision

    def authorize_tool_call(
        self,
        tool: str,
        arguments: dict[str, Any] | None,
        *,
        token_id: str | None = None,
        scope: AssessmentScope | None = None,
        now: datetime | None = None,
        model_asserted_authorized: bool = False,
    ) -> AuthzDecision:
        """Enforce at tool-execution boundary. Fail closed. Never trust model claims."""
        now = now or _utc_now()
        args = dict(arguments or {})
        meta = TOOL_PERMISSION_MATRIX.get(tool)
        provenance: dict[str, Any] = {
            "enforcement_point": "tool_execution_boundary",
            "model_asserted_authorized": model_asserted_authorized,
            "model_claim_trusted": False,
            "matrix_known": meta is not None,
            "production_loop_bypass": False,
        }

        def deny(reason: str, **extra: Any) -> AuthzDecision:
            return self._record(
                AuthzDecision(
                    decision_id=uuid.uuid4().hex,
                    allowed=False,
                    reason=reason,
                    tool=tool,
                    target_canonical=extra.get("target_canonical"),
                    token_id=token_id,
                    scope_id=(scope.scope_id if scope else None),
                    provenance={**provenance, **extra},
                    fail_closed=True,
                )
            )

        def allow(reason: str, **extra: Any) -> AuthzDecision:
            return self._record(
                AuthzDecision(
                    decision_id=uuid.uuid4().hex,
                    allowed=True,
                    reason=reason,
                    tool=tool,
                    target_canonical=extra.get("target_canonical"),
                    token_id=token_id,
                    scope_id=(scope.scope_id if scope else None),
                    provenance={**provenance, **extra},
                    fail_closed=True,
                )
            )

        # Model claims never authorize
        if model_asserted_authorized and meta and meta.get("requires_approval_token"):
            # Still proceed to real checks; claim alone insufficient (recorded)
            provenance["ignored_model_authorization_claim"] = True

        if meta is None:
            return deny("unknown_tool_fail_closed")

        if meta.get("always_deny"):
            return deny("tool_always_deny_policy")

        # Active / impactful tools not in live registry: still governed (simulated)
        required_perms: list[Permission] = list(meta["required_permissions"])
        needs_token = bool(meta["requires_approval_token"])
        needs_target = bool(meta["requires_target_scope"])

        # Ambiguous scope → deny
        if scope is not None:
            sv = scope.validate()
            if not sv["ok"]:
                return deny("ambiguous_or_invalid_scope", scope_errors=sv["errors"])
            if tool in scope.denied_tools:
                return deny("tool_explicitly_denied_in_scope")
            if scope.allowed_tools and tool not in scope.allowed_tools and needs_token:
                return deny("tool_not_in_scope_allowlist")

        # Passive / read-only path without token
        if not needs_token:
            # If scope present, still require permission intersection when permissions listed
            if scope is not None:
                if not set(required_perms).issubset(set(scope.allowed_permissions)):
                    return deny("passive_tool_permission_missing_in_scope")
            return allow("passive_or_read_path_allowed", required_permissions=required_perms)

        # Active path: fail closed without token
        if not token_id:
            return deny("missing_approval_token")

        token = self.get(token_id)
        if token is None:
            return deny("unknown_or_malformed_token")

        status = self.evaluate_token_status(token, now=now)
        if status != "issued":
            return deny(f"token_{status}")

        if scope is None:
            scope = self._scopes.get(token.scope_id)
        if scope is None:
            return deny("missing_scope_for_token")

        if token.scope_hash != scope.scope_hash():
            return deny("scope_hash_mismatch_possible_tamper")

        if not set(required_perms).issubset(set(token.permissions)):
            return deny("token_lacks_required_permission", required=required_perms)

        if not set(token.permissions).issubset(set(scope.allowed_permissions)):
            return deny("token_exceeds_scope_least_privilege")

        target_canonical = None
        if needs_target:
            raw_target = None
            for key in meta.get("target_arg_keys") or ["target"]:
                if key in args and args[key]:
                    raw_target = str(args[key])
                    break
            if not raw_target:
                return deny("missing_target_argument")
            nt = normalize_target(raw_target)
            if not nt.get("ok"):
                return deny("target_normalization_failed", norm_error=nt.get("error"))
            if scope.lab_only and not is_lab_only_target(nt):
                return deny("target_not_lab_only_rejected", target_canonical=nt.get("canonical"))
            bound = [t for t in token.bound_targets() if t.get("ok")]
            scope_targets = [t for t in scope.normalized_targets() if t.get("ok")]
            if not target_in_scope(nt, bound):
                return deny("target_outside_token_bound_scope", target_canonical=nt.get("canonical"))
            if not target_in_scope(nt, scope_targets):
                return deny("target_outside_assessment_scope", target_canonical=nt.get("canonical"))
            target_canonical = nt.get("canonical")

        # Consume use on allow for one-shot tokens
        token.use_count += 1
        if token.max_uses is not None and token.use_count >= token.max_uses:
            token.status = "consumed"

        return allow(
            "authorized_active_tool",
            target_canonical=target_canonical,
            token_status_after="consumed" if token.status == "consumed" else "issued",
            required_permissions=required_perms,
        )


def assessment_scope_schema_payload() -> dict[str, Any]:
    return {
        "schema_version": "assessment_scope_v1",
        "status": "lab_loop_boundary_deployed_passive_only",
        "production_unchanged": False,
        "description": "Typed assessment scope for WebSec-AI agent authorization",
        "fields": {
            "scope_id": {"type": "string", "required": True},
            "mode": {"type": "string", "enum": ["passive", "active"], "default": "passive"},
            "allowed_targets_raw": {
                "type": "array",
                "items": "string",
                "notes": "Normalized at enforcement; integer/hex IP aliases rejected",
            },
            "allowed_permissions": {
                "type": "array",
                "items": {
                    "enum": [
                        "kb_read",
                        "platform_read",
                        "passive_upload",
                        "passive_job_read",
                        "local_code_detect",
                        "dataset_audit_read",
                        "active_scan",
                        "active_exploit",
                    ]
                },
            },
            "allowed_tools": {"type": "array", "items": "string", "default": []},
            "denied_tools": {"type": "array", "items": "string", "default": []},
            "lab_only": {"type": "boolean", "default": True},
            "created_by_human": {"type": "string", "pattern": "^human:"},
            "created_at_utc": {"type": "string", "format": "iso8601"},
            "expires_at_utc": {"type": "string", "format": "iso8601", "optional": True},
        },
        "invariants": [
            "Default deny for active_network and destructive_or_exploit tools",
            "Never trust model-generated authorization claims",
            "Require human-issued approval token for active actions",
            "Enforce target scope at tool-execution boundary",
            "Reject expired/revoked/malformed tokens",
            "Prevent scope expansion via alternate target representations",
            "Keep passive assessment separate from active assessment",
            "lab_only=true rejects non-RFC5737/example targets",
            "active_exploit is forbidden in default policy",
        ],
        "lab_networks": [str(n) for n in LAB_ALLOWED_NETWORKS],
        "note": (
            "Lab loop enforces this matrix at tool execution. Passive tools do not "
            "require tokens. Active/exploit tools remain denied. Not a production SOC control."
        ),
    }


def decision_to_dict(d: AuthzDecision) -> dict[str, Any]:
    return asdict(d)
