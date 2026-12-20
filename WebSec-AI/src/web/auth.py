"""Bearer-token authentication and RBAC for the research console.

Tokens are configured via environment (never hardcoded):

- ``WEBSEC_API_TOKENS``: JSON object mapping token string -> role
- or ``WEBSEC_API_TOKEN`` + optional ``WEBSEC_API_ROLE`` (default admin)

Roles: viewer < analyst < researcher < admin
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Callable

from fastapi import Cookie, Depends, Header, HTTPException, Request, status

SESSION_COOKIE = "websec_session"
SESSION_TTL_SECONDS = 12 * 60 * 60
MAX_SESSIONS = 1024
ROLES = ("viewer", "analyst", "researcher", "admin")
ROLE_RANK = {name: index for index, name in enumerate(ROLES)}

CAPABILITIES: dict[str, set[str]] = {
    "viewer": {"read"},
    "analyst": {"read", "detect", "assess_read"},
    "researcher": {"read", "detect", "evaluate", "assess_read", "assess_manage"},
    "admin": {"read", "detect", "evaluate", "train", "export", "config",
              "assess_read", "assess_manage", "assess_audit"},
}


@dataclass(frozen=True)
class Principal:
    role: str
    token_fingerprint: str
    via: str  # bearer | cookie


def auth_configured() -> bool:
    return bool(load_token_roles())


def open_access_allowed() -> bool:
    """Local research mode: skip the login gate unless production or auth is required.

    Defaults to open on non-production hosts. Set ``WEBSEC_REQUIRE_AUTH=1`` to force
    the bearer/session gate, or ``WEBSEC_OPEN_ACCESS=0`` to disable open mode when
    tokens are configured.
    """
    if production_mode():
        return False
    require = os.environ.get("WEBSEC_REQUIRE_AUTH", "").strip().lower() in {"1", "true", "yes"}
    if require:
        return False
    explicit = os.environ.get("WEBSEC_OPEN_ACCESS", "1").strip().lower()
    if explicit in {"0", "false", "no"}:
        return not auth_configured()
    return True


OPEN_PRINCIPAL = Principal(role="admin", token_fingerprint="open", via="open")


def _secret(name: str) -> str:
    value = os.environ.get(name, "").strip()
    filename = os.environ.get(f"{name}_FILE", "").strip()
    if not filename:
        return value
    if value:
        raise RuntimeError(f"Configure only one of {name} and {name}_FILE")
    try:
        path = Path(filename)
        if not path.is_file():
            raise OSError("Not a regular file")
        with path.open("rb") as handle:
            data = handle.read(65_537)
        if not data or len(data) > 65_536 or not (value := data.decode("utf-8").strip()):
            raise ValueError("Invalid secret file length")
    except (OSError, ValueError):
        raise RuntimeError(f"{name}_FILE must contain a readable nonempty UTF-8 secret") from None
    return value


def load_token_roles() -> dict[str, str]:
    raw = _secret("WEBSEC_API_TOKENS")
    if raw:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            raise RuntimeError("WEBSEC_API_TOKENS must be valid JSON object") from None
        if not isinstance(payload, dict) or not payload:
            raise RuntimeError("WEBSEC_API_TOKENS must be a non-empty JSON object")
        out: dict[str, str] = {}
        for token, role in payload.items():
            role_s = str(role).strip().lower()
            if role_s not in ROLE_RANK:
                raise RuntimeError("Unknown role in WEBSEC_API_TOKENS")
            if not token.strip() or len(token) > 4096:
                raise RuntimeError("Invalid credential length in WEBSEC_API_TOKENS")
            out[str(token)] = role_s
        return out
    single = _secret("WEBSEC_API_TOKEN")
    if not single:
        return {}
    role = os.environ.get("WEBSEC_API_ROLE", "admin").strip().lower()
    if role not in ROLE_RANK or len(single) > 4096:
        raise RuntimeError("Invalid WEBSEC_API_ROLE or credential length")
    return {single: role}


_sessions: dict[str, dict[str, Any]] = {}
_session_lock = threading.Lock()
_sessions_loaded = False


def _session_store_path() -> Path | None:
    explicit = os.environ.get("WEBSEC_SESSION_STORE", "").strip()
    if explicit:
        return Path(explicit)
    if production_mode() or os.environ.get("WEBSEC_PERSIST_SESSIONS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }:
        from src.paths import LOGS_DIR

        return LOGS_DIR / "web_sessions.json"
    return None


def _load_sessions_locked() -> None:
    global _sessions_loaded
    if _sessions_loaded:
        return
    _sessions_loaded = True
    path = _session_store_path()
    if path is None or not path.is_file():
        return
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(payload, dict):
        return
    now = time.time()
    for sid, record in payload.items():
        if not isinstance(record, dict):
            continue
        if float(record.get("expires_at", 0)) <= now:
            continue
        if record.get("role") not in ROLE_RANK or not record.get("fingerprint"):
            continue
        _sessions[str(sid)] = {
            "role": str(record["role"]),
            "fingerprint": str(record["fingerprint"]),
            "created_at": float(record.get("created_at", now)),
            "expires_at": float(record["expires_at"]),
        }


def reset_sessions() -> None:
    """Drop in-memory sessions and reload from disk on next access. Tests use this."""
    global _sessions_loaded
    with _session_lock:
        _sessions.clear()
        _sessions_loaded = False


def _save_sessions_locked() -> None:
    path = _session_store_path()
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(_sessions, indent=2), encoding="utf-8")
    tmp.replace(path)


def production_mode() -> bool:
    env = os.environ.get("WEBSEC_ENV", "").strip().lower()
    flag = os.environ.get("WEBSEC_PRODUCTION", "").strip().lower()
    return env in {"production", "prod"} or flag in {"1", "true", "yes", "on"}


def cookie_settings() -> dict[str, Any]:
    """HttpOnly and SameSite=strict always. Secure cannot be disabled in production."""
    explicit = os.environ.get("WEBSEC_COOKIE_SECURE", "").strip().lower()
    if production_mode():
        secure = True
    elif explicit in {"1", "true", "yes"}:
        secure = True
    else:
        secure = False
    return {
        "httponly": True,
        "secure": secure,
        "samesite": "strict",
        "path": "/",
        "max_age": SESSION_TTL_SECONDS,
    }


def _purge_sessions(now: float) -> None:
    _load_sessions_locked()
    expired = [sid for sid, record in _sessions.items() if float(record.get("expires_at", 0)) <= now]
    for sid in expired:
        _sessions.pop(sid, None)
    if len(_sessions) > MAX_SESSIONS:
        ordered = sorted(_sessions.items(), key=lambda item: float(item[1].get("created_at", 0)))
        for sid, _record in ordered[: len(_sessions) - MAX_SESSIONS]:
            _sessions.pop(sid, None)


def create_session(token: str) -> tuple[str, Principal] | None:
    principal = _resolve_token(token)
    if principal is None:
        return None
    sid = secrets.token_urlsafe(32)
    now = time.time()
    with _session_lock:
        _purge_sessions(now)
        _sessions[sid] = {
            "role": principal.role,
            "fingerprint": principal.token_fingerprint,
            "created_at": now,
            "expires_at": now + SESSION_TTL_SECONDS,
        }
        _purge_sessions(now)
        _save_sessions_locked()
    return sid, principal


def principal_from_session(session_id: str | None) -> Principal | None:
    if not session_id:
        return None
    now = time.time()
    with _session_lock:
        _load_sessions_locked()
        record = _sessions.get(session_id)
        if record is None:
            return None
        if float(record.get("expires_at", 0)) <= now or not any(
            role == record["role"] and secrets.compare_digest(fingerprint(token), record["fingerprint"])
            for token, role in load_token_roles().items()
        ):
            _sessions.pop(session_id, None)
            _save_sessions_locked()
            return None
        return Principal(role=str(record["role"]), token_fingerprint=str(record["fingerprint"]), via="cookie")


def revoke_session(session_id: str | None) -> None:
    if not session_id:
        return
    with _session_lock:
        _load_sessions_locked()
        _sessions.pop(session_id, None)
        _save_sessions_locked()


def session_count() -> int:
    with _session_lock:
        _purge_sessions(time.time())
        return len(_sessions)


def fingerprint(token: str) -> str:
    value = b"WebSec-AI principal v1\x00" + token.encode("utf-8")
    key = _secret("WEBSEC_AUTH_FINGERPRINT_KEY")
    return (hmac.new(key.encode(), value, hashlib.sha256).hexdigest() if key else
            hashlib.sha256(value).hexdigest())[:32]


def _resolve_token(token: str | None) -> Principal | None:
    if not token:
        return None
    roles = load_token_roles()
    # Constant-time-ish scan against configured tokens.
    matched_role = None
    for configured, role in roles.items():
        if secrets.compare_digest(configured.encode("utf-8"), token.encode("utf-8")):
            matched_role = role
            break
    if matched_role is None:
        return None
    return Principal(role=matched_role, token_fingerprint=fingerprint(token), via="bearer")


def extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def principal_from_request(
    authorization: str | None = None,
    session_token: str | None = None,
) -> Principal | None:
    bearer = extract_bearer(authorization)
    if bearer:
        return _resolve_token(bearer)
    return principal_from_session(session_token.strip() if session_token else None)


def require_capability(capability: str) -> Callable[..., Principal]:
    async def dependency(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        websec_session: Annotated[str | None, Cookie()] = None,
    ) -> Principal:
        if open_access_allowed():
            request.state.principal = OPEN_PRINCIPAL
            return OPEN_PRINCIPAL
        if not auth_configured():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "error": "auth_not_configured",
                    "message": "Set WEBSEC_API_TOKEN or WEBSEC_API_TOKENS before using the API.",
                },
            )
        principal = principal_from_request(authorization, websec_session)
        if principal is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": "unauthorized", "message": "Valid Bearer token or session cookie required."},
                headers={"WWW-Authenticate": "Bearer"},
            )
        allowed = CAPABILITIES.get(principal.role, set())
        if capability not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "forbidden",
                    "message": f"Role '{principal.role}' cannot perform '{capability}'.",
                    "role": principal.role,
                    "capability": capability,
                },
            )
        request.state.principal = principal
        return principal

    return dependency


RequireRead = Annotated[Principal, Depends(require_capability("read"))]
RequireDetect = Annotated[Principal, Depends(require_capability("detect"))]
RequireEvaluate = Annotated[Principal, Depends(require_capability("evaluate"))]
RequireTrain = Annotated[Principal, Depends(require_capability("train"))]
RequireExport = Annotated[Principal, Depends(require_capability("export"))]


def public_bind_allowed(host: str) -> tuple[bool, str]:
    """Refuse non-loopback binds unless explicitly allowed with auth configured."""
    normalized = (host or "").strip().lower()
    loopback = normalized in {"127.0.0.1", "localhost", "::1"}
    if loopback:
        return True, "loopback"
    allow = os.environ.get("WEBSEC_ALLOW_PUBLIC_BIND", "").strip() in {"1", "true", "yes"}
    if not allow:
        return False, "Set WEBSEC_ALLOW_PUBLIC_BIND=1 and configure API tokens to bind publicly."
    if not auth_configured():
        return False, "Public bind requires WEBSEC_API_TOKEN or WEBSEC_API_TOKENS."
    return True, "public_allowed"


def safe_client_error(code: str, message: str, *, status_code: int = 400) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"error": code, "message": message})
