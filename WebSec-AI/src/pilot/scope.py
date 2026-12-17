"""Allowlist checks for staging hosts supplied by the operator.

These functions inspect URLs already collected. They do not resolve names,
open connections, or follow links.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit


class ScopeRejected(ValueError):
    def __init__(self, reasons: list[str]):
        self.reasons = reasons
        super().__init__("; ".join(reasons))


def check_target(url: str, method: str, authorization: dict[str, Any]) -> list[str]:
    """Return scope errors for one URL and method. An empty list means in scope."""
    errors: list[str] = []
    parts = urlsplit(str(url or "").strip())
    if parts.scheme not in {"http", "https"}:
        errors.append("only http and https targets can be in scope")
    if parts.username or parts.password:
        errors.append("credentials in the target URL are not accepted")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        errors.append("target has no host")
    else:
        port = parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        allowed_ports = authorization.get("approved_ports")
        if allowed_ports is None:
            allowed = {80, 443}
        else:
            allowed = {int(item) for item in allowed_ports}
        if port not in allowed:
            errors.append(f"port {port} is outside the approved ports")
        domains = {_host(item) for item in authorization.get("approved_domains") or []}
        addresses = {str(item).strip().lower() for item in authorization.get("approved_ips") or []}
        if host not in domains and host not in addresses:
            errors.append(f"{host} is outside the approved staging hosts")
    path = parts.path or "/"
    excluded = authorization.get("excluded_paths") or []
    if any(_path_match(path, item) for item in excluded):
        errors.append(f"{path} is an excluded path")
    approved = authorization.get("approved_paths") or []
    if not any(_path_match(path, item) for item in approved):
        errors.append(f"{path} is outside the approved paths")
    methods = {str(item).upper() for item in authorization.get("approved_methods") or []}
    if str(method or "").upper() not in methods:
        errors.append(f"{str(method or '').upper() or 'missing method'} is not an approved method")
    return errors


def check_redirect(location: str, method: str, authorization: dict[str, Any]) -> list[str]:
    """Re-check a redirect destination before any follow. Discovery does not authorize it."""
    return check_target(location, method, authorization)


class RequestBudget:
    """Counts reservations. It does not send requests."""

    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.used = 0
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True

    def reserve(self, url: str, method: str, authorization: dict[str, Any]) -> None:
        if self.stopped:
            raise ScopeRejected(["scanning is stopped"])
        errors = check_target(url, method, authorization)
        if errors:
            raise ScopeRejected(errors)
        if self.used + 1 > self.maximum:
            raise ScopeRejected([f"request budget of {self.maximum} is exhausted"])
        self.used += 1


def partition_targets(targets: list[dict[str, Any]], authorization: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Split a supplied URL list into in-scope endpoints and refused targets."""
    accepted: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    for target in targets:
        url = str(target.get("url") or "")
        method = str(target.get("method") or "")
        reasons = check_target(url, method, authorization)
        record = {
            "url": url,
            "method": method.upper(),
            "authentication": target.get("authentication"),
            "parameters": list(target.get("parameters") or []),
            "role": target.get("role"),
            "workflow": target.get("workflow"),
        }
        if reasons:
            refused.append({**record, "reasons": reasons})
        else:
            accepted.append(record)
    return {"in_scope": accepted, "refused": refused}


def _host(value: str) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if "://" in text:
        text = (urlsplit(text).hostname or "").lower().rstrip(".")
    return text


def _path_match(path: str, rule: str) -> bool:
    rule_path = rule if str(rule).startswith("/") else f"/{rule}"
    target = path if path.startswith("/") else f"/{path}"
    if rule_path.endswith("/"):
        return target.startswith(rule_path) or f"{target}/" == rule_path
    return target == rule_path or target.startswith(f"{rule_path}/")
