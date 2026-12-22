"""Declarative egress allowlist. Default: lab only, deny all else, fail-closed."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from research.lab_scope import DESIGNATED_LAB_HOST, DESIGNATED_LAB_PORT

# Loopback aliases that resolve to the lab host.
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


@dataclass(frozen=True)
class AllowRule:
    host: str
    port: int

    def matches(self, host: str, port: int) -> bool:
        h = (host or "").strip().lower()
        want = self.host.strip().lower()
        host_ok = h == want or (want in _LOOPBACK and h in _LOOPBACK)
        return host_ok and int(port) == int(self.port)


@dataclass(frozen=True)
class NetworkPolicy:
    """Egress allowlist. Nothing is allowed unless an explicit rule matches."""

    allow: tuple[AllowRule, ...] = field(default_factory=tuple)
    deny_all_else: bool = True  # kept for clarity; fail-closed is unconditional

    def egress_allowed(self, host: str, port: int) -> bool:
        if not host:
            return False
        try:
            port = int(port)
        except (TypeError, ValueError):
            return False
        return any(rule.matches(host, port) for rule in self.allow)

    def allowlist(self) -> list[dict[str, object]]:
        return [{"host": r.host, "port": r.port} for r in self.allow]


def lab_only_policy() -> NetworkPolicy:
    """The only egress permitted is the designated lab."""
    host = DESIGNATED_LAB_HOST or "127.0.0.1"
    port = int(DESIGNATED_LAB_PORT or 3000)
    return NetworkPolicy(allow=(AllowRule(host=host, port=port),))


def split_host_port(url_or_hostport: str, default_port: int = 80) -> tuple[str, int]:
    """Parse ``host:port`` or a URL into ``(host, port)``. Fail-closed on junk."""
    s = (url_or_hostport or "").strip()
    if "://" in s:
        parts = urlsplit(s)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else default_port)
        return host, int(port)
    if s.count(":") == 1:
        host, _, p = s.partition(":")
        try:
            return host, int(p)
        except ValueError:
            return host, default_port
    return s, default_port
