"""Per-host egress noise governor: token bucket + concurrency + backoff.

Keeps authorized traffic polite: each host has a refilling token bucket (rate +
burst), a concurrency cap, and a backoff window that opens when the host returns
429/503. The governor never *expands* scope -- it only decides whether an
already-authorized call may proceed now or should wait. Independent
implementation of ARTEX's egress governor concept; MIT-licensed.

The clock is injectable so behaviour is deterministic under test. Jitter is off
by default (0.0) and, when enabled, draws from an injectable RNG.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    reason: str
    wait_seconds: float = 0.0
    host: str = ""


@dataclass
class _HostState:
    tokens: float
    last_refill: float
    in_flight: int = 0
    backoff_until: float = 0.0


class EgressGovernor:
    def __init__(
        self,
        *,
        rate_per_sec: float = 2.0,
        burst: int = 5,
        max_concurrency: int = 2,
        default_backoff: float = 5.0,
        jitter: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
        rng: Callable[[], float] | None = None,
    ) -> None:
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be > 0")
        self._rate = float(rate_per_sec)
        self._burst = int(burst)
        self._max_conc = int(max_concurrency)
        self._default_backoff = float(default_backoff)
        self._jitter = float(jitter)
        self._clock = clock
        self._rng = rng
        self._hosts: dict[str, _HostState] = {}
        self._lock = threading.Lock()

    def _state(self, host: str) -> _HostState:
        st = self._hosts.get(host)
        if st is None:
            st = _HostState(tokens=float(self._burst), last_refill=self._clock())
            self._hosts[host] = st
        return st

    def _refill(self, st: _HostState, now: float) -> None:
        elapsed = max(0.0, now - st.last_refill)
        if elapsed:
            st.tokens = min(float(self._burst), st.tokens + elapsed * self._rate)
            st.last_refill = now

    def acquire(self, host: str) -> EgressDecision:
        """Try to admit one call to ``host`` now."""
        now = self._clock()
        with self._lock:
            st = self._state(host)
            if now < st.backoff_until:
                return EgressDecision(False, "backoff", round(st.backoff_until - now, 6), host)
            if st.in_flight >= self._max_conc:
                return EgressDecision(False, "max_concurrency", 0.0, host)
            self._refill(st, now)
            if st.tokens < 1.0:
                wait = (1.0 - st.tokens) / self._rate
                return EgressDecision(False, "rate_limited", round(wait, 6), host)
            st.tokens -= 1.0
            st.in_flight += 1
            extra = 0.0
            if self._jitter > 0.0:
                r = self._rng() if self._rng is not None else 0.0
                extra = round(self._jitter * r, 6)
            return EgressDecision(True, "admitted", extra, host)

    def release(self, host: str) -> None:
        with self._lock:
            st = self._hosts.get(host)
            if st and st.in_flight > 0:
                st.in_flight -= 1

    def record_response(self, host: str, status: int, *, retry_after: float | None = None) -> None:
        """Open a backoff window when the host signals overload (429/503)."""
        if status not in (429, 503):
            return
        now = self._clock()
        delay = float(retry_after) if retry_after is not None else self._default_backoff
        with self._lock:
            st = self._state(host)
            st.backoff_until = max(st.backoff_until, now + delay)

    def snapshot(self, host: str) -> dict[str, float]:
        now = self._clock()
        with self._lock:
            st = self._state(host)
            self._refill(st, now)
            return {
                "tokens": round(st.tokens, 4),
                "in_flight": float(st.in_flight),
                "backoff_remaining": round(max(0.0, st.backoff_until - now), 4),
            }
