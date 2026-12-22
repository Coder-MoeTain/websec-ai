"""Ops-safety tests: egress governor (deterministic clock) + side-question."""

from __future__ import annotations

import pytest

from research.ops_safety_v1.egress_governor import EgressGovernor
from research.ops_safety_v1.side_question import SideQuestionBoard


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += dt


# --- egress governor ---------------------------------------------------------


def test_burst_then_rate_limited() -> None:
    clk = FakeClock()
    gov = EgressGovernor(rate_per_sec=1.0, burst=3, max_concurrency=10, clock=clk)
    allowed = []
    for _ in range(4):
        d = gov.acquire("127.0.0.1:3000")
        allowed.append(d.allowed)
        gov.release("127.0.0.1:3000")
    assert allowed == [True, True, True, False]


def test_tokens_refill_over_time() -> None:
    clk = FakeClock()
    gov = EgressGovernor(rate_per_sec=1.0, burst=1, max_concurrency=10, clock=clk)
    assert gov.acquire("h").allowed is True
    gov.release("h")
    blocked = gov.acquire("h")
    assert blocked.allowed is False and blocked.reason == "rate_limited"
    assert blocked.wait_seconds == pytest.approx(1.0, abs=1e-6)
    clk.advance(1.0)
    assert gov.acquire("h").allowed is True


def test_concurrency_cap() -> None:
    clk = FakeClock()
    gov = EgressGovernor(rate_per_sec=100.0, burst=100, max_concurrency=2, clock=clk)
    assert gov.acquire("h").allowed is True
    assert gov.acquire("h").allowed is True
    third = gov.acquire("h")
    assert third.allowed is False and third.reason == "max_concurrency"
    gov.release("h")
    assert gov.acquire("h").allowed is True


def test_backoff_on_429_and_503() -> None:
    clk = FakeClock()
    gov = EgressGovernor(rate_per_sec=100.0, burst=100, default_backoff=5.0, clock=clk)
    gov.record_response("h", 503)
    d = gov.acquire("h")
    assert d.allowed is False and d.reason == "backoff"
    assert d.wait_seconds == pytest.approx(5.0, abs=1e-6)
    clk.advance(5.0)
    assert gov.acquire("h").allowed is True


def test_retry_after_overrides_default_backoff() -> None:
    clk = FakeClock()
    gov = EgressGovernor(clock=clk)
    gov.record_response("h", 429, retry_after=12.0)
    assert gov.acquire("h").wait_seconds == pytest.approx(12.0, abs=1e-6)


def test_per_host_isolation() -> None:
    clk = FakeClock()
    gov = EgressGovernor(rate_per_sec=1.0, burst=1, clock=clk)
    assert gov.acquire("a").allowed is True
    # host "a" is now empty, but "b" has its own bucket.
    assert gov.acquire("b").allowed is True


# --- side-question board -----------------------------------------------------


def test_ask_blocks_intent_until_answered() -> None:
    board = SideQuestionBoard()
    q = board.ask("intent-1", "Is 127.0.0.1:3000 the only in-scope target?", options=["yes", "no"])
    assert board.is_blocking("intent-1") is True
    assert len(board.pending()) == 1
    board.answer(q.qid, "yes")
    assert board.is_blocking("intent-1") is False
    assert board.get(q.qid).status == "answered"


def test_answer_must_match_options() -> None:
    board = SideQuestionBoard()
    q = board.ask("i", "pick", options=["a", "b"])
    with pytest.raises(ValueError):
        board.answer(q.qid, "c")


def test_cannot_answer_twice() -> None:
    board = SideQuestionBoard()
    q = board.ask("i", "q")
    board.answer(q.qid, "ok")
    with pytest.raises(ValueError):
        board.answer(q.qid, "again")


def test_cancel_unblocks() -> None:
    board = SideQuestionBoard()
    q = board.ask("i", "q")
    board.cancel(q.qid)
    assert board.is_blocking("i") is False


def test_persistence_round_trip(tmp_path) -> None:
    b1 = SideQuestionBoard(root=tmp_path)
    q = b1.ask("i", "persist me?", options=["yes"])
    b1.answer(q.qid, "yes")
    b2 = SideQuestionBoard(root=tmp_path)
    reopened = b2.get(q.qid)
    assert reopened is not None and reopened.status == "answered" and reopened.answer == "yes"


def test_empty_question_rejected() -> None:
    board = SideQuestionBoard()
    with pytest.raises(ValueError):
        board.ask("i", "   ")
