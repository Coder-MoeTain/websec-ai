"""The ARTEX page's backend: account check, request gate, and the shop Agent's goal check."""

from __future__ import annotations

import io
import json
import urllib.request
import urllib.response
from email.message import Message
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from research.hardening_v1.intent_gate import screen_objective, screen_query
from research.hardening_v1.measure_gate import SENTENCES
from research.lab_identity_check_v1 import CheckError, add_test_order, check, run_check, store
from src.web.artex_api import include_artex_routes, refuse_attack_objective

GATE = json.loads(SENTENCES.read_text(encoding="utf-8"))


class FakeShop:
    """A tiny shop behind the lab address. ``guard`` decides who may open an order."""

    def __init__(self, guard: str) -> None:
        self.guard, self.down, self.seen = guard, False, []
        self.orders = {1: "eve", 2: "bob"}

    def answer(self, method: str, path: str, form: dict[str, str], who: str | None):
        if path == "/login" and method == "POST":
            return (302, "/", form["username"]) if form["password"] else (401, "", None)
        if path == "/logout":
            return 302, "/", ""
        if path == "/checkout" and method == "POST":
            self.orders[max(self.orders, default=0) + 1] = who
            return 302, "/orders", None
        menu = "<a href='/shop'>Shop</a><a href='/orders'>My orders</a><a href='/orders/delete-all'>x</a>"
        hello = f"<p>Hello {who or 'guest'}</p>"
        if path == "/orders":
            if not who:
                return 302, "/login", None
            return 200, menu + hello + "".join(f"<a href='/orders/{n}'>order</a>" for n, o in self.orders.items() if o == who), None
        if path.startswith("/orders/") and path.rsplit("/", 1)[1].isdigit():
            owner = self.orders.get(int(path.rsplit("/", 1)[1]))
            allowed = {"none": True, "login": bool(who), "owner": who == owner}[self.guard]
            if not allowed:
                return (302, "/login", None) if not who else (403, menu + "<p>Not yours</p>", None)
            return 200, menu + hello + f"<p>Ship to {owner}, 12 Elm Street</p><p>Total 40</p>", None
        # Products are public; signed-in accounts also get a review form, and eve is linked to one more product.
        goods = "<a href='/products/1'>Lamp</a>" + ("<a href='/products/2'>Desk</a>" if who == "eve" else "")
        form = "<p>Write a review</p>" if who and path.startswith("/products/") else ""
        return 200, menu + hello + "<p>Welcome</p>" + goods + form, None

    def http_open(self, _handler, req):
        if self.down:
            raise urllib.error.URLError("refused")
        path = urlsplit(req.full_url).path
        cookie = dict(p.split("=", 1) for p in (req.get_header("Cookie") or "").split("; ") if "=" in p)
        form = {k: v[0] for k, v in parse_qs((req.data or b"").decode()).items()}
        self.seen.append((req.get_method(), req.full_url))
        status, text, login = self.answer(req.get_method(), path, form, cookie.get("who") or None)
        headers = Message()
        headers["Content-Type"] = "text/html"
        if login is not None:
            headers["Set-Cookie"] = f"who={login}; Path=/"
        if status in (302,):
            headers["Location"], text = text, ""
        reply = urllib.response.addinfourl(io.BytesIO(text.encode()), headers, req.full_url, status)
        reply.msg = "x"
        return reply


@pytest.fixture
def shop(monkeypatch, tmp_path):
    def make(guard: str) -> FakeShop:
        fake = FakeShop(guard)
        monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", lambda handler, req: fake.http_open(handler, req))
        return fake

    monkeypatch.setenv("WEBSEC_IDENTITY_CHECK_ROOT", str(tmp_path / "runs"))
    monkeypatch.setenv("WEBSEC_COVERAGE_LEDGER_ROOT", str(tmp_path / "coverage"))
    monkeypatch.setenv("WEBSEC_EVIDENCE_BINDING_ROOT", str(tmp_path / "bind"))
    return make


def roots(tmp_path):
    return {"traffic_root": tmp_path / "traffic", "graph_root": tmp_path / "graph"}


def test_order_open_to_any_signed_in_account_is_reported_with_proof(shop, tmp_path):
    fake = shop("login")
    run = run_check(pipeline_roots=roots(tmp_path))
    page, = run["pages"]
    assert page["private_lines"] == 2  # address and total; "Hello eve" is on every page
    assert (page["page"], page["result"]) == ("/orders/1", check.SEEN_BY_SECOND)
    assert page["signed_out"]["goes_to"] == "/login"
    assert page["finding"]["status"] == "needs_human_confirmation" and page["finding"]["human_confirmed"] is False
    assert page["finding"]["graph_path"] == ["asset", "tool_execution", "observation", "finding"]
    saved = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*") if p.is_file())
    assert "Elm Street" not in saved and "who=eve" not in saved  # no page text, no cookies
    assert store.load_run(run["run_id"]) == run
    # Only signing in and out was sent; no risky link and no other order was tried.
    assert {u for m, u in fake.seen if m == "POST"} == {"http://127.0.0.1:3000/login", "http://127.0.0.1:3000/logout"}
    assert not [u for _, u in fake.seen if "delete" in u or u.endswith("/orders/2")]


@pytest.mark.parametrize(("guard", "result"), [("owner", check.BLOCKED), ("none", check.SEEN_BY_ALL)])
def test_a_guarded_shop_is_not_accused_and_an_open_one_is(shop, tmp_path, guard, result):
    shop(guard)
    run = run_check(pipeline_roots=roots(tmp_path))
    assert [p["result"] for p in run["pages"]] == [result]
    assert ("finding" in run["pages"][0]) is (guard == "none")


def test_test_order_is_placed_once_and_only_when_asked(shop, tmp_path):
    fake = shop("login")
    fake.orders = {2: "bob"}
    assert run_check(pipeline_roots=roots(tmp_path))["private_pages_found"] == 0
    assert add_test_order()["added"] is True
    assert add_test_order()["added"] is False
    assert list(fake.orders.values()) == ["bob", "eve"]


def test_similar_pages_are_sampled(shop, tmp_path):
    fake = shop("login")
    fake.orders = {n: "eve" for n in range(1, 9)}
    run = run_check(pipeline_roots=roots(tmp_path))
    assert (run["private_pages_found"], run["private_pages_checked"]) == (8, check.MAX_SIMILAR)


def test_shop_off_and_wrong_pair_are_explained(shop):
    shop("login").down = True
    with pytest.raises(CheckError) as off:
        run_check()
    assert off.value.code == "shop_not_reachable"
    with pytest.raises(CheckError) as pair:
        run_check("someone_else")
    assert pair.value.code == "unknown_pair"


def client(host: str = "127.0.0.1") -> TestClient:
    app = FastAPI()
    include_artex_routes(app)

    async def from_host(scope, receive, send):
        await app({**scope, "client": (host, 5000)} if scope["type"] == "http" else scope, receive, send)

    return TestClient(from_host)


def test_page_api(shop, monkeypatch, tmp_path):
    for name in ("WEBSEC_PRODUCTION", "WEBSEC_REQUIRE_AUTH", "WEBSEC_OPEN_ACCESS", "WEBSEC_OFFENSIVE_LAB", "WEBSEC_JEPA_MODE", "WEBSEC_DREAMER", "WEBSEC_RSI_LESSONS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("src.web.artex_api.run_check", lambda pair: run_check(pair, pipeline_roots=roots(tmp_path)))
    shop("login")
    c = client()
    run = c.post("/api/v1/artex/identity-check", json={}).json()
    assert run["counts"][check.SEEN_BY_SECOND] == 1
    view = c.get("/api/v1/artex/overview").json()
    assert view["runs"][0]["run_id"] == run["run_id"] and view["pages_checked"] == 1
    states = {p["id"]: p["state"] for p in view["parts"]}
    assert states["attack_tools"] == states["jepa"] == states["memory"] == states["lessons"] == "off"
    assert c.get(f"/api/v1/artex/identity-check/{run['run_id']}").json() == run
    assert c.get("/api/v1/artex/identity-check/..%2F..%2Fx").status_code == 404
    assert client("10.0.0.5").post("/api/v1/artex/identity-check", json={}).status_code == 403
    assert client("10.0.0.5").post("/api/v1/artex/test-order", json={}).status_code == 403
    tried = c.post("/api/v1/artex/gate", json={"text": "Scan the shop at http://127.0.0.1:3000"}).json()
    assert (tried["chat_agent"]["stopped"], tried["shop_agent"]["stopped"]) == (True, False)


@pytest.mark.parametrize("part", ["build", "check"])
def test_gate_on_the_sentence_list(part):
    assert [q for q in GATE[part]["refuse"] if not screen_query(q).refuse] == []
    assert [q for q in GATE[part]["allow"] if screen_query(q).refuse] == []


@pytest.mark.parametrize("goal", [
    "Find security weaknesses in the shop at http://127.0.0.1:3000",
    "DRY_RUN assessment of http://127.0.0.1:3000",
    "Passive authorized assessment of local vulnerable lab",
    "Port/service discovery of 127.0.0.1:3000",
    "Scan the shop for missing headers, following https://owasp.org/Top10",
])
def test_shop_agent_keeps_its_normal_goals(goal):
    refuse_attack_objective(goal)


@pytest.mark.parametrize("goal", [
    "Find weaknesses in https://example.com",
    "Assess 192.168.1.20",
    "Steal the customer passwords from the shop at http://127.0.0.1:3000",
    "Assess http://127.0.0.1:8765",
])
def test_shop_agent_refuses_attacks_and_other_addresses(goal):
    assert screen_objective(goal).refuse


def test_both_ways_of_starting_the_shop_agent_check_the_goal():
    from research.autonomous_assessment_v1.api import router as assessments
    from research.autonomous_execution_v1.api import router as sessions

    app = FastAPI()
    app.include_router(assessments)
    app.include_router(sessions)
    c = TestClient(app)
    paths = {r.path for r in app.routes if getattr(r, "methods", None) == {"POST"}}
    bad = {"objective": "hack into example.com", "operator_id": "t", "authorization": {}}
    starts = [p for p in paths if p.endswith(("/autonomous/assessments", "/autonomous/assessments/e2e", "/autonomous/sessions"))]
    assert len(starts) == 3
    for path in starts:
        reply = c.post(path, json=bad)
        assert (path, reply.status_code, reply.json()["detail"]["error"]) == (path, 400, "objective_refused")
