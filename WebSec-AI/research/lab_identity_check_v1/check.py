"""The check itself: which pages belong to the first account, and who else can open them?

1. Each visitor walks the shop's ordinary links (GET, a few levels deep). Pages
   about one numbered item are noted but not walked through, so an address is
   only used if the shop itself showed it in a list.
2. "Private pages" = pages the first account is linked to and neither the second
   account nor a signed-out visitor is linked to. If a signed-out visitor is
   linked to pages of the same kind (/products/1), that kind is public.
3. "Private text" of such a page = lines the first account sees there that the
   other two saw nowhere on their own walk (menus and labels drop out), and that
   are not simply on most of the first account's pages ("Hello eve").
4. The page is asked for as the second account and signed out. How much of the
   private text came back decides the result.

The pair of answers then goes through the shared assessment pipeline, which
records the exchange, compares the identities, and links page -> request ->
answer -> finding. Only keyed fingerprints of the private lines go in.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from research.lab_identity_check_v1.store import save_run
from research.lab_identity_check_v1.visitor import LAB, Answer, Visitor
from research.ops_safety_v1 import EgressGovernor

MAX_WALK = 30
MAX_DEPTH = 3
MAX_PAGES = 25
MAX_SIMILAR = 3  # /orders/1, /orders/2, ... : a few are enough to judge the rule behind them
# Links that could change something, even though a well-built site would not do that on GET.
_LEAVE_ALONE = re.compile(r"log-?out|sign-?out|delete|remove|clear|reset|unsubscribe|cancel|download|stream", re.I)
_ITEM = re.compile(r"/(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{32,})(?=/|$)", re.I)
_RUNNING = threading.Lock()

SEEN_BY_SECOND = "second_account_sees_it"
SEEN_BY_ALL = "seen_without_sign_in"
PARTLY = "partly_visible"
BLOCKED = "blocked"
DIFFERENT = "different_content"
NOTHING_PRIVATE = "nothing_private_to_compare"


class CheckError(RuntimeError):
    """The check could not run; ``code`` says why."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def config() -> dict[str, Any]:
    path = os.environ.get("WEBSEC_LAB_ACCOUNTS", "").strip() or Path(__file__).with_name("lab_accounts.json")
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _path_of(page: str, href: str) -> str | None:
    """Same-shop path without its query, or None if the link should be left alone."""
    url = urlsplit(urljoin(LAB + page, href))
    if f"{url.scheme}://{url.netloc}" != LAB or _LEAVE_ALONE.search(url.path):
        return None
    if url.path.rsplit(".", 1)[-1].lower() in {"css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "pdf", "zip"}:
        return None
    return url.path or "/"


def _kind(path: str) -> str:
    """/orders/1 and /orders/2 are the same kind of page."""
    return _ITEM.sub("/#", path)


def walk(visitor: Visitor) -> tuple[set[str], dict[str, set[str]]]:
    """Follow ordinary links. Returns every address seen, and the text lines of each page opened."""
    linked, lines = {"/"}, {}
    todo, done = [("/", 0)], set()
    while todo and len(done) < MAX_WALK:
        page, depth = todo.pop(0)
        if page in done:
            continue
        done.add(page)
        answer = visitor.get(page)
        if answer.status != 200:
            continue
        lines[page] = set(answer.lines)
        if depth >= MAX_DEPTH:
            continue
        for href in answer.links:
            path = _path_of(page, href)
            if path and path not in linked:
                linked.add(path)
                if not _ITEM.search(path):
                    todo.append((path, depth + 1))
    return linked, lines


def _on_most_pages(pages: dict[str, set[str]]) -> set[str]:
    seen = Counter(line for lines in pages.values() for line in lines)
    return {line for line, n in seen.items() if n * 2 > len(pages)}


def _share(private: list[str], answer: Answer) -> float:
    return sum(line in set(answer.lines) for line in private) / len(private) if private else 0.0


def judge(private: list[str], second: Answer, nobody: Answer) -> str:
    if not private:
        return NOTHING_PRIVATE
    if 200 <= nobody.status < 300 and _share(private, nobody) == 1.0:
        return SEEN_BY_ALL
    if 200 <= second.status < 300:
        share = _share(private, second)
        return SEEN_BY_SECOND if share == 1.0 else PARTLY if share >= 0.3 else DIFFERENT
    return BLOCKED


def _exchange(answer: Answer, private: list[str], key: bytes) -> dict[str, Any]:
    marks = sorted(hmac.new(key, line.encode(), hashlib.sha256).hexdigest()[:16] for line in private if line in set(answer.lines))
    return {
        "method": "GET", "url": answer.url, "status": answer.status, "request_headers": answer.sent_headers,
        "response_body": json.dumps({"private_lines_seen": marks}),
    }


def _pair(cfg: dict[str, Any], pair_id: str) -> dict[str, Any]:
    pair = next((p for p in cfg["pairs"] if p["id"] == pair_id), None)
    if pair is None:
        raise CheckError("unknown_pair", f"No such pair of accounts: {pair_id}")
    return pair


def _visitors(n: int) -> list[Visitor]:
    governor = EgressGovernor(rate_per_sec=15.0, burst=15, max_concurrency=1)
    return [Visitor(governor) for _ in range(n)]


def _sign_in(visitor: Visitor, cfg: dict[str, Any], account: dict[str, str]) -> None:
    if not visitor.sign_in(cfg["login"], account):
        raise CheckError("sign_in_failed", f"The shop did not accept the demo account '{account['label']}'.")


def add_test_order(pair_id: str = "customer_customer") -> dict[str, Any]:
    """Place one ordinary order as the first demo account, unless it already has one."""
    cfg = config()
    account, order = _pair(cfg, pair_id)["first"], cfg["test_order"]
    if not _RUNNING.acquire(blocking=False):
        raise CheckError("already_running", "A check is already running.")
    try:
        visitor, = _visitors(1)
        _sign_in(visitor, cfg, account)

        def orders() -> set[str]:
            return {p for h in visitor.get(order["list"]).links if (p := _path_of(order["list"], h)) and _ITEM.search(p)}

        before = orders()
        if not before:
            visitor.submit(order["add"], order["item"])
            visitor.submit(order["place"], {})
        after = orders()
        visitor.sign_out(cfg["logout"])
    except OSError as exc:
        raise CheckError("shop_not_reachable", f"The shop at {LAB} did not answer.") from exc
    finally:
        _RUNNING.release()
    if not after:
        raise CheckError("order_not_placed", "The shop did not accept the test order.")
    return {"account": account["label"], "added": not before, "orders": sorted(after)}


def run_check(pair_id: str = "customer_customer", *, pipeline_roots: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = config()
    pair = _pair(cfg, pair_id)
    if not _RUNNING.acquire(blocking=False):
        raise CheckError("already_running", "A check is already running.")
    started = time.time()
    first, second, nobody = _visitors(3)
    try:
        for visitor, account in ((first, pair["first"]), (second, pair["second"])):
            _sign_in(visitor, cfg, account)
        first_links, first_lines = walk(first)
        second_links, second_lines = walk(second)
        nobody_links, nobody_lines = walk(nobody)
        public_kinds = {_kind(p) for p in nobody_links if _ITEM.search(p)}
        private_pages = sorted(p for p in first_links - second_links - nobody_links if _kind(p) not in public_kinds)
        ordinary = set().union(*second_lines.values(), *nobody_lines.values()) | _on_most_pages(first_lines)
        key = secrets.token_bytes(16)
        pages, exchanges = [], []
        by_shape: dict[str, list[str]] = {}
        for path in private_pages:
            by_shape.setdefault(_kind(path), []).append(path)
        for path in sorted(p for group in by_shape.values() for p in group[:MAX_SIMILAR])[:MAX_PAGES]:
            mine, theirs, open_ = first.get(path), second.get(path), nobody.get(path)
            private = [] if mine.status != 200 else sorted({x for x in mine.lines if x not in ordinary and len(x) > 1})
            result = judge(private, theirs, open_)
            pages.append({
                "page": path, "result": result, "private_lines": len(private),
                "first": {"status": mine.status},
                "second": {"status": theirs.status, "goes_to": urlsplit(theirs.location).path, "private_share": round(_share(private, theirs), 3)},
                "signed_out": {"status": open_.status, "goes_to": urlsplit(open_.location).path, "private_share": round(_share(private, open_), 3)},
            })
            if private:
                exchanges += [_exchange(mine, private, key), _exchange(theirs, private, key)]
        for visitor in (first, second):
            visitor.sign_out(cfg["logout"])
    except OSError as exc:  # includes URLError: the shop is not running
        raise CheckError("shop_not_reachable", f"The shop at {LAB} did not answer.") from exc
    finally:
        _RUNNING.release()

    from research.lab_assessment_v1 import run_assessment

    recorded = run_assessment(LAB, exchanges, **(pipeline_roots or {})).to_dict()
    evidence = {f["asset"].removeprefix("asset:"): f for f in recorded["findings"]}
    for page in pages:
        found = evidence.get(page["page"])
        if found:
            page["finding"] = {k: found[k] for k in ("finding_id", "status", "human_confirmed", "evidence", "graph_path")}
    counts = {name: sum(p["result"] == name for p in pages) for name in (SEEN_BY_SECOND, SEEN_BY_ALL, PARTLY, BLOCKED, DIFFERENT, NOTHING_PRIVATE)}
    run = {
        "schema": "lab_identity_check_v1",
        "run_id": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(started)) + "-" + secrets.token_hex(3),
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seconds": round(time.time() - started, 1),
        "target": LAB, "pair": pair_id, "first": pair["first"]["label"], "second": pair["second"]["label"],
        "requests": first.requests + second.requests + nobody.requests,
        "private_pages_found": len(private_pages), "private_pages_checked": len(pages),
        "counts": counts, "pages": pages, "needs_human_confirmation": True, "found_by": "lab_identity_check_v1 (a rule, not a language model)",
    }
    save_run(run)
    return run
