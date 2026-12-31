"""One visitor of the shop: keeps its own cookies, makes GET requests, signs in and out."""

from __future__ import annotations

import http.cookiejar
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser

from research.containment_v1 import assert_egress_allowed
from research.hardening_v1.target_gate import pin_and_check
from research.ops_safety_v1 import EgressGovernor

LAB = "http://127.0.0.1:3000"
MAX_BYTES = 512_000
TIMEOUT = 8.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003 - a redirect is an answer, not a next step
        return None


class _Page(HTMLParser):
    """Visible text, line by line, and the addresses of ordinary links."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.lines: list[str] = []
        self.links: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "template"}:
            self._skip += 1
        elif tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "template"} and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        text = " ".join(data.split())
        if text and not self._skip:
            self.lines.append(text)


@dataclass
class Answer:
    url: str
    status: int
    sent_headers: dict[str, str]
    location: str = ""
    lines: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)


class Visitor:
    def __init__(self, governor: EgressGovernor, *, base: str = LAB) -> None:
        self.base = base
        self._governor = governor
        self._jar = http.cookiejar.CookieJar()
        self._open = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPCookieProcessor(self._jar)
        ).open
        self.requests = 0

    def _send(self, path: str, form: dict[str, str] | None = None) -> Answer:
        url = urllib.parse.urljoin(self.base, path)
        assert_egress_allowed(url)
        pin = pin_and_check(url)
        if not pin.ok:
            raise PermissionError(f"not the lab shop: {url} ({pin.reason})")
        host = urllib.parse.urlsplit(url).netloc
        while not (turn := self._governor.acquire(host)).allowed:
            time.sleep(min(max(turn.wait_seconds, 0.02), 5.0))
        headers = {"User-Agent": "websec-lab-identity-check/1", "Accept": "text/html"}
        cookies = "; ".join(f"{c.name}={c.value}" for c in self._jar)
        body = urllib.parse.urlencode(form).encode() if form is not None else None
        try:
            try:
                reply = self._open(urllib.request.Request(url, data=body, headers=headers), timeout=TIMEOUT)
            except urllib.error.HTTPError as exc:  # 3xx, 4xx and 5xx are answers too
                reply = exc
            with reply:
                self.requests += 1
                html = "html" in (reply.headers.get("Content-Type") or "")
                raw = reply.read(MAX_BYTES) if html else b""
                status, location = reply.status, reply.headers.get("Location") or ""
            self._governor.record_response(host, status)
        finally:
            self._governor.release(host)
        page = _Page()
        page.feed(raw.decode("utf-8", "replace"))
        return Answer(url, status, {**headers, **({"Cookie": cookies} if cookies else {})}, location, page.lines, page.links)

    def get(self, path: str) -> Answer:
        return self._send(path)

    def submit(self, path: str, form: dict[str, str]) -> Answer:
        return self._send(path, form)

    def sign_in(self, login: dict[str, str], account: dict[str, str]) -> bool:
        self.get(login["path"])
        answer = self._send(
            login["path"], {login["user_field"]: account["username"], login["password_field"]: account["password"]}
        )
        return 300 <= answer.status < 400

    def sign_out(self, path: str) -> None:
        self._send(path, {})
