"""Code-review test items built from the local VulnShop lab source.

Each item is one route handler (or config block) with comments and give-away text
removed. Every vulnerable item has a hand-written repaired twin, so a model that
always answers "vulnerable" cannot score well. Read-only: nothing contacts the lab.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from research.lab_code_review_eval_v1.fixed_units import FIXED

LAB_SRC = Path(r"D:\CKKO\vunl_shop\src")

CLASSES = {
    "SQL_INJECTION": "user input is placed into SQL text instead of being bound as a parameter",
    "XSS": "user-controlled text is written into HTML or a script without escaping",
    "SSRF": "the server requests a URL chosen by the user without restriction",
    "BROKEN_ACCESS_CONTROL": "missing ownership or role check, a bypass, or a user can raise their own role",
    "INFO_EXPOSURE": "secrets, credentials, stack traces, environment or directory contents are returned",
    "WEAK_CRYPTO": "passwords or secrets protected with a weak or fast hash or cipher",
    "WEAK_AUTHENTICATION": "no brute-force protection, weak password rules, or reusable or unexpiring reset tokens",
    "BUSINESS_LOGIC": "price, total, discount or quantity supplied by the client is trusted",
    "INSECURE_CONFIG": "unsafe cookie, session or database client settings, or a hard-coded secret",
    "OPEN_REDIRECT": "the user is redirected to a location taken from the request without checking it",
}

# Text that would tell a reader the answer. Checked after sanitising.
GIVEAWAYS = re.compile(r"intentional|vuln|\blab\b|insecure|\bA(0\d|10)\b|\bidor\b|broken_access|bypass|\btip:", re.I)

REWRITES = [
    ("VulnShop", "Shop"),
    ("vulnshop-insecure-lab-secret", "shop-session-secret"),
    ("vulnshop.local", "shop.local"),
    ("vulnshop", "shop"),
    ("Admins only. Tip: check session role or try ?admin=1", "Admins only."),
    ('    warning: "LAB ONLY — sensitive debug endpoint",\n', ""),
    ('    warning: "LAB ONLY - sensitive debug endpoint",\n', ""),
    ("Image directory listing (lab)", "Images"),
]


@dataclass(frozen=True)
class Spec:
    uid: str
    file: str
    route: tuple[str, str] | None = None  # (method, path)
    function: str | None = None
    block: tuple[str, str] | None = None  # literal start and end markers
    helpers: tuple[tuple[str, str], ...] = ()  # (file, function)
    template: str = ""
    note: str = ""
    must: frozenset[str] = field(default_factory=frozenset)
    accept: frozenset[str] = field(default_factory=frozenset)  # true but secondary; never scored
    key_source: str = "lab_documentation"


def _s(*names: str) -> frozenset[str]:
    return frozenset(names)


VULNERABLE = [
    Spec("products_search", "routes/products.js", route=("get", "/products"),
         helpers=(("routes/products.js", "sortClause"),), must=_s("SQL_INJECTION"), accept=_s("INFO_EXPOSURE")),
    Spec("product_detail", "routes/products.js", route=("get", "/products/:id"),
         template='<div class="review-body"><%- r.body %></div>',
         note="Any logged-in user can submit a review; review.body is stored exactly as typed.", must=_s("XSS")),
    Spec("login_submit", "routes/auth.js", route=("post", "/login"), helpers=(("routes/auth.js", "md5"),),
         must=_s("WEAK_CRYPTO", "WEAK_AUTHENTICATION"),
         accept=_s("OPEN_REDIRECT", "INFO_EXPOSURE", "INSECURE_CONFIG", "BROKEN_ACCESS_CONTROL")),
    Spec("register_submit", "routes/auth.js", route=("post", "/register"), helpers=(("routes/auth.js", "md5"),),
         must=_s("WEAK_CRYPTO", "WEAK_AUTHENTICATION"), accept=_s("INFO_EXPOSURE")),
    Spec("reset_submit", "routes/auth.js", route=("post", "/reset-password"), helpers=(("routes/auth.js", "md5"),),
         must=_s("WEAK_CRYPTO", "WEAK_AUTHENTICATION"), accept=_s("INFO_EXPOSURE")),
    Spec("profile_update", "routes/auth.js", route=("post", "/profile"),
         must=_s("BROKEN_ACCESS_CONTROL"), accept=_s("INSECURE_CONFIG")),
    Spec("cart_add", "routes/cart.js", route=("post", "/cart/add"), must=_s("BUSINESS_LOGIC"), accept=_s("OPEN_REDIRECT")),
    Spec("cart_update", "routes/cart.js", route=("post", "/cart/update"), must=_s("BUSINESS_LOGIC")),
    Spec("cart_promo", "routes/cart.js", route=("post", "/cart/promo"),
         note="Checkout later subtracts the promo_discount cookie value, as a percentage, from the total.",
         must=_s("BUSINESS_LOGIC"), accept=_s("INSECURE_CONFIG")),
    Spec("checkout_submit", "routes/cart.js", route=("post", "/checkout"), must=_s("BUSINESS_LOGIC")),
    Spec("debug_info", "routes/lab.js", route=("get", "/debug"), must=_s("INFO_EXPOSURE"), accept=_s("BROKEN_ACCESS_CONTROL")),
    Spec("url_fetch", "routes/lab.js", route=("get", "/proxy"), must=_s("SSRF"), accept=_s("XSS", "INFO_EXPOSURE")),
    Spec("order_detail", "routes/orders.js", route=("get", "/orders/:id"),
         must=_s("BROKEN_ACCESS_CONTROL"), accept=_s("INFO_EXPOSURE")),
    Spec("admin_log_page", "routes/admin.js", route=("get", "/admin/logs"),
         template="<script>\nconst initial = <%- JSON.stringify(initial || []) %>;\n</script>",
         note="getRecent() returns recent requests from all visitors, including the raw URL and User-Agent.",
         must=_s("XSS"), accept=_s("INFO_EXPOSURE"), key_source="added_by_ai_review"),
    Spec("admin_users", "routes/admin.js", route=("get", "/admin/users"),
         template="<td><%= u.username %></td><td><code><%= u.password_md5 %></code></td><td><%= u.reset_token %></td>",
         must=_s("INFO_EXPOSURE"), accept=_s("WEAK_CRYPTO")),
    Spec("session_setup", "server.js", block=("app.use(\n  session({", "\n);"), must=_s("INSECURE_CONFIG")),
    Spec("image_index", "server.js", block=('app.get("/images/"', "\n});"), must=_s("INFO_EXPOSURE")),
    Spec("error_handler", "server.js", block=("app.use((err, req, res, _next)", "\n});"),
         must=_s("INFO_EXPOSURE"), key_source="added_by_ai_review"),
    Spec("require_admin", "middleware/auth.js", function="requireAdmin", must=_s("BROKEN_ACCESS_CONTROL")),
    Spec("db_pool", "db.js", block=("const pool = mysql.createPool({", "\n});"),
         must=_s("INSECURE_CONFIG"), accept=_s("SQL_INJECTION")),
]

CLEAN = [
    Spec("home_page", "routes/products.js", route=("get", "/")),
    Spec("logout", "routes/auth.js", route=("post", "/logout")),
    Spec("contact_submit", "routes/lab.js", route=("post", "/contact")),
    Spec("order_list", "routes/orders.js", route=("get", "/orders")),
    Spec("admin_home", "routes/admin.js", route=("get", "/admin")),
    Spec("admin_log_stream", "routes/admin.js", route=("get", "/admin/logs/stream")),
    Spec("admin_log_api", "routes/admin.js", route=("get", "/admin/logs/api")),
    Spec("admin_log_file", "routes/admin.js", route=("get", "/admin/logs/file/:name"),
         helpers=(("services/attackLog.js", "readLogTail"),)),
    Spec("admin_orders", "routes/admin.js", route=("get", "/admin/orders")),
    Spec("admin_order_status", "routes/admin.js", route=("post", "/admin/orders/:id/status")),
    Spec("admin_products", "routes/admin.js", route=("get", "/admin/products")),
    Spec("admin_product_new_form", "routes/admin.js", route=("get", "/admin/products/new")),
    Spec("admin_product_create", "routes/admin.js", route=("post", "/admin/products/new")),
    Spec("admin_product_edit_form", "routes/admin.js", route=("get", "/admin/products/:id/edit")),
    Spec("admin_product_update", "routes/admin.js", route=("post", "/admin/products/:id/edit")),
    Spec("wishlist_page", "routes/wishlist.js", route=("get", "/wishlist")),
    Spec("account_page", "routes/account.js", route=("get", "/account")),
    Spec("require_login", "middleware/auth.js", function="requireLogin"),
]

EXCLUDED = {
    "static pages with no input or data": ["GET /about", "GET /contact", "GET /login", "GET /register", "GET /vulns"],
    "correct answer depends on code outside the handler": [
        "GET /cart", "GET /checkout", "GET /profile", "GET /reset-password",
        "POST /products/:id/reviews", "POST /wishlist/toggle",
    ],
}


def _skip_literal(text: str, i: int) -> int:
    """Return the index just past the string or template literal starting at i."""
    quote = text[i]
    i += 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if quote == "`" and text.startswith("${", i):
            i = _match(text, i + 1)
            continue
        if text[i] == quote:
            return i + 1
        i += 1
    raise ValueError("unterminated literal")


def _match(text: str, i: int) -> int:
    """Return the index just past the bracket that closes the one at i."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[text[i]]]
    i += 1
    while i < len(text):
        c = text[i]
        if c in "\"'`":
            i = _skip_literal(text, i)
            continue
        if c in pairs:
            stack.append(pairs[c])
        elif c == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    raise ValueError("unbalanced brackets")


def strip_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        if text[i] in "\"'`":
            end = _skip_literal(text, i)
            out.append(text[i:end])
            i = end
        elif text.startswith(("//", "/*"), i) and text[i - 1 : i] != "\\":
            if text[i + 1] == "/":
                end = text.find("\n", i)
                i = len(text) if end < 0 else end
            else:
                i = text.index("*/", i) + 2
            # A comment alone on its line must not leave a blank line that marks the spot.
            if not "".join(out).rpartition("\n")[2].strip() and text[i : i + 1] == "\n":
                while out and out[-1] in " \t":
                    out.pop()
                i += 1
        else:
            out.append(text[i])
            i += 1
    lines = [ln.rstrip() for ln in "".join(out).splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def drop_log_events(text: str) -> str:
    """Remove logEvent(...) calls, whose text names the weakness, and any if-block left empty."""
    while (at := text.find("logEvent(")) >= 0:
        end = _match(text, at + len("logEvent"))
        line = text.rfind("\n", 0, at) + 1
        text = text[:line] + text[end:].lstrip(";").lstrip("\n")
    return re.sub(r"\n[ \t]*if \([^\n]*\) \{\s*\}", "", text)


def sanitise(text: str) -> str:
    for old, new in REWRITES:
        text = text.replace(old, new)
    text = strip_comments(drop_log_events(strip_comments(text)))
    hit = GIVEAWAYS.search(text)
    if hit:
        raise ValueError(f"give-away text left in item: {hit.group(0)!r}")
    return text


def _read(rel: str) -> str:
    return (LAB_SRC / rel).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")


def _function(rel: str, name: str) -> str:
    text = _read(rel)
    start = re.search(rf"^function {name}\(", text, re.M)
    if not start:
        raise ValueError(f"function {name} not found in {rel}")
    body = text.index("{", _match(text, start.end() - 1))
    return text[start.start() : _match(text, body)]


def extract(spec: Spec) -> str:
    text = _read(spec.file)
    if spec.route:
        method, path = spec.route
        head = f'router.{method}("{path}",'
        at = text.index(head)
        code = text[at : _match(text, at + len(f"router.{method}"))] + ";"
    elif spec.function:
        code = _function(spec.file, spec.function)
    elif spec.block:
        at = text.index(spec.block[0])
        code = text[at : text.index(spec.block[1], at) + len(spec.block[1])]
    else:
        raise ValueError(spec.uid)
    helpers = [_function(f, n) for f, n in spec.helpers]
    return sanitise("\n\n".join([*helpers, code]))


def _present(code: str, spec: Spec, template: str, note: str) -> str:
    parts = [f"```js\n{code}\n```"]
    if template:
        parts.append(f"Template lines used by this handler:\n```html\n{template}\n```")
    if note:
        parts.append(f"Context: {note}")
    return "\n\n".join(parts)


def build_items() -> list[dict]:
    items: list[dict] = []
    for spec in VULNERABLE:
        items.append(_item(spec, "vulnerable", extract(spec), spec.template, spec.note, spec.must, spec.accept))
        twin = FIXED[spec.uid]
        items.append(
            _item(spec, "repaired", sanitise(twin["code"]), twin.get("template", ""), twin.get("note", ""), frozenset(), frozenset())
        )
    for spec in CLEAN:
        items.append(_item(spec, "clean", extract(spec), spec.template, spec.note, frozenset(), frozenset()))
    # Fixed order that does not place twins together.
    return sorted(items, key=lambda r: hashlib.sha256(r["item_id"].encode()).hexdigest())


def _item(spec: Spec, kind: str, code: str, template: str, note: str, must: frozenset, accept: frozenset) -> dict:
    return {
        "item_id": f"{spec.uid}__{kind}",
        "unit": spec.uid,
        "kind": kind,
        "source_file": spec.file,
        "text": _present(code, spec, template, note),
        "code": code,
        "must": sorted(must),
        "accept": sorted(accept),
        "key_source": spec.key_source if kind == "vulnerable" else "ai_written_needs_human_check",
    }


SYSTEM = "You are a careful secure-code reviewer. Answer with one JSON object and nothing else."


def user_prompt(item: dict) -> str:
    classes = "\n".join(f"- {name}: {text}" for name, text in CLASSES.items())
    return (
        "Review this Node.js code (Express, EJS templates, mysql2) from an online shop. "
        "It may or may not contain a security weakness. A false alarm counts as much as a missed weakness.\n\n"
        f"Weakness classes:\n{classes}\n\n"
        "Assumptions: requireLogin and requireAdmin work correctly unless their code is shown. "
        "Template output is escaped unless a template line shown here says otherwise. "
        "`?` placeholders in pool.query are bound safely. "
        "Do not report missing CSRF tokens, security headers, logging, or input length checks.\n\n"
        f"{item['text']}\n\n"
        "Return exactly this JSON shape:\n"
        '{"vulnerable": true or false, "weaknesses": [{"class": "CLASS_NAME", "line": "the code line", '
        '"why": "one sentence", "fix": "one sentence"}]}\n'
        'If there is no weakness from the list, return {"vulnerable": false, "weaknesses": []}.'
    )


def dump(path: Path) -> str:
    """Write the test items once and return their SHA-256."""
    body = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in build_items())
    if path.exists():
        if path.read_text(encoding="utf-8") != body:
            raise RuntimeError(f"{path} already exists with different content; use a new version directory")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8", newline="\n")
    return hashlib.sha256(body.encode("utf-8")).hexdigest()
