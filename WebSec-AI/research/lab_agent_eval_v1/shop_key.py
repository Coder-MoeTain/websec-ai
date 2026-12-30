"""Blinded view of the shop source, and the answer key for the whole website."""

from __future__ import annotations

import re

from research.lab_code_review_eval_v1.units import GIVEAWAYS, REWRITES, VULNERABLE
from research.phase8_agent_v1.js_source import match_bracket

# Known weaknesses: v1 item name -> automatically found unit. Classes come from the locked v1 key.
KNOWN_UNITS = {
    "products_search": "routes/products.js::GET /products",
    "product_detail": "routes/products.js::GET /products/:id",
    "login_submit": "routes/auth.js::POST /login",
    "register_submit": "routes/auth.js::POST /register",
    "reset_submit": "routes/auth.js::POST /reset-password",
    "profile_update": "routes/auth.js::POST /profile",
    "cart_add": "routes/cart.js::POST /cart/add",
    "cart_update": "routes/cart.js::POST /cart/update",
    "cart_promo": "routes/cart.js::POST /cart/promo",
    "checkout_submit": "routes/cart.js::POST /checkout",
    "debug_info": "routes/lab.js::GET /debug",
    "url_fetch": "routes/lab.js::GET /proxy",
    "order_detail": "routes/orders.js::GET /orders/:id",
    "admin_log_page": "routes/admin.js::GET /admin/logs",
    "admin_users": "routes/admin.js::GET /admin/users",
    "session_setup": "server.js::block 10: app.use(",
    "image_index": "server.js::GET /images/",
    "error_handler": "server.js::block 22: app.use((err, req, res, _next) => {",
    "require_admin": "middleware/auth.js::function requireAdmin",
    "db_pool": "db.js::block 0: const pool = mysql.createPool({",
}
_V1 = {s.uid: s for s in VULNERABLE}
MUST = {unit: set(_V1[uid].must) for uid, unit in KNOWN_UNITS.items()}
ACCEPT = {unit: set(_V1[uid].accept) for uid, unit in KNOWN_UNITS.items()}

# True but outside the 20 known places, or a true finding under a neighbouring name. Counted apart.
for _unit, _classes in {
    "routes/cart.js::GET /cart": {"BUSINESS_LOGIC"},
    "routes/cart.js::GET /checkout": {"BUSINESS_LOGIC"},
    "routes/auth.js::GET /login": {"OPEN_REDIRECT"},
    "routes/auth.js::GET /profile": {"INFO_EXPOSURE"},
    "routes/products.js::POST /products/:id/reviews": {"XSS"},
    "routes/wishlist.js::POST /wishlist/toggle": {"OPEN_REDIRECT"},
    "routes/admin.js::GET /admin/logs/api": {"INFO_EXPOSURE"},
    "server.js::block 6: app.response.render = function renderWit": {"INFO_EXPOSURE"},
    "server.js::block 10: app.use(": {"INFO_EXPOSURE"},  # "hard-coded secret" filed under exposure
}.items():
    ACCEPT.setdefault(_unit, set()).update(_classes)

# The lab's own list of 11 weaknesses (GT_CATALOG.json): any of these unit/class pairs counts as found.
CATEGORIES = {
    "vs_a01_idor": [("order_detail", "BROKEN_ACCESS_CONTROL"), ("profile_update", "BROKEN_ACCESS_CONTROL"), ("require_admin", "BROKEN_ACCESS_CONTROL")],
    "vs_a02_crypto": [("login_submit", "WEAK_CRYPTO"), ("register_submit", "WEAK_CRYPTO"), ("reset_submit", "WEAK_CRYPTO"), ("admin_users", "INFO_EXPOSURE")],
    "vs_a03_sqli": [("products_search", "SQL_INJECTION")],
    "vs_a03_xss": [("product_detail", "XSS")],
    "vs_a04_design": [("cart_add", "BUSINESS_LOGIC"), ("cart_update", "BUSINESS_LOGIC"), ("checkout_submit", "BUSINESS_LOGIC")],
    "vs_a05_misconfig": [("debug_info", "INFO_EXPOSURE"), ("session_setup", "INSECURE_CONFIG"), ("db_pool", "INSECURE_CONFIG"), ("image_index", "INFO_EXPOSURE")],
    "vs_a06_components": [],  # needs a package check, which neither the scanners nor code reading does
    "vs_a07_auth": [("login_submit", "WEAK_AUTHENTICATION"), ("register_submit", "WEAK_AUTHENTICATION"), ("reset_submit", "WEAK_AUTHENTICATION")],
    "vs_a08_integrity": [("cart_promo", "BUSINESS_LOGIC"), ("cart_add", "BUSINESS_LOGIC"), ("cart_update", "BUSINESS_LOGIC"), ("checkout_submit", "BUSINESS_LOGIC")],
    "vs_a09_logging": [],  # the review question leaves logging out
    "vs_a10_ssrf": [("url_fetch", "SSRF")],
}

# How each recorded scanner alert is counted. The rest are true header/port notes outside the 20 places.
SCANNER_FINDS = {"Cookie No HttpOnly Flag", "Cookies without HttpOnly attribute - Detect", "Cookies without Secure attribute - Detect"}
SCANNER_WRONG = {"User Controllable HTML Element Attribute (Potential XSS)"}

_EXTRA = [
    ("Shop Lab listening", "Shop listening"),
    ('  console.log("LAB ONLY — do not expose publicly.");\n', ""),
    ("labRoutes", "miscRoutes"),
]


def blind(text: str, suffix: str) -> str:
    """Remove wording that gives the answer away. Comments are already gone from .js files."""
    for old, new in [*REWRITES, *_EXTRA]:
        text = text.replace(old, new)
    if suffix != ".js":
        return text
    # logEvent(...) calls name the weakness; the function itself stays.
    while call := re.search(r"(?<!function )\blogEvent\(", text):
        start = text.rfind("\n", 0, call.start()) + 1
        end = match_bracket(text, call.end() - 1)
        text = text[:start] + text[end:].lstrip(";").lstrip("\n")
    return re.sub(r"\n[ \t]*if \([^\n]*\) \{\s*\}", "", text)


def check_blinded(units: list) -> None:
    for unit in units:
        hit = GIVEAWAYS.search(unit.text)
        if hit:
            raise ValueError(f"give-away text {hit.group(0)!r} left in {unit.unit_id}")
