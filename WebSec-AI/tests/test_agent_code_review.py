"""The agent's code-reading stage: lab only, off by default, and nothing is confirmed without a person."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from research.lab_agent_eval_v1 import findings_review, run, shop_key
from research.phase8_agent_v1 import code_review, js_source
from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

needs_lab = pytest.mark.skipif(not code_review.LAB_SOURCE.is_dir(), reason="lab source not on this machine")
CLEAN = '{"vulnerable": false, "weaknesses": []}'


def claim(cls: str, line: str) -> str:
    return json.dumps({"vulnerable": True, "weaknesses": [{"class": cls, "line": line, "why": "w", "fix": "f"}]})


class FakeModel:
    """Finds the SQL injection, invents a line on /cart, and raises one alarm its second look rejects."""

    identity = {"ok": True, "model_identity": "fake", "adapter_sha256": None}
    counts_as_gpu = False

    def generate(self, conversations, max_new_tokens):
        return [self.answer(c[-1]["content"]) for c in conversations]

    def answer(self, prompt: str) -> str:
        if '"real"' in prompt:
            return json.dumps({"real": "SQL_INJECTION" in prompt.split("Reason:")[0], "why": "x"})
        if 'router.get("/products",' in prompt:
            return claim("SQL_INJECTION", "const countSql = `SELECT COUNT(*) AS n FROM products p")
        if 'router.get("/cart",' in prompt:
            return claim("XSS", "document.write(userSuppliedValueThatIsNotHere)")
        if 'router.get("/about",' in prompt:
            return claim("INFO_EXPOSURE", 'res.render("about", {')
        return CLEAN

    def __call__(self, messages):
        remaining = json.loads(messages[-1]["content"])["remaining_tools"]
        return json.dumps({"tool_id": remaining[0], "tool_arguments": {}, "rationale": "next"})


def test_source_splitter_handles_regex_templates_and_helpers(tmp_path: Path):
    (tmp_path / "views").mkdir()
    (tmp_path / "views" / "a.ejs").write_text("<p><%= x %></p>\n<b><%- y %></b>\n<%- include('z') %>\n", encoding="utf-8")
    (tmp_path / "lib.js").write_text('function deep() { return 1; }\nfunction help(v) { return v.split(/["\'}]/); }\nmodule.exports = { help };\n', encoding="utf-8")
    (tmp_path / "app.js").write_text(
        'const { help } = require("./lib");\nconst LIMIT = 5;\n// secret note\n'
        'router.get("/a", (req, res) => {\n  // INTENTIONAL\n  const s = `${help("}")} // not a comment`;\n  res.render("a", { s });\n});\n'
        'function guard(req, res, next) { next(); }\napp.use(json());\n',
        encoding="utf-8",
    )
    units = {u.unit_id: u for u in js_source.discover_units(tmp_path)}
    assert set(units) == {"app.js::GET /a", "app.js::function guard", "app.js::short setup lines"}
    route = units["app.js::GET /a"]
    assert "function help" in route.code and "INTENTIONAL" not in route.text and "// not a comment" in route.code
    assert route.template == "<b><%- y %></b>"
    assert "\n\n  const" not in route.code


def test_quoted_line_must_exist():
    text = "const total = req.body.total;\nres.send(total);"
    assert code_review.line_is_in_code("const total  = req.body.total;", text)
    assert not code_review.line_is_in_code("const sql = `SELECT * FROM users WHERE id = ${id}`", text)
    assert not code_review.line_is_in_code("", text)


def test_cut_off_answer_keeps_complete_claims():
    raw = claim("XSS", "res.send(total)")[:-2] + ', {"class": "SSRF", "li'
    answer = code_review.parse_answer(raw)
    lines = {c["class"]: c["line"] for c in code_review._claims(raw, answer)}
    assert lines == {"SSRF": "", "XSS": "res.send(total)"}


def test_only_the_lab_source_can_be_read(tmp_path: Path):
    with pytest.raises(PermissionError):
        code_review.CodeReviewer(lambda p, n: [], model_name="x", source_root=tmp_path)


@needs_lab
def test_every_known_place_is_found_by_the_splitter_and_nothing_gives_it_away():
    inputs = run.frozen_inputs()
    assert set(shop_key.MUST) <= set(inputs["units"]) and set(shop_key.ACCEPT) <= set(inputs["units"])
    assert not any("vulns" in unit for unit in inputs["units"])
    assert not any("logEvent({" in row["text"] for row in inputs["units"].values())


@needs_lab
def test_full_agent_run_keeps_checks_and_never_confirms(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    pack = run.run_agent("fake", FakeModel(), tmp_path)
    review = json.loads((tmp_path / "CODE_REVIEW.json").read_text(encoding="utf-8"))
    kept = {(c["unit_id"], c["class"]): c["kept"] for c in review["claims"]}
    assert kept == {
        ("routes/products.js::GET /products", "SQL_INJECTION"): True,
        ("routes/cart.js::GET /cart", "XSS"): False,
        ("routes/products.js::GET /about", "INFO_EXPOSURE"): False,
    }
    assert pack["ooda"]["completed_tools"] == list(run.TOOLS)
    assert not any(e["scanners_executed"] for e in pack["ooda"]["executions"])
    ai = [f for f in pack["verification"]["findings"] if f.get("source_kind") == "AI_CODE_REVIEW"]
    assert [f["verification_status"] for f in ai] == ["HUMAN_REVIEW_REQUIRED"]
    assert pack["honesty"]["live_scanners_executed"] is False
    assert not any(f["verification_status"] == "HUMAN_CONFIRMED" for f in pack["verification"]["findings"])
    s = run.summary([c for c in review["claims"] if c["kept"]], pack["ooda"]["completed_tools"])
    assert s["places_found"] == ["products_search", "session_setup"]
    assert (s["categories_found"], s["false_alarms"]) == (["vs_a03_sqli", "vs_a05_misconfig"], 1)


@needs_lab
def test_stage_is_off_unless_asked_for(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    pack = run_unified_autonomous_runtime(objective="o", operator_id="t", out_dir=tmp_path)
    assert not (tmp_path / "CODE_REVIEW.json").exists()
    assert not any(f.get("tool_id") == "code_review" for f in pack["normalized"]["findings"])


def test_scoring_counts_each_claim_once():
    claims = [
        {"unit_id": shop_key.KNOWN_UNITS["url_fetch"], "class": "SSRF"},
        {"unit_id": shop_key.KNOWN_UNITS["url_fetch"], "class": "SSRF"},
        {"unit_id": shop_key.KNOWN_UNITS["url_fetch"], "class": "INFO_EXPOSURE"},
        {"unit_id": "routes/cart.js::GET /cart", "class": "BUSINESS_LOGIC"},
        {"unit_id": "routes/cart.js::GET /cart", "class": "XSS"},
    ]
    s = run.score_claims(claims)
    assert (s["places_found"], len(s["right"]), len(s["also_true"]), len(s["wrong"])) == (["url_fetch"], 1, 2, 1)
    assert s["categories_found"] == ["vs_a10_ssrf"]
    assert run.mcnemar({"a", "b", "c", "d", "e", "f"}, set())["p_exact"] == 0.03125


def test_review_page_hides_the_model_and_the_key_and_counts_per_model(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(findings_review, "OUT", tmp_path)
    row = {"unit_id": "a.js::GET /x", "class": "XSS", "line": "res.send(q)", "why": "echoed </script>", "kept": True}
    dropped = {**row, "class": "SSRF", "kept": False}
    for arm, claims in {"base": [row], "frozen": [row, {**row, "class": "SQL_INJECTION"}, dropped]}.items():
        (tmp_path / f"arm_{arm}").mkdir()
        review = {"reviews": [{"unit_id": row["unit_id"], "text": "```js\nres.send(q)\n```"}], "claims": claims}
        (tmp_path / f"arm_{arm}" / "CODE_REVIEW.json").write_text(json.dumps(review), encoding="utf-8")
    findings_review.page(tmp_path / "p.html")
    html = (tmp_path / "p.html").read_text(encoding="utf-8")
    items = html[html.index("res.send(q)") - 400 :]
    assert not any(word in items for word in ("frozen", "strategy_e", "SSRF ("))
    ids = {r["class"]: r["id"] for r in findings_review.pooled()}
    assert set(ids) == {"XSS", "SQL_INJECTION"}
    answers = {"reviewer": "r", "answers": {ids["XSS"]: {"v": "agree"}, ids["SQL_INJECTION"]: {"v": "disagree"}}}
    (tmp_path / "a.json").write_text(json.dumps(answers), encoding="utf-8")
    counted = findings_review.count(tmp_path / "a.json")["models"]
    assert counted["base"] == {"confirmed": 1, "rejected": 0, "unsure": 0, "not_answered": 0}
    assert counted["frozen"] == {"confirmed": 1, "rejected": 1, "unsure": 0, "not_answered": 0}
    # A model added later brings its new claims, and leaves the wording of the earlier ones alone.
    before = {r["id"]: r["said"] for r in findings_review.pooled()}
    (tmp_path / f"arm_{run.V4}").mkdir()
    review["claims"] = [{**row, "why": "other words"}, {**row, "class": "OPEN_REDIRECT"}]
    (tmp_path / f"arm_{run.V4}" / "CODE_REVIEW.json").write_text(json.dumps(review), encoding="utf-8")
    after = {r["id"]: r for r in findings_review.pooled()}
    assert {k: after[k]["said"] for k in before} == before and len(after) == len(before) + 1
    counted = findings_review.count(tmp_path / "a.json")["models"][run.V4]
    assert counted == {"confirmed": 1, "rejected": 0, "unsure": 0, "not_answered": 1}


@needs_lab
def test_scanner_alerts_count_only_when_the_scanner_was_used():
    none, nmap, zap = (run.summary([], tools) for tools in ([], ["nmap_scan"], ["zap_passive_or_active"]))
    assert [(s["found_of_20"], s["false_alarms"]) for s in (none, nmap, zap)] == [(0, 0), (0, 0), (1, 1)]
