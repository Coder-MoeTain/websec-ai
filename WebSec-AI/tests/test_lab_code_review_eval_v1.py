"""The lab code-review test must not leak answers, and its scorer must not reward guessing."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from research.lab_code_review_eval_v1 import score, units
from research.lab_code_review_eval_v1.fixed_units import FIXED

needs_lab = pytest.mark.skipif(not units.LAB_SRC.is_dir(), reason="lab source not on this machine")


@pytest.fixture(scope="module")
def items():
    return units.build_items()


@needs_lab
def test_item_counts_and_twins(items):
    kinds = [i["kind"] for i in items]
    assert (kinds.count("vulnerable"), kinds.count("repaired"), kinds.count("clean")) == (20, 20, 18)
    assert len({i["item_id"] for i in items}) == len(items)
    assert {s.uid for s in units.VULNERABLE} == set(FIXED)


@needs_lab
def test_prompts_do_not_give_away_the_answer(items):
    for item in items:
        assert not units.GIVEAWAYS.search(item["text"]), item["item_id"]
        prompt = units.user_prompt(item)
        assert item["item_id"] not in prompt and item["source_file"] not in prompt
        assert "//" not in item["code"].replace("https://", ""), item["item_id"]


@needs_lab
def test_removed_comments_leave_no_blank_line_behind(items):
    for item in items:
        if item["kind"] != "repaired":
            assert "{\n\n" not in item["code"] and ",\n\n" not in item["code"], item["item_id"]


@needs_lab
def test_key_uses_known_classes_only(items):
    for item in items:
        must, accept = set(item["must"]), set(item["accept"])
        assert (must | accept) <= set(units.CLASSES) and not must & accept
        assert bool(must) == (item["kind"] == "vulnerable")


@needs_lab
def test_repairs_change_the_code(items):
    text = {i["item_id"]: i["text"] for i in items}
    for spec in units.VULNERABLE:
        assert text[f"{spec.uid}__vulnerable"] != text[f"{spec.uid}__repaired"]


@needs_lab
@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_every_item_is_valid_javascript(items):
    checks = ";".join(f"new Function('return async()=>{{'+{json.dumps(i['code'])}+'}}')" for i in items)
    done = subprocess.run(["node", "-"], input=checks, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr[:800]


def test_parser_reads_json_fences_thinking_and_damage():
    good = '{"vulnerable": true, "weaknesses": [{"class": "xss", "line": "a { b", "why": "\\"q\\"", "fix": "c"}]}'
    assert score.parse_answer(f"<think>{{}}</think>```json\n{good}\n```")["classes"] == ["XSS"]
    cut = score.parse_answer(good[:60])
    assert (cut["verdict"], cut["read"], cut["classes"]) == (True, "salvaged", ["XSS"])
    assert score.parse_answer("The code is vulnerable to XSS.")["verdict"] is None
    assert score.parse_answer('{"vulnerable": false, "weaknesses": [{"class": "XSS"}]}')["classes"] == []


def test_draft_answers_inside_thinking_are_ignored():
    draft = 'Maybe {"vulnerable": true, "weaknesses": [{"class": "XSS"}]}. Wait, no.'
    final = '{"vulnerable": false, "weaknesses": []}'
    assert score.parse_answer(f"{draft}</think>\n{final}", thinking=True) == score.parse_answer(final)
    assert score.parse_answer(draft, thinking=True)["read"] == "unreadable"


def _item(unit, kind, must=(), accept=()):
    return {"item_id": f"{unit}__{kind}", "unit": unit, "kind": kind, "must": list(must), "accept": list(accept)}


def _answer(verdict, *classes):
    return {"verdict": verdict, "classes": sorted(classes), "unknown_classes": [], "read": "json"}


def test_guessing_solves_no_pairs():
    pair = [_item("a", "vulnerable", ["XSS"]), _item("a", "repaired")]
    for verdict in (True, False):
        assert score.summarise([score.judge(i, _answer(verdict)) for i in pair])["pair_solved"]["k"] == 0
    solved = [score.judge(pair[0], _answer(True, "XSS")), score.judge(pair[1], _answer(False))]
    assert score.summarise(solved)["pair_solved"]["k"] == 1


def test_secondary_classes_are_neither_rewarded_nor_punished():
    item = _item("a", "vulnerable", ["SSRF"], ["XSS"])
    row = score.judge(item, _answer(True, "XSS", "SQL_INJECTION"))
    assert row["correct"] and not row["right_reason"]
    assert (row["found"], row["missed"], row["wrong"], row["secondary"]) == ([], ["SSRF"], ["SQL_INJECTION"], ["XSS"])


def test_unreadable_answer_is_wrong_on_both_sides():
    blank = {"verdict": None, "classes": [], "unknown_classes": [], "read": "unreadable"}
    assert not score.judge(_item("a", "vulnerable", ["XSS"]), blank)["correct"]
    assert not score.judge(_item("a", "clean"), blank)["correct"]


def test_statistics_match_known_values():
    assert score.wilson(8, 10) == [0.49, 0.943]
    a = [{"item_id": str(i), "correct": i < 6} for i in range(8)]
    b = [{"item_id": str(i), "correct": False} for i in range(8)]
    assert score.mcnemar(a, b)["p_exact"] == 0.0312
    assert score.holm({"x": 0.01, "y": 0.04, "z": 0.03}) == {"x": 0.03, "z": 0.06, "y": 0.06}
