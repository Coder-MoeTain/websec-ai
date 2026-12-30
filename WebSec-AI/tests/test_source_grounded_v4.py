"""The v4 training set: every question carries its evidence, and nothing leaks from the test sets."""

from __future__ import annotations

import hashlib
import json
import re

import pytest

from research.datasets.source_grounded_v4 import build_training as b

pytestmark = pytest.mark.skipif(not (b.OUT / "manifest.json").exists(), reason="dataset not built on this machine")


@pytest.fixture(scope="module")
def rows():
    return {s: [json.loads(l) for l in (b.OUT / f"{s}.jsonl").open(encoding="utf-8")] for s in ("train", "validation")}


def subject(row):
    return re.sub(r"^sgv4-(bench|cve)-", "", row["example_id"])


def test_java_layout_changes_only_spacing():
    java = 'class A { int[] a = {1, 2}; void f() { for (int i = 0; i < 2; i++) { x("a;{ b"); } if (y) z(); else { w(\';\'); } } }'
    text = b.layout(list(b.statements(java)))
    assert re.sub(r"\s", "", text) == re.sub(r"\s", "", java)
    assert "int[] a = {1, 2};" in text and "for (int i = 0; i < 2; i++) {" in text


def test_files_match_the_manifest_and_old_sets_are_untouched():
    info = json.loads((b.OUT / "manifest.json").read_text(encoding="utf-8"))
    for name, digest in info["files_sha256"].items():
        assert hashlib.sha256((b.OUT / name).read_bytes()).hexdigest() == digest
    for split, digest in info["old_files_sha256_unchanged"].items():
        assert hashlib.sha256(b.OLD[split].read_bytes()).hexdigest() == digest


def test_no_item_comes_from_a_test_or_evaluation_set(rows):
    train, validation = ({subject(r) for r in rows[s]} for s in ("train", "validation"))
    assert not train & validation
    assert not (train | validation) & (b.subjects(b.OLD["test"]) | b.evaluation_ids())


def test_code_questions_show_the_code_and_hide_the_answer(rows):
    code = [r for s in rows.values() for r in s if "category" in r["metadata"]]
    assert len(code) > 1200
    for r in code:
        question, answer = r["messages"][1]["content"], json.loads(r["messages"][2]["content"])
        shown = question.split("```java\n")[1].split("\n```")[0]
        assert "doPost(" in shown and not b.GIVEAWAY.search(shown)
        assert answer.get("vulnerable", answer.get("real")) is r["metadata"]["label"]
        if answer.get("line"):
            assert answer["line"] in shown


def test_cve_answers_use_only_the_supplied_record(rows):
    for r in rows["train"] + rows["validation"]:
        question, answer = r["messages"][1]["content"], r["messages"][2]["content"]
        if r["metadata"]["task_type"] == "record_explained":
            assert "\nDescription: " in question
            assert set(re.findall(r"CWE-\d+", answer)) <= set(re.findall(r"CWE-\d+", question))
            for score in re.findall(r", (\d+\.\d) \(CVSS", answer):
                assert score in question
        elif r["metadata"]["task_type"] == "record_not_supplied":
            assert "Description:" not in question and "CWE-" not in answer


def test_an_existing_set_is_never_overwritten():
    assert b.main() == 2