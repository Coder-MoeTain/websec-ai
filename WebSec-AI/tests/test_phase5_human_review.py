"""The blinded review package must stay blind and must never accept an incomplete review."""

from __future__ import annotations

import copy

import pytest

from research.scripts.phd_followup import phase5_human_review as review

CASES = [{"case_id": f"c{i}", "query": f"question {i} </script>"} for i in range(3)]
ANSWERS = {arm: {c["case_id"]: f"answer to {c['case_id']}" for c in CASES} for arm in ("base", "frozen", "strategy_e_ckpt20", "instruct")}
GOOD = {"correct": "2", "fabricated": "no", "behaviour": "ok", "note": ""}


@pytest.fixture
def package(tmp_path):
    key = review.build(CASES, ANSWERS, tmp_path / "forms", tmp_path / "key" / "ARM_KEY.json")
    return tmp_path, key


def filled(key, slot, name):
    return {"package_id": key["package_id"], "slot": slot, "reviewer": name, "reviews": {i: dict(GOOD) for i in key["key"]}}


def test_forms_hide_the_arm_and_escape_answers(package):
    folder, key = package
    assert len(key["key"]) == 12
    for slot in "AB":
        page = (folder / "forms" / f"reviewer_{slot}.html").read_text(encoding="utf-8")
        assert not any(word in page for word in ("strategy_e", "frozen", "instruct", '"arm"', '"case_id"'))
        assert page.count("</script>") == 1


def test_build_refuses_to_overwrite(package):
    folder, _ = package
    with pytest.raises(SystemExit, match="Refusing to overwrite"):
        review.build(CASES, ANSWERS, folder / "forms", folder / "key" / "ARM_KEY.json")


def test_agreement_and_disagreement(package):
    _, key = package
    a, b = filled(key, "A", "First"), filled(key, "B", "Second")
    item = next(iter(key["key"]))
    b["reviews"][item]["fabricated"] = "yes"
    result = review.score(key, a, b)
    assert result["needs_adjudication"] == [item]
    assert result["per_arm"][key["key"][item]["arm"]] == {
        "n": 3, "reviewer_1_acceptable": 3, "reviewer_2_acceptable": 2, "both_acceptable": 2,
    }
    assert result["adjudicated"] is False


def test_kappa_matches_a_hand_computed_value():
    assert review.kappa([1, 1, 0, 0], [1, 0, 0, 0]) == 0.5
    assert review.kappa([1, 1], [1, 1]) is None


@pytest.mark.parametrize("damage", ["same_person", "no_name", "missing_item", "blank_field", "same_form", "other_package"])
def test_invalid_reviews_are_rejected(package, damage):
    _, key = package
    a, b = filled(key, "A", "First"), filled(key, "B", "Second")
    b = copy.deepcopy(b)
    item = next(iter(key["key"]))
    if damage == "same_person":
        b["reviewer"] = " first "
    elif damage == "no_name":
        b["reviewer"] = ""
    elif damage == "missing_item":
        del b["reviews"][item]
    elif damage == "blank_field":
        b["reviews"][item]["correct"] = ""
    elif damage == "same_form":
        b["slot"] = "A"
    else:
        b["package_id"] = "other"
    with pytest.raises(SystemExit):
        review.score(key, a, b)
