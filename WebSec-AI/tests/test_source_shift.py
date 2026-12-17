from collections import Counter

import pytest

from src.evaluation import source_shift as study


def _row(i, label=0, *, source="background", language="python", project=None, synthetic=False):
    return {
        "sample_id": f"sample-{i}", "label": label, "language": language, "synthetic": synthetic,
        "source_code": f"def render():\n    return {i}\n",
        "provenance": {"source": source, "project_id": project},
    }


def _sample(i, group, label=0, **kwargs):
    return study.Sample(_row(i, label, **kwargs), group, "K1234")


def test_owasp_collections_are_withheld_together_with_project_peers_and_group_members():
    java = _row(1, source="owasp-benchmark", project="JavaSuite")
    python = _row(2, source="owasp-benchmark-python", project="PythonSuite")
    cross = _row(3, source="other", project=" pythonsuite ")
    undated_peer = _row(4, source="other")
    unrelated = _row(5, source="other")
    training = [java, cross, undated_peer, unrelated]
    membership = {"sample-1": "a", "sample-2": "b", "sample-3": "c", "sample-4": "c", "sample-5": "d"}
    assert study.collection(java) == study.collection(python)
    assert study.withheld_groups(study.collection(java), [*training, python], training, membership) == {"a", "c"}


def test_matched_control_preserves_group_shape_language_labels_and_multiplicity():
    a = [_sample(1, "a"), _sample(2, "a", 1)]
    b = [_sample(3, "b"), _sample(4, "b", 1)]
    c = [_sample(5, "c"), _sample(6, "c")]
    d = [_sample(7, "d", language="php"), _sample(8, "d", 1)]
    pool = a + b + c + d
    result = study.matched_control(pool, a)
    assert result in (a, b)
    assert result == study.matched_control(pool, a)
    assert Counter((s.record["language"], s.label) for s in result) == Counter(
        (s.record["language"], s.label) for s in a
    )
    with pytest.raises(ValueError, match="does not contain"):
        study.matched_control(b, c)


def test_exposure_sensitivity_reaches_the_feasible_maximum_without_splitting_groups():
    withheld = [_sample(1, "a"), _sample(2, "a", 1)]
    partially_exposed = [_sample(3, "b", source="target"), _sample(4, "b", 1)]
    exposed = [_sample(5, "c", source="target"), _sample(6, "c", 1, source="target")]
    wrong_signature = [_sample(7, "d", language="php", source="target"),
                       _sample(8, "d", 1, source="target")]
    pool = withheld + partially_exposed + exposed + wrong_signature
    assert study.matched_control(pool, withheld, favor_collection="target") == exposed


def test_fit_gets_only_train_and_scores_same_parseable_test_cohort(monkeypatch, tmp_path):
    train = [_row(i, i % 2, source="hold" if i < 8 else "background", synthetic=i == 11)
             for i in range(12)]
    val = [_row(100, source="hold", project="linked")]
    train[10]["provenance"]["project_id"] = "linked"
    test = [_row(20, 0, source="hold"), _row(21, 1, source="hold"), _row(22, 1, source="hold", synthetic=True)]
    splits = {"train": train, "validation": val, "test": test}
    membership = {row["sample_id"]: row["sample_id"] for row in train + val + test}
    monkeypatch.setattr(study.baseline_study, "load_frozen_splits", lambda _: (splits, membership, {}))
    calls = []

    def fake_fit(train_rows, test_rows):
        calls.append(([s.record["sample_id"] for s in train_rows], [s.record["sample_id"] for s in test_rows]))
        return [s.label for s in test_rows], [s.label for s in test_rows]

    monkeypatch.setattr(study, "_fit", fake_fit)
    fold = study.run_study(tmp_path)["folds"]["hold"]
    assert calls[0] == (["sample-8", "sample-9"], ["sample-20", "sample-21"])
    assert calls[1][1] == calls[0][1]
    assert all(int(s.removeprefix("sample-")) < 11 for s in calls[1][0])
    assert fold["matched_training"]["by_language"] == fold["withheld_training"]["by_language"]
    assert fold["matched_training"]["by_class"] == fold["withheld_training"]["by_class"]


def test_group_paired_retention_is_distinct_from_absolute_held_out_performance():
    test = [_sample(i, str(i // 2), i % 2) for i in range(48)]
    truth = [s.label for s in test]
    majority = [1] * 48
    # Syntax always predicts a single class. It loses less when withheld,
    # because raw was strong only in the exposed matched control.
    result = study.paired_results(test, (majority, majority, truth, majority), exposure=True)
    assert result["test_groups"] == 24
    assert result["arms"]["syntax_withheld"]["macro_f1"] == pytest.approx(1 / 3)
    retention = result["syntax_relative_retention"]
    assert retention["macro_f1"] == pytest.approx(2 / 3)
    assert retention["lower_95"] == pytest.approx(2 / 3)
    assert retention["upper_95"] == pytest.approx(2 / 3)
    assert retention["valid_resamples"] == study.RESAMPLES


def test_tiny_or_unexposed_control_does_not_get_an_inferential_contrast():
    test = [_sample(1, "one"), _sample(2, "two", 1)]
    arms = ([0, 1],) * 4
    tiny = study.paired_results(test, arms, exposure=True)["syntax_relative_retention"]
    absent = study.paired_results(test, arms, exposure=False)["syntax_relative_retention"]
    assert tiny["status"] == "DESCRIPTIVE_ONLY" and tiny["lower_95"] is None
    assert absent == {"status": "NO_TARGET_EXPOSURE_IN_CONTROL"}
    with pytest.raises(ValueError, match="same test records"):
        study.paired_results(test, ([0],) * 4, exposure=True)
