import hashlib
import json

import pytest

from src.evaluation.baseline_study import (
    MODELS,
    PRIMARY,
    load_frozen_splits,
    run_study,
    summarize_cohort,
)


def _row(i, label):
    word = "morning" if label == 0 else "evening"
    return {
        "sample_id": f"example-{i}",
        "label": label,
        "language": "python",
        "source_code": f"def {word}():\n    return {i}\n",
        "synthetic": False,
        "provenance": {"source": "synthetic-fixture"},
    }


def _write(directory, splits):
    manifest = {"split_protocol_version": 2, "group_count": sum(map(len, splits.values())), "files": {}}
    for split, rows in splits.items():
        raw = "".join(json.dumps(row) + "\n" for row in rows).encode()
        (directory / f"{split}.jsonl").write_bytes(raw)
        manifest["files"][split] = {"sha256": hashlib.sha256(raw).hexdigest(), "records": len(rows)}
    (directory / "split_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


@pytest.fixture
def splits():
    return {
        "train": [_row(i, i % 2) for i in range(10)],
        "validation": [_row(i, i % 2) for i in range(100, 104)],
        "test": [_row(i, i % 2) for i in range(200, 240)],
    }


def test_study_is_deterministic_and_does_not_fit_on_validation(tmp_path, splits):
    splits["test"][0]["synthetic"] = True
    _write(tmp_path, splits)
    original = run_study(tmp_path, resamples=200, seed=42)
    assert original == run_study(tmp_path, resamples=200, seed=42)
    assert original["primary_in_domain_test"]["records"] == 40
    assert original["sensitivity_nonsynthetic_test_only"]["records"] == 39
    splits["validation"][0]["label"] ^= 1
    _write(tmp_path, splits)
    changed = run_study(tmp_path, resamples=200, seed=42)
    assert changed["dataset"]["manifest_sha256"] != original["dataset"]["manifest_sha256"]
    assert changed["primary_in_domain_test"] == original["primary_in_domain_test"]
    assert changed["sensitivity_nonsynthetic_test_only"] == original["sensitivity_nonsynthetic_test_only"]


def test_hash_mismatch_fails_before_scoring(tmp_path, splits):
    _write(tmp_path, splits)
    with (tmp_path / "test.jsonl").open("ab") as out:
        out.write(b"\n")
    with pytest.raises(ValueError, match="test: file SHA-256"):
        run_study(tmp_path, resamples=200, seed=42)


@pytest.mark.parametrize(("overlap", "reason"), [
    ("sample_id", "duplicate sample ID"),
    ("source_code", "exact source content"),
    ("near_duplicate_cluster_id", "recorded leakage group"),
])
def test_rehashed_cross_split_overlap_fails_closed(tmp_path, splits, overlap, reason):
    splits["train"][0].setdefault(overlap, "shared-cluster")
    value = splits["train"][0][overlap]
    splits["test"][0][overlap] = value.replace("\n", "\r\n") if overlap == "source_code" else value
    _write(tmp_path, splits)
    with pytest.raises(ValueError, match=reason):
        load_frozen_splits(tmp_path)


def test_group_resampling_preserves_pairs():
    # Each cluster contains both labels with identical error patterns. Resampling
    # rows independently would give wider intervals, even with these fixed pairs.
    truth = [0, 1] * 24
    predictions = {
        MODELS[0]: [1, 1] * 24,
        MODELS[1]: [1, 1] * 24,
        MODELS[2]: truth,
    }
    summary = summarize_cohort(truth, predictions, [str(i // 2) for i in range(48)], resamples=200, seed=42)
    assert summary["groups"] == 24
    assert summary["largest_group"] == 2
    majority = summary["models"][MODELS[0]]
    assert majority["confusion_tn_fp_fn_tp"] == [0, 24, 0, 24]
    assert majority["macro_f1"]["point"] == pytest.approx(1 / 3)
    assert summary["paired_macro_f1_difference"][PRIMARY] == {
        "point": pytest.approx(2 / 3),
        "lower_95": pytest.approx(2 / 3),
        "upper_95": pytest.approx(2 / 3),
        "valid_resamples": 200,
        "status": "computed",
    }


@pytest.mark.parametrize(("labels", "groups"), [
    ([0, 1] * 20, ["one-cluster"] * 40),
    ([0] * 24, [str(i) for i in range(24)]),
    ([], []),
])
def test_thin_or_single_class_cohort_has_no_interval(labels, groups):
    predictions = {model: list(labels) for model in MODELS}
    summary = summarize_cohort(labels, predictions, groups, resamples=200, seed=42)
    value = summary["models"][MODELS[0]]["macro_f1"]
    assert value["status"] == "insufficient_support"
    assert value["lower_95"] is None
    assert value["point"] == (1.0 if len(set(labels)) == 2 else None)


def test_rejects_misaligned_predictions():
    with pytest.raises(ValueError, match="aligned binary"):
        summarize_cohort([0, 1], {model: [0] for model in MODELS}, ["a", "b"], resamples=200, seed=42)
