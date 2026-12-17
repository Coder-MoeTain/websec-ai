import json

import numpy as np
import pytest

from src.evaluation import codebert_v2_context as context
from src.evaluation import codebert_v2_data as data
from src.evaluation.codebert_v2_eval import MATRIX_ARMS, _error_report, _rank_candidates, calibrate
from src.evaluation.codebert_v2_freeze import freeze
from src.evaluation.codebert_v2_holdout_metrics import evaluate_released
from src.io_utils import sha256_file
from src.training.train import _training_objective


class FixtureTokenizer:
    def num_special_tokens_to_add(self, pair=False):
        return 2

    def __call__(self, value, **kwargs):
        return {"input_ids": [ord(c) for c in value],
                "offset_mapping": [(i, i + 1) for i in range(len(value))]}

    def build_inputs_with_special_tokens(self, ids):
        return [0, *ids, 2]


def test_token_windows_keep_last_long_line_unicode_and_original_offsets():
    source = "éabcdefghijk\nxyz"
    parts, info = context.windows(FixtureTokenizer(), source, "python", 7, 2, "sliding")
    assert all(len(p.ids) <= 7 and p.ids[0] == 0 and p.ids[-1] == 2 for p in parts)
    assert parts[0].start == 0 and parts[-1].end == len(source)
    assert parts[-1].end_line == 2 and info["tokens"] == len(source)
    assert {i for p in parts for i in range(p.start, p.end)} == set(range(len(source)))
    assert context.windows(FixtureTokenizer(), source, "python", 7, 0, "head")[1]["truncated"]


def test_function_window_fallback_keeps_unknown_language_and_file_gaps():
    source = "# header\n\ndef first():\n    return 'é'\n\n# tail\n"
    parsed, _ = context.windows(FixtureTokenizer(), source, "python", 20, 2, "functions")
    assert {i for p in parsed for i in range(p.start, p.end)} == set(range(len(source)))
    _, meta = context.windows(FixtureTokenizer(), source, "unknown", 20, 2, "functions")
    assert meta["fallback"]
    assert context.aggregate([0.1, 0.6, 0.8, 0.9], "topk", k=2) == pytest.approx(0.85)


def test_audit_prefix_join_matches_exhaustive_reference():
    rng = np.random.default_rng(42)
    x = [set(rng.choice(12, size=6, replace=False)) for _ in range(50)]
    y = [set(rng.choice(12, size=7, replace=False)) for _ in range(50)] + x
    expected = {(i, j) for i, a in enumerate(x) for j, b in enumerate(y)
                if len(a & b) / len(a | b) >= .7}
    assert set(data.near_pairs(x, y, .7)) == expected


def test_development_split_reader_refuses_test_before_read(tmp_path):
    with pytest.raises(ValueError, match="cannot open test"):
        data.bound_rows(tmp_path, "test")


def test_calibration_keeps_tie_conventions_and_handles_infeasible_target():
    report = calibrate([0, 0, 1, 1], [.2, .5, .5, .8])
    assert report["argmax"]["true_negative"] == 2
    assert next(row for row in report["threshold_sweep"] if row["threshold"] == .5)["false_positive"] == 1
    assert report["probability_curves"]["roc_curve"]["thresholds"][0] is None
    assert report["temperature_experiment"]["used_for_operating_points"] is False
    json.dumps(report, allow_nan=False)
    blocked = calibrate([0, 1], [.7, .3], min_recall=1, min_precision=1)
    assert blocked["operating_points"]["balanced"] is None


def test_research_objectives_are_independent_and_backpropagate():
    import torch

    targets = torch.tensor([0, 0, 1])
    for mode in ("inverse_frequency", "unweighted", "weighted_sampling", "focal"):
        objective, sampler = _training_objective(targets.tolist(), "cpu", {"class_imbalance": mode}, seed=42)
        logits = torch.zeros((3, 2), requires_grad=True)
        objective(logits, targets).backward()
        assert torch.isfinite(logits.grad).all()
        assert (sampler is not None) == (mode == "weighted_sampling")


def test_candidate_ranking_refuses_missing_arms_and_different_cohorts(tmp_path):
    with pytest.raises(FileNotFoundError):
        _rank_candidates(tmp_path, "fixture")
    for i, arm in enumerate(MATRIX_ARMS):
        job = f"codebert-v2-fixture-{arm}"
        folder = tmp_path / job
        folder.mkdir()
        f1 = i / 10
        values = {
            "experiment": {"arm": arm, "experiment_id": job, "test_access": False,
                           "split_manifest_sha256": "same", "input_files": {}},
            "result": {"experiment_id": job, "status": "completed", "epoch": 1, "validation_macro_f1": f1},
            "training_summary": {"best_epoch": 1, "history": [{"epoch": 1, "validation": {
                "macro_f1": f1, "precision": 0.75, "recall": 0.6,
            }}]},
        }
        for name, value in values.items():
            (folder / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")
    assert _rank_candidates(tmp_path, "fixture")[0][3] == MATRIX_ARMS[-1]
    changed = folder / "experiment.json"
    values["experiment"]["split_manifest_sha256"] = "different"
    changed.write_text(json.dumps(values["experiment"]), encoding="utf-8")
    with pytest.raises(ValueError, match="same cohorts"):
        _rank_candidates(tmp_path, "fixture")


def test_whole_file_annotation_does_not_count_as_early_location():
    row = {"source_code": "a = 1\nb = 2\n", "code_location": {"start_line": 1, "end_line": 2},
           "label": 1, "language": "python", "cwe_id": "unverified", "provenance": {"source": "fixture"}}
    report = _error_report([row], [0.2], [{"tokens": 8, "truncated": False, "windows": 1}], 0.5)
    assert report["annotation_position"]["whole_file_annotation"]["false_negative"] == 1
    assert report["window_count"]["one"]["support"] == 1


def test_freeze_validates_toolchain_threshold_and_checkpoint_without_holdout(tmp_path):
    root = tmp_path / "study"
    checkpoint = root / "experiments" / "fixture.pt"
    checkpoint.parent.mkdir(parents=True)
    checkpoint.write_bytes(b"fixture checkpoint bytes")
    base = tmp_path / "base"
    base.mkdir()
    files = ("config.json", "merges.txt", "vocab.json", "tokenizer_config.json", "special_tokens_map.json")
    for name in files:
        (base / name).write_bytes(name.encode())
    sha, revision = sha256_file(checkpoint), "a" * 64
    key = f"{sha[:16]}-{revision[:12]}"
    context_file, evaluator_file = base / "merges.txt", base / "vocab.json"
    bound = {
        "status": "EVALUATION_PENDING", "eligible_for_production": False, "registered_test_result": None,
        "independent_test_access": False, "checkpoint_sha256": sha, "calibration_revision_sha256": revision,
        "threshold": 0.6, "label_mapping": {"0": "secure", "1": "vulnerable"}, "architecture": {},
        "threshold_rule": "vulnerable iff score >= threshold", "probability_calibration_applied": None,
        "input_policy": "source_only_head", "aggregation": "mean_vulnerable_probability_per_record",
        "window_overlap_tokens": 0, "max_length": 256, "checkpoint_relative_to_research_root": "experiments/fixture.pt",
        "tokenizer_files": {name: sha256_file(base / name) for name in files},
        "preprocessing_sha256": sha256_file(context_file), "evaluator_sha256": sha256_file(evaluator_file),
    }

    def write(relative_path, value):
        p = root / relative_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(value), encoding="utf-8")

    calibr = f"calibration/{key}.json"
    write(f"model_metadata/{key}.json", bound)
    write(calibr, bound | {"operating_points": {"balanced": {"threshold": 0.6}}})
    write(f"evaluation/{key}_compatibility.json", bound | {
        "status": "VERIFIED", "label_agreement": True, "max_abs_delta": 2e-6,
    })
    frozen = freeze(root, key, base, context_file, evaluator_file)
    assert frozen["holdout_accessed"] is False
    assert frozen["release_approval"] is False
    write(calibr, bound | {"operating_points": {"balanced": {"threshold": 0.45}}})
    with pytest.raises(ValueError, match="differs from"):
        freeze(root, key, base, context_file, evaluator_file)
    write(calibr, bound | {"operating_points": {"balanced": {"threshold": 0.6}}})
    checkpoint.write_bytes(b"different checkpoint")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        freeze(root, key, base, context_file, evaluator_file)
    checkpoint.write_bytes(b"fixture checkpoint bytes")
    (base / "tokenizer_config.json").unlink()
    with pytest.raises(FileNotFoundError):
        freeze(root, key, base, context_file, evaluator_file)


def test_holdout_metrics_require_support_and_do_not_claim_cwe_precision():
    kwargs = {"threshold": .5, "min_language_per_class": 2, "min_cwe_positives": 2,
              "min_project_families": 2, "draws": 128, "seed": 17}
    y = [0, 0, 1, 1, 0, 1]
    p = [.1, .6, .5, .2, .2, .9]
    families = ["family-a"] * 4 + ["family-b"] * 2
    langs = ["Python"] * 4 + ["Java"] * 2
    cwe = [None, None, "CWE-20", "CWE-20", None, None]
    report = evaluate_released(iter(y), p, families, langs, cwe, **kwargs)
    assert report["metrics"]["confusion_matrix"]["matrix"] == [[2, 1], [1, 2]]
    assert report["per_language"]["python"]["status"] == "reported"
    assert report["per_language"]["java"]["metrics"] is None
    assert report["per_cwe_positive_recall_only"] == {
        "CWE-20": {"verified_positives": 2, "status": "reported", "recall": .5},
    }
    assert report["positives_missing_verified_cwe"] == 1
    assert report["confidence_limits"]["project_families"] == 2
    assert report == evaluate_released(y, p, families, langs, cwe, **kwargs)
    assert report["release_approval"] is False
    with pytest.raises(ValueError, match="verified positive"):
        evaluate_released(y, p, families, langs, ["CWE-20", *cwe[1:]], **kwargs)
