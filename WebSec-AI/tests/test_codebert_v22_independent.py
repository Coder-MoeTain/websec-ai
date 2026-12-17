"""Fixture-only tests for the comparative custody and statistical protocol."""

import hashlib
import json

import numpy as np
import pytest
from sklearn.metrics import auc, average_precision_score, precision_recall_curve, roc_auc_score

from src.evaluation import codebert_v22_independent as study
from src.evaluation.codebert_v22_independent_metrics import _weighted


def _hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _write(root, name, data):
    raw = json.dumps(data).encode()
    (root / f"{name}.json").write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _manifest(role, rows):
    return {"schema_version": 1, "role": role, "protocol_sha256": study.sha256_file(study.holdout_gate.PROTOCOL),
            "identity_namespace": study.holdout_gate.NAMESPACE, "attestation_id": "fixture, not independently attested",
            "records": rows}


def _row(tag, observed, **extra):
    code = f"# {tag}\nx = 1\n"
    return {key: _hash(f"{key}:{tag}") if key != "content_sha256" else study.text_hash(code)
            for key in study.holdout_gate.IDENTITIES} | {"observed_on": observed, **extra}


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    rows = {role: [{"sample_id": role, "source_code": f"# {role}\nx = 1\n"}] for role in study.USES}
    reference = [_row(role, "2024-01-01", uses=[use]) for role, use in study.USES.items()]
    reference.append(_row("previous", "2024-01-01", uses=["prior_evaluation"]))
    _write(tmp_path, "reference", _manifest("reference", reference))
    _write(tmp_path, "links", {"records": [{"sample_id": role, "record_id": reference[i]["record_id"]}
                                          for i, role in enumerate(rows)]})
    _write(tmp_path, "model_registry", {"stage": "fake-registry"})
    _write(tmp_path, "dataset_audit", {"stage": "fake-audit"})
    plan, _ = study._read(study.PLAN)
    plan["bootstrap_draws"] = 100
    _write(tmp_path, "plan", plan)
    monkeypatch.setattr(study, "PLAN", tmp_path / "plan.json")
    feature_hashes = {}
    gold = {}
    for role in ("calibration", "test"):
        facts, sources, labels = [], [], []
        for i in range(32):
            tag = f"fixture-{role}-{i}"
            row = _row(tag, "2025-01-01", spdx_license="MIT")
            rid = row["record_id"]
            facts.append(row)
            sources.append({"record_id": rid, "source_code": f"# {tag}\nx = 1\n", "language": "python"})
            quality = {30: "synthetic", 31: "uncertain"}.get(i, "verified") if role == "test" else "verified"
            labels.append({"record_id": rid, "label_status": quality,
                           "label": i % 2, "reviewer_ids": ["one", "two"], "adjudication_reference": "fixture", "cwe": None})
        _write(tmp_path, f"{role}_manifest", _manifest("candidate", facts))
        feature_hashes[f"{role}_features_sha256"] = _write(tmp_path, f"{role}_features", {"records": sources})
        gold[role] = {"records": labels}
    plan, cohorts, bindings, overlap = study.metadata(tmp_path, tmp_path, rows)
    feature_hashes["calibration_gold_sha256"] = _write(tmp_path, "calibration_gold", gold["calibration"])
    feature_hashes["test_gold_sha256"] = _hash(json.dumps(gold["test"]))
    receipt = {"bindings": bindings | feature_hashes, "reference_inventory_complete": True,
               "licenses_and_label_review_attested": True, "external_registration": "fixture",
               "calibration_dataset_version": "fixture-cal-v1", "test_dataset_version": "fixture-test-v1",
               "registered_at": "2025-02-01T00:00:00Z", "device": "cpu"}
    _write(tmp_path, "registration", receipt)
    receipt, reg_sha = study.registration(tmp_path, bindings)
    binding = {"checkpoint_sha256": plan["checkpoint_sha256"], "method": "test_only", "model_version": "codebert-v2.2"}
    monkeypatch.setattr(study, "_utc", lambda: "2025-03-01T00:00:00Z")

    def fake_predict(_binding, _checkpoint, _base, sources, names, device):
        return [
            {"record_id": source["record_id"], "scores": {name: .75 if (i + (name == "head" and i % 3 == 0)) % 2 else .25
                                                          for name in names}}
            | ({"head_truncated": i % 3 == 0, "function_fallback": i % 4 == 0} if len(names) > 1 else {})
            for i, source in enumerate(sources)
        ], {"device": device}

    monkeypatch.setattr(study, "infer", fake_predict)
    return tmp_path, rows, gold, (plan, cohorts, binding, None, None, receipt, reg_sha, overlap)


def _seal_calibration(path, context):
    data = study.calibrate_fresh(path, context)
    assert data["rows"] == 32 and data["metrics"]["metrics_at_f1"]["brier"] == .0625
    cal_sha = _write(path, "calibration_result", data)
    return _write(path, "freeze", {"registration_sha256": context[-2], "calibration_result_sha256": cal_sha,
                                  "frozen_at": "2025-03-01T00:00:00Z", "external_freeze": "fixture"})


def test_complete_simulated_custody_and_paired_score(bundle, monkeypatch):
    path, _, gold, context = bundle
    real_read = study._read
    opened = []

    def observe(file):
        opened.append(file.name)
        return real_read(file)

    monkeypatch.setattr(study, "_read", observe)
    freeze_sha = _seal_calibration(path, context)
    assert "test_features.json" not in opened and "test_gold.json" not in opened
    predictions = study.predict_test(path, context)
    assert "test_gold.json" not in opened and set(predictions["predictions"][0]["scores"]) == set(study.POLICIES)
    pred_sha = _write(path, "predictions", predictions)
    label_sha = _write(path, "test_gold", gold["test"])
    release = {"registration_sha256": context[-2], "freeze_sha256": freeze_sha,
               "predictions_sha256": pred_sha, "labels_sha256": label_sha, "release_reference": "fixture",
               "predictions_deposited_at": "2025-03-01T01:00:00Z", "labels_released_at": "2025-03-02T00:00:00Z"}
    _write(path, "release", release)
    monkeypatch.setattr(study, "_utc", lambda: "2025-03-03T00:00:00Z")
    report = study.score_test(path, context)
    assert report["status"] == "VERIFIED_SUBSET_ONLY"
    assert report["label_status_counts"] == {"uncertain": 1, "verified": 30, "synthetic": 1}
    assert report["production_approval"] is False
    result = report["verified_results"]
    assert result["overall"]["sliding_max"]["metrics"]["samples"] == 30
    assert result["overall"]["sliding_max"]["confidence_limits"]["pr_auc_trapezoidal"]["interval_95"] == [1, 1]
    assert result["paired_sliding_max_minus_comparator"]["head"]["mcc"]["estimate"] > 0
    assert result["by_language"]["java"]["metrics"] is None
    assert result["by_language"]["python"]["status"] == "REPORTED"
    opened.clear()
    _write(path, "release", release | {"predictions_sha256": "a" * 64})
    with pytest.raises(ValueError, match="deposit and release"):
        study.score_test(path, context)
    assert "test_gold.json" not in opened
    _write(path, "release", release | {"labels_sha256": _hash("replacement labels")})
    with pytest.raises(ValueError, match="deposit and release"):
        study.score_test(path, context)
    assert "test_gold.json" not in opened
    # Even a new matching deposit cannot authorize malformed prediction records.
    del predictions["predictions"][0]["scores"]["head"]
    pred_sha = _write(path, "predictions", predictions)
    _write(path, "release", release | {"predictions_sha256": pred_sha})
    with pytest.raises(ValueError, match="policy coverage"):
        study.score_test(path, context)
    assert "test_gold.json" not in opened


def test_early_gold_blocks_calibration_and_prediction(bundle):
    path, _, gold, context = bundle
    _write(path, "test_gold", gold["test"])
    with pytest.raises(ValueError, match="outside the calibration bundle"):
        study.calibrate_fresh(path, context)
    with pytest.raises(ValueError, match="outside the prediction bundle"):
        study.predict_test(path, context)


@pytest.mark.parametrize("key", sorted(study.holdout_gate.IDENTITIES))
def test_calibration_and_test_overlap_blocks_intake(bundle, key):
    path, rows, _, context = bundle
    _, cohorts, *_ = context
    test = cohorts["test"]
    test[0][key] = cohorts["calibration"][0][key]
    _write(path, "test_manifest", _manifest("candidate", test))
    with pytest.raises(ValueError, match="share blinded identities"):
        study.metadata(path, path, rows)


def test_changed_calibration_receipt_blocks_prediction(bundle):
    path, _, _, context = bundle
    _seal_calibration(path, context)
    calibrated, _ = study._read(path / "calibration_result.json")
    _write(path, "calibration_result", calibrated | {"checkpoint_sha256": "b" * 64})
    with pytest.raises(ValueError, match="externally frozen"):
        study.predict_test(path, context)


def test_reference_must_bind_development_source(bundle):
    path, rows, _, _ = bundle
    rows["train"][0]["source_code"] = "changed"
    with pytest.raises(ValueError, match="recorded sources and roles"):
        study.metadata(path, path, rows)


def test_weighted_rank_metrics_match_sklearn_with_ties_and_zero_weights():
    y = np.array([0, 0, 1, 0, 1, 1, 0, 1])
    p = np.array([.95, .9, .8, .8, .8, .4, .4, .1])
    w = np.array([[0, 0, 2, 1, 0, 4, 1, 0], [1, 2, 1, 2, 1, 0, 0, 3]])
    actual = _weighted(y, p, w, .5)
    for i, weights in enumerate(w):
        prec, rec, _ = precision_recall_curve(y, p, sample_weight=weights)
        assert actual["pr_auc_trapezoidal"][i] == pytest.approx(auc(rec, prec))
        assert actual["average_precision"][i] == pytest.approx(average_precision_score(y, p, sample_weight=weights))
        assert actual["roc_auc"][i] == pytest.approx(roc_auc_score(y, p, sample_weight=weights))
