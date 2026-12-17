"""Opt-in, read-only Dec 10 acceptance against fresh standalone diagnostic logs."""

import json
import math
import os
from pathlib import Path

import pytest

from scripts.diagnose_model_runtime import SHA256, SAMPLES
from src.config import load_config
from src.io_utils import sha256_file
from src.paths import REPORTS_DIR, ROOT
from src.pilot.model_predictor import ModelUnavailable, build_predictor
from src.training import checkpoint_verify
from src.training.evaluate import _runtime_config
from src.training.lineage import read_bound_split, resolve_detection_threshold, training_config_sha256
from src.training.metrics import binary_metrics, probability_curves

VERSION = f"codebert-binary-{SHA256}"
ARCHIVE = REPORTS_DIR / "evaluation" / "model_versions" / VERSION
EVALUATION_ID = "eval-20261210T043434Z-41a6d93f"
THRESHOLD = 0.45
# Use the existing diagnostic's absolute-only single/batch and repeat bound
# for the additional cross-device gate. Labels must match exactly.
ABS_TOL = 1e-5
LABELS = {"0": "secure", "1": "vulnerable"}


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def diagnostic_dir():
    path = os.getenv("WEBSEC_V123_MODEL_DIAGNOSTICS")
    if not path:
        pytest.skip("Set WEBSEC_V123_MODEL_DIAGNOSTICS to a fresh standalone output directory.")
    return Path(path)


def test_pinned_artifact_and_archived_evaluation_lineage(diagnostic_dir):
    package = read_json(ARCHIVE / "CHECKPOINT_MANIFEST.json")
    snapshot = read_json(ARCHIVE / package["training_config_snapshot"])
    config = _runtime_config(load_config())
    checkpoint = ROOT / config["training"]["output_dir"] / "best.pt"
    base = ROOT / config["training"]["base_model_dir"]
    repro = read_json(checkpoint.parent / "reproducibility.json")
    fresh_digest, size = sha256_file(checkpoint), checkpoint.stat().st_size
    assert fresh_digest == SHA256 == package["sha256"]
    assert size == package["size_bytes"] == 498_659_840
    assert checkpoint.relative_to(ROOT).as_posix() == package["checkpoint_path"]
    assert package["model_version"] == VERSION and package["weights_included_in_package"] is False
    config_digest = training_config_sha256(config)
    assert config["training"] == snapshot["training"]
    assert config_digest == repro["training_config_sha256"] == package["training_config_sha256"]

    verification = read_json(diagnostic_dir / "isolated-default-cpu" / "quality_assurance" / "checkpoint_verification.json")
    assert verification["ok"] and not verification["errors"]
    assert (verification["sha256"], verification["size_bytes"]) == (fresh_digest, size)
    assert verification["trust"]["format"] == "pytorch_pickle_legacy"
    assert verification["epoch"] == package["checkpoint_epoch"] == 2
    assert verification["job_id"] == package["training_job_id"] is None
    assert verification["max_sequence_length"] == snapshot["max_sequence_length"] == 256
    assert verification["label_mapping"] == LABELS
    assert verification["model_config"]["num_labels"] == 2
    assert verification["model_config"]["pooling"] == "pooler_output"
    assert verification["model_config"]["hidden_size"] == 768

    base_manifest_path = base / "model_manifest.json"
    base_manifest_digest = sha256_file(base_manifest_path)
    assert base_manifest_digest == repro["base_model_files"]["model_manifest.json"]
    base_manifest = read_json(base_manifest_path)
    assert base_manifest["repository"] == package["base_model"]["repository"] == "microsoft/codebert-base"
    assert base_manifest["revision"] == "3b0952feddeffad0063f274080e3c23d75e7eb39"
    manifest_files = {entry["path"]: entry for entry in base_manifest["files"]}
    inputs = package["tokenizer"]["verified_input_sha256"]
    assert set(inputs) == {"config.json", "vocab.json", "merges.txt", "tokenizer_config.json", "special_tokens_map.json"}
    assert inputs == verification["base_input_sha256"]
    for name, digest in inputs.items():
        assert sha256_file(base / name) == digest == manifest_files[name]["sha256"] == repro["base_model_files"][name]
        assert (base / name).stat().st_size == manifest_files[name]["bytes"]
    base_config = read_json(base / "config.json")
    assert {key: base_config[key] for key in base_manifest["configuration"]} == base_manifest["configuration"]

    manifest_digest = sha256_file(ROOT / "data" / "splits" / "split_manifest.json")
    assert manifest_digest == sha256_file(ARCHIVE / "split_manifest.json")
    assert manifest_digest == package["dataset_manifest_sha256"] == repro["split_manifest_sha256"]
    validation, validation_digest, _ = read_bound_split("validation", manifest_sha256=manifest_digest)
    test, test_digest, _ = read_bound_split("test", manifest_sha256=manifest_digest)
    assert validation_digest != test_digest
    assert {row["sample_id"] for row in validation}.isdisjoint(row["sample_id"] for row in test)
    selected_path = REPORTS_DIR / "selected_threshold.json"
    assert sha256_file(selected_path) == sha256_file(ARCHIVE / "selected_threshold.json")
    selected = read_json(selected_path)
    calibration_path = REPORTS_DIR / "evaluation" / "threshold_calibration.json"
    assert sha256_file(calibration_path) == sha256_file(ARCHIVE / "threshold_calibration.json")
    calibration = read_json(calibration_path)
    binding = resolve_detection_threshold(checkpoint_sha256=fresh_digest, config=config)
    recorded = package["classification_threshold"]
    binding_fields = {
        "threshold": THRESHOLD, "checkpoint_sha256": fresh_digest, "config_sha256": config_digest,
        "dataset_manifest_sha256": manifest_digest, "validation_sha256": validation_digest,
        "label_mapping": LABELS, "model_version": VERSION, "input_policy": "source_only",
        "criterion": "maximize_validation_f1", "name": "max_validation_f1",
    }
    for item in (binding, recorded):
        assert item["accepted"] and not item["errors"]
    for item in (binding, recorded, selected):
        assert {key: item[key] for key in binding_fields} == binding_fields
    assert selected["split"] == calibration["split"] == "validation"
    assert len(validation) == selected["validation_sample_count"] == calibration["sample_count"] == 443
    for key in ("checkpoint_sha256", "validation_sha256", "dataset_manifest_sha256", "config_sha256", "model_version"):
        assert calibration[key] == binding_fields[key]
    assert calibration["selected_for_downstream"] == {key: selected[key] for key in ("name", "criterion", "threshold")}

    evaluation_path = REPORTS_DIR / "evaluation_results.json"
    evaluation_dir = REPORTS_DIR / "web" / "evaluations" / EVALUATION_ID
    evaluation = read_json(evaluation_path)
    archived_path = evaluation_dir / "report.json"
    archived = read_json(archived_path)
    # The evaluator writes the archive before adding the output links to latest.
    assert {key: value for key, value in evaluation.items() if key != "artifacts"} == {
        key: value for key, value in archived.items() if key != "artifacts"
    }
    metadata = read_json(evaluation_dir / "metadata.json")
    for item in (evaluation, metadata):
        assert item["evaluation_id"] == EVALUATION_ID
        assert item["checkpoint_sha256"] == fresh_digest
        assert item["dataset_manifest_sha256"] == manifest_digest
        assert item["model_identity"]["base_input_sha256"] == inputs
        assert item["model_identity"]["checkpoint"] == verification["identity"]
    assert evaluation["test_split_sha256"] == test_digest
    assert evaluation["classification_threshold"]["accepted"]
    assert {key: evaluation["classification_threshold"][key] for key in binding_fields} == binding_fields
    scored = evaluation["protocols"]["in_domain"]["codebert_finetuned"]
    assert scored["status"] == "scored" and scored["checkpoint_sha256"] == fresh_digest
    assert scored["classification_threshold"] == THRESHOLD
    arrays = scored["prediction_arrays"]
    assert arrays["sample_ids"] == [str(row["sample_id"]) for row in test]
    assert arrays["y_true"] == [row["label"] for row in test]
    assert len(arrays["p_vulnerable"]) == scored["samples"] == len(test) == 454
    assert all(0 <= p <= 1 for p in arrays["p_vulnerable"])
    assert arrays["y_pred"] == [int(p >= THRESHOLD) for p in arrays["p_vulnerable"]]
    metrics = binary_metrics(arrays["y_true"], arrays["y_pred"])
    for key in ("accuracy", "precision", "recall", "f1", "macro_f1", "confusion_matrix"):
        assert scored[key] == metrics[key]
    curves = probability_curves(arrays["y_true"], arrays["p_vulnerable"])
    for key in ("roc_auc", "average_precision"):
        assert scored[key] == curves[key]
    print(json.dumps({"latest_evaluation_sha256": sha256_file(evaluation_path),
                      "archived_evaluation_sha256": sha256_file(archived_path),
                      "checkpoint_manifest_sha256": sha256_file(ARCHIVE / "CHECKPOINT_MANIFEST.json"),
                      "base_manifest_sha256": base_manifest_digest, "threshold_sha256": sha256_file(selected_path),
                      "calibration_sha256": sha256_file(calibration_path),
                      "checkpoint_sha256": fresh_digest, "checkpoint_size_bytes": size}, sort_keys=True))


def test_cpu_cuda_default_probabilities_agree(diagnostic_dir):
    summaries = read_json(diagnostic_dir / "summary.json")
    assert {row["scenario"] for row in summaries} == {"isolated-default-cpu", "isolated-default-cuda"}
    batches = {}
    for row in summaries:
        assert row["exit_code"] == 0 and row["workload_completed"] and row["atexit_seen"] and not row["timed_out"]
        log_path = diagnostic_dir / row["log"]
        prefix = "MODEL_DIAGNOSTIC "
        events = [json.loads(line[len(prefix):]) for line in log_path.read_text(encoding="utf-8").splitlines()
                  if line.startswith(prefix)]
        runtime = next(event for event in events if event["event"] == "runtime")
        load = next(event for event in events if event["event"] == "load_end")
        assert load["weights_sha256"] == SHA256 and load["threshold"] == THRESHOLD
        device = runtime["device"]
        assert row["scenario"] == f"isolated-default-{device}"
        assert device != "cuda" or (runtime["cuda_available"] and runtime["gpu"] and runtime["cuda_build"])
        batches[device] = [event for event in events if event["event"] == "infer_end"]
        assert len(batches[device]) >= 2
        for batch in batches[device]:
            scores = batch["batch_p_vulnerable"]
            assert len(scores) == len(SAMPLES) and all(0 <= p <= 1 for p in scores)
            assert batch["batch_labels"] == [int(p >= THRESHOLD) for p in scores]

    deltas = []
    for cpu in batches["cpu"]:
        for cuda in batches["cuda"]:
            assert cpu["batch_labels"] == cuda["batch_labels"]
            for a, b in zip(cpu["batch_p_vulnerable"], cuda["batch_p_vulnerable"], strict=True):
                assert math.isclose(a, b, rel_tol=0, abs_tol=ABS_TOL)
                deltas.append(abs(a - b))
    print(json.dumps({"cross_device_comparisons": len(deltas), "maximum_absolute_delta": max(deltas)}))


@pytest.mark.parametrize(("mutation", "reason"), [
    ("missing", "threshold_artifact_missing"),
    ("corrupt", "threshold_artifact_corrupt"),
    ("validation_hash", "validation_hash_mismatch"),
])
def test_live_predictor_rejects_bad_binding_before_weights(diagnostic_dir, tmp_path, monkeypatch, mutation, reason):
    original = read_json(REPORTS_DIR / "selected_threshold.json")
    binding = resolve_detection_threshold(checkpoint_sha256=SHA256)
    assert binding["accepted"] and binding["threshold"] == THRESHOLD
    if mutation == "corrupt":
        (tmp_path / "selected_threshold.json").write_text("{", encoding="utf-8")
    elif mutation == "validation_hash":
        original["validation_sha256"] = "0" * 64
        (tmp_path / "selected_threshold.json").write_text(json.dumps(original), encoding="utf-8")
    monkeypatch.setattr("src.paths.REPORTS_DIR", tmp_path)
    monkeypatch.setattr(checkpoint_verify, "verify_checkpoint",
                        lambda *args, **kwargs: pytest.fail("Bad binding reached native weight verification"))
    with pytest.raises(ModelUnavailable, match=reason):
        build_predictor(expected_sha256=SHA256)
