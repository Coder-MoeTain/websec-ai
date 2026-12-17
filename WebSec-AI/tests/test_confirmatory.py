import hashlib
import json

import pytest

from src.evaluation import confirmatory as study
from src.evaluation import holdout_gate


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _id(value):
    return _sha(value.encode())


def _write(path, payload):
    raw = json.dumps(payload).encode()
    path.write_bytes(raw)
    return _sha(raw)


def _identity(prefix, family, source, date):
    return {
        "record_id": _id(prefix), "repository_id": _id(f"repo-{family}"),
        "project_family": _id(f"family-{family}"), "clone_group": _id(f"clone-{prefix}"),
        "content_sha256": study.content_sha256(source), "observed_on": date,
    }


@pytest.fixture
def intake(tmp_path):
    split_dir = tmp_path / "splits"
    split_dir.mkdir()
    paths = {key: tmp_path / f"{key}.json" for key in ("lock", "reference", "candidate", "links", "features", "intake")}
    known, links, proposed, features, gold = [], [], [], [], []
    manifest = {"split_protocol_version": 2, "group_count": 0, "files": {}}
    for role, size in (("train", 20), ("validation", 4), ("test", 24)):
        rows = []
        for i in range(size):
            local = f"{role}-{i}"
            label = i % 2
            identifier = "first_color" if label == 0 else "second_color"
            source = f"def {identifier}():\n    return '{local}'\n"
            rows.append({"sample_id": local, "label": label, "language": "python",
                         "source_code": source, "provenance": {"source": "historical-fixture"}, "synthetic": False})
            evidence = _identity(local, f"{role}-{i // 2}", source, "2024-01-01")
            known.append(evidence | {"uses": [study.USE[role]]})
            links.append({"sample_id": local, "record_id": evidence["record_id"]})
        raw = "".join(json.dumps(row) + "\n" for row in rows).encode()
        (split_dir / f"{role}.jsonl").write_bytes(raw)
        manifest["files"][role] = {"sha256": _sha(raw), "records": len(rows)}
        manifest["group_count"] += len(rows)
    _write(split_dir / "split_manifest.json", manifest)
    known.append(_identity("dev", "dev", "def draft():\n    return 0\n", "2024-01-02") | {"uses": ["development"]})
    for i in range(60):
        source = f"def {'first_color' if i % 2 == 0 else 'second_color'}():\n    return 'candidate-{i}'\n"
        row = _identity(f"candidate-{i}", f"candidate-{i // 2}", source, "2024-02-01")
        proposed.append(row | {"spdx_license": "MIT"})
        features.append({"record_id": row["record_id"], "language": "python",
                         "source": "external-fixture", "source_code": source})
        gold.append({"record_id": row["record_id"], "label": i % 2, "reviewer_ids": ["reviewer-a", "reviewer-b"],
                     "adjudication_reference": f"synthetic-frozen-fixture/{i}"})

    def publish():
        common = {"schema_version": 1, "protocol_sha256": study.PROTOCOL_SHA,
                  "identity_namespace": holdout_gate.NAMESPACE, "attestation_id": "fixture-only"}
        binds = {
            "lock_sha256": _write(paths["lock"], study.freeze(split_dir)),
            "reference_sha256": _write(paths["reference"], common | {"role": "reference", "records": known}),
            "candidate_sha256": _write(paths["candidate"], common | {"role": "candidate", "records": proposed}),
            "links_sha256": _write(paths["links"], {"records": links}),
            "features_sha256": _write(paths["features"], {"records": features}),
        }
        return _write(paths["intake"], binds | {
            "protocol_sha256": study.PROTOCOL_SHA, "registered_at": "2024-06-01T10:00:00Z",
            "registration_reference": "fixture registration", "custodian_receipt_id": "fixture receipt",
        })

    return split_dir, paths, links, features, gold, publish


def _seal(tmp_path, intake):
    directory, paths, _, _, gold, publish = intake
    registration_sha = publish()
    prediction = study.predict(directory, paths)
    prediction_path = tmp_path / "predictions.json"
    gold_path = tmp_path / "gold.json"
    release_path = tmp_path / "release.json"
    def release(records=None, **overrides):
        receipt = {
            "protocol_sha256": study.PROTOCOL_SHA, "intake_sha256": registration_sha,
            "predictions_sha256": _sha(prediction_path.read_bytes()),
            "labels_sha256": _write(gold_path, {"records": gold if records is None else records}),
            "predictions_recorded_at": "2024-06-01T11:00:00Z", "released_at": "2024-06-01T12:00:00Z",
            "release_reference": "fixture release",
        }
        _write(release_path, receipt | overrides)

    _write(prediction_path, prediction)
    release()
    return prediction_path, release_path, gold_path, release


def test_end_to_end_freeze_blind_predict_release_and_score(tmp_path, intake, monkeypatch):
    directory, paths, *_ = intake
    predictions, receipt, gold, _ = _seal(tmp_path, intake)
    sealed = json.loads(predictions.read_bytes())
    assert len(sealed["in_domain"]) == 24 and len(sealed["independent"]) == 60
    assert set(sealed["independent"][0]) == {"record_id", *study.MODEL_NAMES}
    assert sealed == study.predict(directory, paths)

    def forbidden(*args, **kwargs):
        pytest.fail("Scoring must never refit models")

    monkeypatch.setattr(study.baseline_study, "_predict", forbidden)
    result = study.score(directory, paths, predictions, receipt, gold)
    assert len(result["absolute"]["independent"]) == 4
    assert result["primary"]["independent_families"] == 30
    assert result["primary"]["valid_resamples"] >= 9500
    assert "reviewer-a" not in json.dumps(result)


def test_no_labels_allowed_in_blinded_features(intake):
    directory, paths, _, features, _, publish = intake
    features[0]["label"] = 1
    publish()
    with pytest.raises(ValueError, match="blinded features: unexpected"):
        study.predict(directory, paths)


def test_source_and_reference_binding_before_fit(intake):
    directory, paths, links, features, _, publish = intake
    links[0]["record_id"], links[1]["record_id"] = links[1]["record_id"], links[0]["record_id"]
    publish()
    with pytest.raises(ValueError, match="does not match the frozen source"):
        study.predict(directory, paths)
    links[0]["record_id"], links[1]["record_id"] = links[1]["record_id"], links[0]["record_id"]
    features[0]["source_code"] += "\n# changed"
    publish()
    with pytest.raises(ValueError, match="does not match the blinded manifest"):
        study.predict(directory, paths)


def test_changed_lock_fails_before_fit(intake):
    directory, paths, *_, publish = intake
    publish()
    lock = json.loads(paths["lock"].read_bytes())
    lock["rules"]["seed"] = -1
    _write(paths["lock"], lock)
    with pytest.raises(ValueError, match="Study lock does not match"):
        study.predict(directory, paths)


def test_tampered_predictions_fail_without_opening_gold(tmp_path, intake):
    directory, paths, *_ = intake
    predictions, receipt, gold, _ = _seal(tmp_path, intake)
    changed = json.loads(predictions.read_bytes())
    changed["independent"][0]["raw_code_tfidf"] ^= 1
    _write(predictions, changed)
    gold.unlink()
    with pytest.raises(ValueError, match="does not attest to these predictions"):
        study.score(directory, paths, predictions, receipt, gold)


def test_scoring_rejects_late_seal_and_non_independent_review_ids(tmp_path, intake):
    directory, paths, _, _, records, _ = intake
    predictions, receipt, gold, release = _seal(tmp_path, intake)
    release(predictions_recorded_at="2024-06-01T13:00:00Z")
    with pytest.raises(ValueError, match="before label release"):
        study.score(directory, paths, predictions, receipt, gold)
    records[0]["reviewer_ids"] = ["REVIEWER-A", " reviewer-a "]
    release()
    with pytest.raises(ValueError, match="distinct reviewer IDs"):
        study.score(directory, paths, predictions, receipt, gold)


def test_scoring_rejects_missing_gold_and_validly_resealed_wrong_identity(tmp_path, intake):
    directory, paths, _, _, records, _ = intake
    predictions, receipt, gold, release = _seal(tmp_path, intake)
    release(records=records[:-1])
    with pytest.raises(ValueError, match="exact pre-unblinding independent cohort"):
        study.score(directory, paths, predictions, receipt, gold)
    sealed = json.loads(predictions.read_bytes())
    sealed["independent"][0]["record_id"] = _id("wrong-record")
    _write(predictions, sealed)
    release()
    with pytest.raises(ValueError, match="predictions do not match the blinded cohort IDs"):
        study.score(directory, paths, predictions, receipt, gold)


def test_unsupported_language_reduces_blinded_coverage_before_fit(intake):
    directory, paths, _, features, _, publish = intake
    features[0]["language"] = features[1]["language"] = "typescript"
    publish()
    with pytest.raises(ValueError, match="Too few independent project families"):
        study.predict(directory, paths)
