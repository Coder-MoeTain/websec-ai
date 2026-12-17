import hashlib
import json

import pytest

from src.evaluation import holdout_gate, project_transfer, shortcut_study


def _write(path, payload):
    raw = json.dumps(payload).encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _id(name):
    return hashlib.sha256(name.encode()).hexdigest()


@pytest.fixture
def holdout(tmp_path):
    policy = json.loads(holdout_gate.PROTOCOL.read_bytes())
    protocol = tmp_path / "protocol.json"
    protocol_sha = _write(protocol, policy)

    def row(prefix, observed_on):
        return {key: _id(f"{prefix}-{key}") for key in holdout_gate.IDENTITIES} | {"observed_on": observed_on}

    common = {
        "schema_version": 1, "protocol_sha256": protocol_sha,
        "identity_namespace": holdout_gate.NAMESPACE, "attestation_id": "test fixture only",
    }
    known = [row("known", "2024-01-01") | {"uses": policy["reference_uses"]}]
    unseen = [row(f"new-{i}", "2024-01-02") | {"spdx_license": "MIT"} for i in range(30)]
    reference = tmp_path / "reference.json"
    candidate = tmp_path / "candidate.json"

    def publish():
        _write(reference, common | {"role": "reference", "records": known})
        _write(candidate, common | {"role": "candidate", "records": unseen})
        return holdout_gate.audit(protocol, reference, candidate)

    return protocol, publish, known, unseen


def test_missing_inputs_block_before_unblinding(holdout):
    protocol, _, _, _ = holdout
    result = holdout_gate.audit(protocol, None, None)
    assert result["status"] == "BLOCKED"
    assert result["missing_manifests"] == ["reference", "candidate"]


def test_blinded_clean_manifest_is_only_eligible_for_review(holdout):
    _, publish, _, _ = holdout
    result = publish()
    assert result["status"] == "ELIGIBLE_FOR_CUSTODIAN_REVIEW"
    assert result["unblinding_authorized"] is False
    assert result["candidate_project_families"] == 30


@pytest.mark.parametrize("key", sorted(holdout_gate.IDENTITIES))
def test_every_reference_overlap_key_blocks(holdout, key):
    _, publish, known, unseen = holdout
    unseen[0][key] = known[0][key]
    result = publish()
    assert result["status"] == "BLOCKED"
    assert result["violations"]["reference_overlap"][key] == 1


def test_time_coverage_and_candidate_family_conflicts_block(holdout):
    _, publish, known, unseen = holdout
    unseen[0]["observed_on"] = known[0]["observed_on"]
    unseen[0]["clone_group"] = unseen[1]["clone_group"]
    unseen.pop()
    known[0]["uses"].remove("development")
    result = publish()
    assert result["status"] == "BLOCKED"
    assert result["violations"]["rows_not_strictly_later"] == 1
    assert result["violations"]["missing_reference_uses"] == ["development"]
    assert result["violations"]["candidate_groups_crossing_families"] == 1
    assert result["violations"]["project_family_shortfall"] == 1


def test_manifest_rejects_unblinded_fields(holdout):
    _, publish, _, unseen = holdout
    unseen[0]["label"] = 1
    with pytest.raises(ValueError, match="blinded provenance fields only"):
        publish()


@pytest.mark.parametrize(("language", "template"), [
    ("python", "def {}():\n    # {}\n    return '{}'\n"),
    ("java", "class {} {{ /* {} */ String tag() {{ return \"{}\"; }} }}"),
    ("javascript", "function {}() {{ /* {} */ return \"{}\"; }}"),
    ("php", "function {}() {{ /* {} */ return '{}'; }}"),
])
def test_syntax_channel_removes_names_comments_and_literal_contents(language, template):
    first = shortcut_study.syntax_tokens(template.format("blue", "first marker", "hello"), language)
    second = shortcut_study.syntax_tokens(template.format("green", "other note", "different"), language)
    assert first == second and first
    assert "IDENTIFIER" in first and "LITERAL" in first


def test_parse_errors_do_not_fall_back_to_raw_code():
    assert shortcut_study.syntax_tokens("def bad(:\n    return 0\n", "python") is None


def test_php_templates_and_bare_snippets_with_quoted_tags_are_parsed():
    assert shortcut_study.syntax_tokens("<p>Hello</p>\n<?php echo 1; ?>", "php")
    assert shortcut_study.syntax_tokens("function render() { return '<?php'; }", "php") == (
        shortcut_study.syntax_tokens("function output() { return 'plain'; }", "php")
    )


@pytest.fixture
def archive(tmp_path, monkeypatch):
    rows = [{"sample_id": "row-a", "label": 0}, {"sample_id": "row-b", "label": 1}]
    audit = {"manifest_sha256": "manifest", "splits": {
        "validation": {"sha256": "validation"}, "test": {"sha256": "test"},
    }}
    checkpoint = shortcut_study.CHECKPOINT
    selected = {
        "threshold": 0.45, "checkpoint_sha256": checkpoint,
        "dataset_manifest_sha256": "manifest", "validation_sha256": "validation",
        "config_sha256": "config", "label_mapping": {"0": "secure", "1": "vulnerable"},
        "model_version": f"codebert-binary-{checkpoint}",
        "input_policy": "source_only", "criterion": "maximize_validation_f1", "split": "validation",
    }
    threshold = tmp_path / "threshold.json"
    evaluation = tmp_path / "evaluation.json"
    arrays = {"sample_ids": ["row-a", "row-b"], "y_true": [0, 1],
              "y_pred": [0, 1], "p_vulnerable": [0.2, 0.45]}
    report = {
        "evaluation_id": shortcut_study.RUN, "classification_threshold": selected | {"accepted": True},
        "checkpoint_sha256": checkpoint, "dataset_manifest_sha256": "manifest", "test_split_sha256": "test",
        "protocols": {"in_domain": {"codebert_finetuned": {
            "status": "scored", "samples": 2, "checkpoint_sha256": checkpoint,
            "classification_threshold": 0.45, "prediction_arrays": arrays,
        }}},
    }

    def pin():
        monkeypatch.setattr(shortcut_study, "EVALUATION_SHA", _write(evaluation, report))
        monkeypatch.setattr(shortcut_study, "THRESHOLD_SHA", _write(threshold, selected))

    pin()
    return evaluation, threshold, rows, audit, arrays, pin


def test_archive_reconstructs_predictions_and_rejects_changed_split(archive):
    evaluation, threshold, rows, audit, *_ = archive
    assert shortcut_study.archive_predictions(evaluation, threshold, rows, audit) == [0, 1]
    audit["splits"]["test"]["sha256"] = "other"
    with pytest.raises(ValueError, match="does not bind"):
        shortcut_study.archive_predictions(evaluation, threshold, rows, audit)


def test_archive_rejects_byte_tampering(archive):
    evaluation, threshold, rows, audit, *_ = archive
    with threshold.open("ab") as out:
        out.write(b"\n")
    with pytest.raises(ValueError, match="artifact hash mismatch"):
        shortcut_study.archive_predictions(evaluation, threshold, rows, audit)


@pytest.mark.parametrize(("field", "value", "message"), [
    ("sample_ids", ["row-b", "row-a"], "do not align"),
    ("p_vulnerable", [0.2, float("nan")], "do not align"),
    ("y_pred", [0, 0], "labels disagree"),
])
def test_archive_rejects_invalid_or_reordered_rows_even_if_rehashed(archive, field, value, message):
    evaluation, threshold, rows, audit, arrays, pin = archive
    arrays[field] = value
    pin()
    with pytest.raises(ValueError, match=message):
        shortcut_study.archive_predictions(evaluation, threshold, rows, audit)


def _families(prefix, count, syntax_perfect):
    labels = [0, 1] * count
    return project_transfer.Cohort(
        labels, labels, labels if syntax_perfect else [1, 1] * count,
        [f"{prefix}-{i // 2}" for i in range(len(labels))],
    )


def test_registered_transfer_estimate_resamples_families_not_rows():
    known = _families("known", 12, syntax_perfect=False)
    unseen = _families("new", 30, syntax_perfect=True)
    result = project_transfer.estimate(known, unseen)
    assert result["status"] == "SUPPORTS_PRACTICAL_EFFECT"
    assert result["in_domain_syntax_minus_raw"] == pytest.approx(-2 / 3)
    assert result["independent_syntax_minus_raw"] == 0
    assert result["lower_95"] == pytest.approx(2 / 3)
    assert result["upper_95"] == pytest.approx(2 / 3)
    assert result["valid_resamples"] == 10000


def test_registered_statistic_checks_practical_effect_and_minimum_support():
    known = _families("known", 12, syntax_perfect=True)
    unseen = _families("new", 30, syntax_perfect=True)
    result = project_transfer.estimate(known, unseen)
    assert result["status"] == "DOES_NOT_SUPPORT_PRACTICAL_EFFECT"
    assert result["effect_macro_f1"] == 0
    assert project_transfer.estimate(known, _families("new", 29, True))["status"] == "INSUFFICIENT_SUPPORT"
    with pytest.raises(ValueError, match="overlapping project families"):
        project_transfer.estimate(known, _families("known", 30, True))
