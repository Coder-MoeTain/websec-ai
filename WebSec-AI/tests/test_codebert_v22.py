import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from src.evaluation import codebert_v22_context as context
from src.evaluation import codebert_v22_holdout as holdout
from src.evaluation import codebert_v22_inference as inference
from src.evaluation.codebert_v2_data import digest
from src.evaluation.codebert_v2_train import _stage
from src.evaluation.codebert_v22_data import components, project
from src.evaluation.codebert_v22_eval import sweep
from src.io_utils import sha256_file
from src.web.app import create_app


class FixtureTokenizer:
    def num_special_tokens_to_add(self, pair=False):
        return 2

    def __call__(self, value, **kwargs):
        return {"input_ids": list(map(ord, value)), "offset_mapping": [(i, i+1) for i in range(len(value))]}

    def build_inputs_with_special_tokens(self, ids):
        return [0, *ids, 2]


def test_head_records_omitted_tokens_and_sliding_retains_tail():
    text = "héllo\nfrom a fixture"
    head, flags = context.segment(FixtureTokenizer(), text, "unknown", 8, 2, "head")
    assert flags["truncated"] and flags["omitted_head_tokens"] == len(text)-6
    windows, flags = context.segment(FixtureTokenizer(), text, "unknown", 8, 2, "functions")
    assert flags["function_fallback"] and not flags["truncated"]
    assert windows[-1].end == len(text) and windows[-1].end_line == 2
    assert {i for w in windows for i in range(w.start, w.end)} == set(range(len(text)))
    assert all(len(w.ids) <= 8 for w in head + windows)


def test_hybrid_collapses_identical_windows_and_preserves_name():
    source = "def greet():\n    return 'héllo'"
    windows, flags = context.segment(FixtureTokenizer(), source, "python", 64, 16, "hybrid")
    assert flags["function_count"] == 1
    assert len(windows) == 1
    assert windows[0].roles == ("file", "function")
    assert windows[0].function == "greet"
    assert windows[0].function_range == (0, len(source))
    assert context.evidence(windows, [.7])[0]["raw_window_probability"] == .7
    assert context.combine(windows, [.7], "hybrid") == pytest.approx(.7)


@pytest.mark.parametrize(("language", "source"), [
    ("python", "def greet():\n    return 'hi'\n"),
    ("java", "class Hello {\n    String greet() { return \"hi\"; }\n}"),
    ("php", "<?php\nfunction greet() { return 'hi'; }\n"),
    ("javascript", "const greet = () => 'hi';\n"),
])
def test_named_function_fixture_by_language(language, source):
    windows, flags = context.segment(FixtureTokenizer(), source, language, 24, 6, "functions")
    assert not flags["function_fallback"] and flags["function_count"] == 1
    named = [w for w in windows if w.function]
    assert named and {w.function for w in named} == {"greet"}
    assert all(w.function_lines and w.function_lines[0] <= w.start_line <= w.end_line <= w.function_lines[1]
               for w in named)


def test_hybrid_overlap_weights_and_function_scores():
    a = context.Window((), 0, 10, 1, 1, ("file",))
    b = context.Window((), 0, 5, 1, 1, ("function",), "f", (0, 5))
    assert context.combine([a, b], [0, 1], "hybrid") == .25
    assert context.combine([a, b], [0, 1], "functions") == .5
    assert context.combine([a, b], [0, 1], "sliding_max") == 1
    assert context.combine([a, b], [0, 1], "sliding_topk", top_k=2) == .5


def test_project_and_clone_links_are_transitive():
    rows = [{"source_code": t, "provenance": {"source": group, "project_id": project_id}}
            for t, group, project_id in [("alpha","badass","node"), ("beta","badass","php"), ("gamma","fixture","other")]]
    out = components(rows, [{"normalized": r["source_code"]} for r in rows], [(1, 2)])
    assert len(set(out)) == 1
    assert project({"provenance": {"source": "nist-sard", "project_id": "sard:42-v1.23"}}) == "sard-case:sard:42"


def test_grouped_trainer_uses_only_registered_ids_from_both_development_files(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    files = {}
    for role, name in (("train", "t"), ("validation", "v")):
        contents = (json.dumps({"sample_id": name}) + "\n").encode()
        (source / f"{role}.jsonl").write_bytes(contents)
        files[role] = {"sha256": digest(contents), "records": 1}
    (source / "split_manifest.json").write_text(json.dumps({
        "dataset_version": "fixture", "split_protocol_version": "fixture", "files": files,
    }))
    target = tmp_path / "run"
    target.mkdir()
    path, _ = _stage(source, target, {"protocol": "codebert-v2.2-grouped-dev-v1",
                                      "prototype_ids": {"train": ["v"], "selection": ["t"]}}, False)
    assert json.loads((path / "train.jsonl").read_bytes()) == {"sample_id": "v"}
    assert json.loads((path / "validation.jsonl").read_bytes()) == {"sample_id": "t"}
    assert not (path / "test.jsonl").exists()


def test_f1_threshold_is_checkpoint_policy_midpoint():
    out = sweep([0, 0, 1, 1], [.12, .26, .41, .83])
    assert out["operating_points"]["f1"]["threshold"] == pytest.approx(.335)
    assert out["operating_points"]["f1"]["f1"] == 1
    assert out["operating_points"]["default_0_5"]["recall"] == .5


def test_registry_rejects_borrowed_threshold(tmp_path):
    module = Path(inference.__file__)
    binding = {"label_mapping": inference.LABELS, "model_version": inference.MODEL_VERSION,
               "checkpoint_sha256": "a"*64, "policy": "head", "size": 512, "overlap": 0, "top_k": 3,
               "threshold": .6, "calibration_timestamp": "2026-12-11T00:00:00Z", "calibration_dataset_version": "fixture:v1",
               "dataset_version": "fixture", "method": inference.METHOD,
               "inference_source_sha256": sha256_file(module),
               "context_source_sha256": sha256_file(module.with_name("codebert_v22_context.py"))}
    cal = tmp_path / "calibration.json"
    cal.write_text(json.dumps({"binding": binding}))
    reg = {"status": "RESEARCH", "production_eligible": False, "binding": binding, "calibration_file": cal.name,
           "calibration_file_sha256": sha256_file(cal), "checkpoint_file": "experiments/mock/checkpoints/best.pt"}
    path = tmp_path / "model_registry.json"
    path.write_text(json.dumps(reg))
    assert inference.validate_registry(tmp_path)[0]["binding"]["threshold"] == .6
    path.write_text(json.dumps(reg | {"binding": binding | {"threshold": .45}}))
    with pytest.raises(ValueError, match="Threshold evidence"):
        inference.validate_registry(tmp_path)


def test_disabled_and_enabled_research_routes_keep_detect_unchanged(monkeypatch):
    monkeypatch.delenv("WEBSEC_CODEBERT_V22_RESEARCH", raising=False)
    app = create_app()
    off = app.openapi()["paths"]
    assert "/api/research/codebert-v22/predict" not in off
    monkeypatch.setenv("WEBSEC_CODEBERT_V22_RESEARCH", "1")
    monkeypatch.setenv("WEBSEC_API_TOKEN", "test-token-codebert-22")
    monkeypatch.setenv("WEBSEC_API_ROLE", "researcher")
    client = TestClient(create_app())
    assert client.app.openapi()["paths"]["/api/detect"] == off["/api/detect"]
    headers = {"Authorization": "Bearer test-token-codebert-22"}
    assert client.get("/research/codebert-v22").status_code == 401
    assert "Run advisory inference" in client.get("/research/codebert-v22", headers=headers).text
    route = "/api/research/codebert-v22/predict"
    assert client.post(route, json={"target": "invalid"}, headers=headers).status_code == 422
    monkeypatch.setattr(inference, "predict_source", lambda *_a, **_kw: {"advisory_only": True, "window_scores": []})
    r = client.post(route, headers=headers, json={"source_code": "a = 1", "language": "python"})
    assert r.status_code == 200 and r.json()["advisory_only"] is True
    assert client.post(route, headers=headers | {"sec-fetch-site": "cross-site"},
                       json={"source_code": "a = 1"}).status_code == 403


def test_custodian_metrics_exclude_synthetic_and_uncertain_records():
    facts = [{"record_id": f"r{i}", "project_family": f"p{i}"} for i in range(4)]
    features = {r["record_id"]: {"language": "php"} for r in facts}
    sealed = {"scores": [{"record_id": r["record_id"], "score": p}
                         for r, p in zip(facts, (.2, .8, .99, .01), strict=True)]}
    labels = {"records": [
        {"record_id": r["record_id"], "label_status": s, "label": i % 2, "reviewer_ids": ["reviewer1", "reviewer2"],
         "adjudication_reference": "fixture", "cwe": None}
        for i, (r, s) in enumerate(zip(facts, ("verified", "verified", "synthetic", "uncertain"), strict=True))
    ]}
    policy = {"min_project_families": 2, "min_families_per_class": 1, "min_language_per_class": 1,
              "min_cwe_positives": 1, "bootstrap_draws": 64, "bootstrap_seed": 2}
    result = holdout.report_gold(facts, features, sealed, labels, {"threshold": .5}, policy)
    assert result["status"].startswith("QUARANTINED_INPUTS")
    assert result["label_status_counts"] == {"verified": 2, "synthetic": 1, "uncertain": 1}
    assert result["verified_metrics_only"]["metrics"]["samples"] == 2
    labels["records"][0]["reviewer_ids"] = ["same", " Same "]
    with pytest.raises(ValueError, match="separate reviewers"):
        holdout.report_gold(facts, features, sealed, labels, {"threshold": .5}, policy)


def test_custodian_does_not_open_gold_if_prediction_receipt_does_not_match(tmp_path, monkeypatch):
    observed = []
    monkeypatch.setattr(holdout, "validate_registry", lambda _p: ({"binding": {"threshold": .5}}, None))
    monkeypatch.setattr(holdout, "cohorts", lambda: (None, {}))
    monkeypatch.setattr(holdout, "intake", lambda *_a: ([], {}, {}, "registered", holdout.timestamp("2026-12-11T00:00:00Z")))

    def fake_read(path):
        observed.append(path.name)
        if path.name == "predictions.json":
            return {"bindings": {}, "registration_sha256": "registered"}, "correct"
        if path.name == "release.json":
            return {"registration_sha256": "registered", "predictions_sha256": "wrong"}, "release"
        pytest.fail("Gold was opened before verification")

    monkeypatch.setattr(holdout, "_read", fake_read)
    with pytest.raises(ValueError, match="Prediction deposit"):
        holdout.score(tmp_path, tmp_path / "output.json")
    assert observed == ["predictions.json", "release.json"]
