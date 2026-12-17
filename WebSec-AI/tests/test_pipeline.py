import json

import pytest

from src.dataset.code_norm import normalize_code
from src.dataset.deduplicate import deduplicate
from src.dataset.generate_synthetic import build_records
from src.dataset.normalize import normalize
from src.dataset.split import _assign, split_dataset
from src.dataset.validate import validate
from src.io_utils import write_jsonl
from src.schema import validate_record


def _redirect(tmp_path, monkeypatch):
    import src.dataset.deduplicate as dedupe
    import src.dataset.normalize as normalize_module
    import src.dataset.split as split_module
    import src.dataset.validate as validate_module
    import src.paths as paths

    data = tmp_path / "data"
    reports = tmp_path / "reports"

    def _assign(module: object, name: str, value: object) -> None:
        if hasattr(module, name):
            monkeypatch.setattr(module, name, value)

    for module in (paths, normalize_module):
        _assign(module, "DATA_DIR", data)
        _assign(module, "RAW_DIR", data / "raw")
        _assign(module, "SPLITS_DIR", data / "splits")
        _assign(module, "REPORTS_DIR", reports)
    _assign(validate_module, "DATA_DIR", data)
    _assign(validate_module, "REPORTS_DIR", reports)
    _assign(dedupe, "DATA_DIR", data)
    _assign(dedupe, "REPORTS_DIR", reports)
    _assign(split_module, "DATA_DIR", data)
    _assign(split_module, "SPLITS_DIR", data / "splits")
    _assign(split_module, "REPORTS_DIR", reports)
    _assign(paths, "LOGS_DIR", tmp_path / "logs")
    _assign(paths, "EXTERNAL_DIR", data / "external")
    _assign(paths, "MODELS_DIR", tmp_path / "models")
    data.mkdir()
    (data / "raw").mkdir()
    reports.mkdir()
    return data


def test_normalization_method_is_named():
    result = normalize_code("def load(account_id):\n    return account_id\n", "python")
    assert result["method"] in {"tree_sitter", "whitespace_comment"}
    assert result["normalized"]


def test_pipeline_preserves_pairs_and_is_reproducible(tmp_path, monkeypatch):
    data = _redirect(tmp_path, monkeypatch)
    records = build_records()
    records.append(
        {
            "sample_id": "bad-language",
            "language": "ruby",
            "cwe_id": "CWE-89",
            "vulnerability_type": "SQL Injection",
            "label": 1,
            "source_code": "puts 'no'\n",
            "code_location": {"start_line": 1, "end_line": 1},
            "explanation": "Unsupported language must be excluded, not relabeled.",
            "remediation": "Not applicable.",
            "provenance": {"source": "fixture", "source_reference": None, "project_id": "fixture", "group_id": "fixture"},
            "validation": {"status": "pending", "method": None},
            "supervision_eligible": False,
            "synthetic": False,
        }
    )
    write_jsonl(data / "raw" / "synthetic" / "samples.jsonl", records)
    summary = normalize()
    assert summary["excluded_records"] == 1
    assert summary["normalized_records"] == len(records) - 1
    report = validate()
    assert report["validation_failures"] == 0
    dedupe_summary = deduplicate({"splits": {"near_duplicate_jaccard": 0.92, "shingle_size": 5}})
    assert dedupe_summary["label_conflicts"] == 0
    manifest = split_dataset(
        {
            "splits": {"train": 0.70, "validation": 0.15, "test": 0.15, "seed": 42, "grouping": "project"},
        }
    )
    again = split_dataset(
        {
            "splits": {"train": 0.70, "validation": 0.15, "test": 0.15, "seed": 42, "grouping": "project"},
        }
    )
    assert manifest["sample_counts"] == again["sample_counts"]
    assert manifest["files"]["train"]["sha256"] == again["files"]["train"]["sha256"]
    splits = {}
    for name in ("train", "validation", "test"):
        rows = [json.loads(line) for line in (data / "splits" / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()]
        for row in rows:
            splits.setdefault(row["provenance"]["pair_id"], set()).add(name)
    assert splits
    assert all(len(names) == 1 for names in splits.values())
    assert sum(manifest["sample_counts"].values()) == summary["normalized_records"]


def test_exact_duplicate_with_two_labels_is_not_deleted(tmp_path, monkeypatch):
    data = _redirect(tmp_path, monkeypatch)
    code = "def load(account_id):\n    query = 'SELECT ' + account_id\n    return query\n"
    rows = []
    for label, sample_id in ((1, "one"), (0, "two")):
        rows.append(
            {
                "sample_id": sample_id,
                "language": "python",
                "cwe_id": "CWE-89",
                "vulnerability_type": "SQL Injection",
                "label": label,
                "source_code": code,
                "code_location": {"start_line": 2, "end_line": 2},
                "explanation": "Same code was observed with two labels.",
                "remediation": "Bind the parameter.",
                "provenance": {
                    "source": "fixture",
                    "source_reference": sample_id,
                    "project_id": f"project-{sample_id}",
                    "group_id": f"project-{sample_id}",
                },
                "validation": {"status": "benchmark_label", "method": "fixture"},
                "supervision_eligible": True,
                "synthetic": False,
            }
        )
    assert validate_record(rows[0]) == []
    write_jsonl(data / "raw" / "fixture" / "samples.jsonl", rows)
    normalize()
    validate()
    summary = deduplicate({"splits": {"near_duplicate_jaccard": 0.99, "shingle_size": 5}})
    assert summary["label_conflicts"] == 2
    validated = [json.loads(line) for line in (data / "validated_dataset.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(validated) == 2
    assert all(record["supervision_eligible"] is False for record in validated)
    assert all(record["validation"]["previous_supervision_eligible"] is True for record in validated)


def test_group_assignment_is_deterministic():
    groups = {f"group-{index}": [{}] * (index + 1) for index in range(6)}
    config = {"train": 0.70, "validation": 0.15, "test": 0.15}
    first = _assign(groups, config, 42)
    second = _assign(groups, config, 42)
    assert first == second
    flat = [key for keys in first.values() for key in keys]
    assert sorted(flat) == sorted(groups)


def test_device_detection_reports_a_real_device():
    torch = pytest.importorskip("torch")
    from src.device import detect_device

    info = detect_device("auto")
    assert info["device"] in {"cpu", "cuda", "mps"}
    forced = detect_device("cuda")
    if not torch.cuda.is_available():
        assert forced["device"] == "cpu"
        assert "CPU" in forced["reason"] or "CUDA" in forced["reason"]
