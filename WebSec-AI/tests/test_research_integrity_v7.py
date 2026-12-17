"""Lineage checks for Juliet, protocol labels, and truncation lengths."""

from __future__ import annotations

import json

from src.dataset.juliet_sanitize import FORBIDDEN_MARKERS
from src.io_utils import iter_jsonl, sha256_file
from src.model.long_context import truncation_report
from src.paths import DATA_DIR, REPORTS_DIR
from src.training.evaluate import PROTOCOL_ROLES


class _LengthTokenizer:
    def __call__(self, text: str, add_special_tokens: bool = True, truncation: bool = False):
        del add_special_tokens, truncation
        return {"input_ids": list(range(max(1, len(text))))}


def _rows(path):
    return [row for _line, row, error in iter_jsonl(path) if row and not error]


def test_protocol_roles_do_not_call_in_domain_external():
    assert PROTOCOL_ROLES["in_domain"] == "in_domain_held_out_test"
    assert "external" not in PROTOCOL_ROLES["in_domain"]
    assert PROTOCOL_ROLES["cross_project"] == "cross_project_holdout"
    assert PROTOCOL_ROLES["external_juliet"] == "external_benchmark"
    assert PROTOCOL_ROLES["language_slice"] != PROTOCOL_ROLES["external_juliet"]


def test_truncation_is_measured_at_multiple_lengths():
    short = "print(1)\n"
    long = "token " * 400
    report = truncation_report(
        [
            {"source_code": short, "vulnerability_label": 0, "code_location": {}},
            {
                "source_code": long,
                "vulnerability_label": 1,
                "code_location": {"start_line": 1, "end_line": 1},
            },
        ],
        _LengthTokenizer(),
        [256, 384, 512],
    )
    assert report["status"] == "measured"
    lengths = [row["max_length"] for row in report["lengths"]]
    assert lengths == [256, 384, 512]
    by_length = {row["max_length"]: row for row in report["lengths"]}
    assert by_length[256]["truncated_samples"] >= by_length[512]["truncated_samples"]
    assert by_length[256]["truncated_fraction"] is not None


def test_juliet_raw_and_sanitized_share_ids_labels_and_hashes():
    raw_path = DATA_DIR / "splits" / "external_juliet.jsonl"
    san_path = DATA_DIR / "splits" / "external_juliet_sanitized.jsonl"
    assert raw_path.is_file() and san_path.is_file()
    raw_rows = _rows(raw_path)
    san_rows = _rows(san_path)
    raw_labels = {row["sample_id"]: row["label"] for row in raw_rows}
    san_labels = {row["sample_id"]: row["label"] for row in san_rows}
    assert raw_labels == san_labels
    assert len(raw_labels) == len(raw_rows)
    for row in san_rows:
        source = row["source_code"]
        for marker in FORBIDDEN_MARKERS:
            assert marker not in source
        assert "POTENTIAL FLAW" not in source
        assert "void bad" not in source
        assert "void good" not in source
    raw_hash = sha256_file(raw_path)
    san_hash = sha256_file(san_path)
    comparison = json.loads((REPORTS_DIR / "production" / "JULIET_RAW_SANITIZED_COMPARISON.json").read_text(encoding="utf-8"))
    lineage = json.loads((REPORTS_DIR / "production" / "juliet_lineage.json").read_text(encoding="utf-8"))
    assert comparison["sanitization"]["destination_sha256"] == san_hash
    assert lineage["sanitized_sha256"] == san_hash
    assert lineage["original_sha256"] == raw_hash
    stale = list((REPORTS_DIR / "production" / "historical").glob("*.STALE.json"))
    assert stale
    marker = json.loads(stale[0].read_text(encoding="utf-8"))
    assert marker["status"] == "STALE"
