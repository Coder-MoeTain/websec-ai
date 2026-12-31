import json

import pytest

from src.web.ai_analysis import AIOutputRejected, MAX_SOURCE_CHARS, _parse_json, validate_output


def test_model_json_parser_accepts_plain_and_fenced_json():
    expected = {"findings": [], "summary": "No evidence."}
    assert _parse_json(json.dumps(expected)) == expected
    assert _parse_json("```json\n" + json.dumps(expected) + "\n```") == expected


def test_model_json_parser_rejects_non_json_and_wrong_shape():
    with pytest.raises(AIOutputRejected):
        _parse_json("not json")
    with pytest.raises(AIOutputRejected):
        _parse_json(json.dumps({"issues": []}))


def test_validate_output_keeps_only_bounded_evidence_backed_findings():
    source = "x = request.args.get('x')\nreturn x"
    payload = {
        "summary": "Potential reflected input.",
        "findings": [
            {
                "title": "Unescaped output", "cwe": "CWE-79", "severity": "high",
                "confidence": 0.91, "start_line": 1, "end_line": 2,
                "evidence": "request.args.get('x')",
                "explanation": "User input is read.",
                "recommendation": "Apply context-aware output encoding.",
            },
            {
                "title": "Invalid line", "cwe": "CWE-89", "severity": "critical",
                "confidence": 0.9, "start_line": 4, "end_line": 8,
                "evidence": "missing source",
            },
            {
                "title": "Invalid confidence", "cwe": "CWE-22", "severity": "high",
                "confidence": 1.5, "start_line": 1, "end_line": 1, "evidence": "x",
            },
        ],
    }
    result = validate_output(payload, source)
    assert result["finding_count"] == 1
    assert result["findings"][0]["cwe"] == "CWE-79"
    assert result["findings"][0]["confirmed"] is False
    assert result["confirmed_count"] == 0
    assert result["review_required"] is True


def test_validate_output_drops_unknown_cwe():
    result = validate_output({"findings": [{
        "title": "Unknown category", "cwe": "CWE-999", "severity": "info",
        "confidence": 0.5, "start_line": 1, "end_line": 1, "evidence": "print('hello')",
    }]}, "print('hello')")
    assert result["findings"][0]["cwe"] is None


def test_analyze_source_rejects_empty_and_oversized_before_model_load(monkeypatch):
    from src.web import ai_analysis
    monkeypatch.setattr(ai_analysis, "model_status", lambda: {"ready": False, "reasons": ["missing"]})
    with pytest.raises(ValueError):
        ai_analysis.analyze_source("   ")
    with pytest.raises(ValueError):
        ai_analysis.analyze_source("x" * (MAX_SOURCE_CHARS + 1))
