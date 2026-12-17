from __future__ import annotations

from src.schema import supervision_allowed, validate_record


def _record(**overrides):
    record = {
        "sample_id": "WSA-000001",
        "language": "python",
        "cwe_id": "CWE-89",
        "vulnerability_type": "SQL Injection",
        "label": 1,
        "source_code": "def load(db, account_id):\n    return db.execute('SELECT ' + account_id)\n",
        "code_location": {"start_line": 2, "end_line": 2},
        "explanation": "The account id is concatenated into the query.",
        "remediation": "Bind the account id as a parameter.",
        "provenance": {"source": "synthetic", "source_reference": None, "project_id": "pair-1", "group_id": "pair-1"},
        "validation": {"status": "synthetic_controlled", "method": "authored_pair"},
        "supervision_eligible": True,
    }
    record.update(overrides)
    return record


def test_valid_record_has_no_errors():
    assert validate_record(_record()) == []


def test_empty_code_location_and_label_are_rejected():
    errors = validate_record(_record(source_code="  \n", label=2, language="ruby", cwe_id="CWE-999"))
    assert any("empty" in error for error in errors)
    assert any("label" in error for error in errors)
    assert any("language" in error for error in errors)
    assert any("cwe" in error for error in errors)


def test_code_location_cannot_pass_the_end_of_the_file():
    errors = validate_record(_record(code_location={"start_line": 1, "end_line": 9}))
    assert errors


def test_null_label_is_schema_valid_but_not_supervised():
    record = _record(label=None, supervision_eligible=False, validation={"status": "unverified", "method": None})
    assert validate_record(record) == []
    assert supervision_allowed(record) is False
