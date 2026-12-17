"""BADASS benchmark collector tests."""

from __future__ import annotations

import json
from pathlib import Path

from src.dataset.sources.badass import collect_badass


def test_collect_badass_pairs(tmp_path: Path):
    catalog = [
        {
            "id": "python/xss",
            "language": "python",
            "cwe": ["CWE-79"],
            "description": "XSS demo",
            "remediation": "Encode output",
            "vulnerable": "labs/python/xss/vulnerable/main.py",
            "fixed": "labs/python/xss/fixed/main.py",
        },
        {
            "id": "node/sql-injection",
            "language": "node",
            "cwe": ["CWE-89"],
            "description": "SQLi demo",
            "remediation": "Use parameters",
            "vulnerable": "labs/node/sql-injection/vulnerable/main.js",
            "fixed": "labs/node/sql-injection/fixed/main.js",
        },
        {
            "id": "go/xss",
            "language": "go",
            "cwe": ["CWE-79"],
            "description": "unsupported language",
            "vulnerable": "labs/go/xss/vulnerable/main.go",
            "fixed": "labs/go/xss/fixed/main.go",
        },
    ]
    (tmp_path / "catalog").mkdir()
    (tmp_path / "catalog" / "cases.json").write_text(json.dumps(catalog), encoding="utf-8")
    for relative, body in [
        ("labs/python/xss/vulnerable/main.py", "print(user)\n"),
        ("labs/python/xss/fixed/main.py", "print(escape(user))\n"),
        ("labs/node/sql-injection/vulnerable/main.js", "query(user)\n"),
        ("labs/node/sql-injection/fixed/main.js", "query(param)\n"),
    ]:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")

    records, summary = collect_badass(tmp_path, "deadbeef")
    assert summary["cases_used"] == 2
    assert len(records) == 4
    assert {record["language"] for record in records} == {"python", "javascript"}
    assert {record["label"] for record in records} == {0, 1}
    assert all(record["validation"]["status"] == "benchmark_label" for record in records)
    assert all(record["synthetic"] is False for record in records)
    assert all(record["provenance"]["source"] == "badass" for record in records)
