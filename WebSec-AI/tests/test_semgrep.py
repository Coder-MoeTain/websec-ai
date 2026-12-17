from pathlib import Path

from src.dataset.sources.semgrep_rules import collect_rules, extract_annotations

SOURCE = """
def lookup(db, account_id):
    # ruleid: python-sql-concat
    db.execute("SELECT * FROM accounts WHERE id = '" + account_id + "'")
    # ok: python-sql-concat
    db.execute("SELECT * FROM accounts WHERE id = %s", (account_id,))
    # todoruleid: python-sql-concat
    db.execute(account_id)
"""


def test_annotations_keep_todo_labels_unknown():
    snippets = extract_annotations(SOURCE, "python-sql-concat")
    by_kind = {item["kind"]: item["label"] for item in snippets}
    assert by_kind["ruleid"] == 1
    assert by_kind["ok"] == 0
    assert by_kind["todoruleid"] is None


def test_rule_collection_is_not_supervised(tmp_path: Path):
    rule = tmp_path / "sql.yaml"
    rule.write_text(
        "rules:\n"
        "- id: python-sql-concat\n"
        "  languages: [python]\n"
        "  message: concatenated sql\n"
        "  severity: ERROR\n"
        "  metadata:\n"
        "    cwe: \"CWE-89: SQL Injection\"\n"
        "    license: Semgrep Rules License v1.0\n",
        encoding="utf-8",
    )
    (tmp_path / "sql.py").write_text(SOURCE, encoding="utf-8")
    records, summary = collect_rules(tmp_path, "commit", include_in_supervised=False, max_samples=10)
    assert summary["records"] == 3
    assert all(record["supervision_eligible"] is False for record in records)
    assert all(record["validation"]["status"] == "unverified" for record in records)
    assert all(record["provenance"]["redistribution_allowed"] is False for record in records)
