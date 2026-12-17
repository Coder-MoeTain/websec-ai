"""Tests for Juliet sanitization integrity and label/input separation."""

from __future__ import annotations

import json
from pathlib import Path

from src.dataset.juliet_sanitize import (
    FORBIDDEN_MARKERS,
    build_sanitized_juliet_split,
    sanitize_juliet_source,
)
from src.dataset.sources.nist_sard import extract_juliet_methods


LEAKY_SOURCE = """
/* TEMPLATE GENERATED TESTCASE FILE
Filename: CWE89_SQL_Injection__getParameter_01.java
Label Definition File: CWE89_SQL_Injection.label.xml
Template File: sources-sink-01.tmpl.java
*/
/*
 * @description
 * CWE: 89 SQL Injection
 * BadSource: getParameter Read data from a querystring using getParameter()
 * GoodSource: A hardcoded string
 * BadSink: SQL execute
 */
package testcases.CWE89_SQL_Injection;

import testcasesupport.*;
import javax.servlet.http.*;
import java.sql.*;

public class CWE89_SQL_Injection__getParameter_01 extends AbstractTestCase {
    public void bad(HttpServletRequest request, HttpServletResponse response) throws Throwable {
        String data;
        /* POTENTIAL FLAW: Read data from a querystring using getParameter() */
        data = request.getParameter("name");
        Connection conn = DriverManager.getConnection("jdbc:test");
        Statement st = conn.createStatement();
        st.executeQuery("select * from users where name='" + data + "'");
    }

    private void good1(HttpServletRequest request, HttpServletResponse response) throws Throwable {
        String data;
        /* FIX: Use a hardcoded string */
        data = "foo";
        Connection conn = DriverManager.getConnection("jdbc:test");
        PreparedStatement ps = conn.prepareStatement("select * from users where name=?");
        ps.setString(1, data);
        ps.executeQuery();
    }
}
"""


def test_extract_then_sanitize_removes_label_cues():
    extracted = extract_juliet_methods(LEAKY_SOURCE)
    assert any(name == "bad" and label == 1 for name, _src, label in extracted)
    assert any(name == "good1" and label == 0 for name, _src, label in extracted)
    for name, src, label in extracted:
        result = sanitize_juliet_source(src, sample_id=f"test-{name}")
        assert result["ok"] is True
        for marker in FORBIDDEN_MARKERS:
            assert marker not in result["source_code"]
        assert "CWE89" not in result["source_code"]
        assert not any(tok in result["source_code"] for tok in (" bad(", " good1(", "void bad", "void good"))
        # Labels are not embedded; caller keeps them separately.
        assert label in (0, 1)


def test_sanitization_preserves_security_operations():
    result = sanitize_juliet_source(LEAKY_SOURCE, sample_id="ops")
    assert ".getParameter(" in result["source_code"]
    assert "createStatement(" in result["source_code"] or "PreparedStatement" in result["source_code"]
    assert "executeQuery(" in result["source_code"]
    assert result["security_ops_removed"] == []


def test_no_potential_flaw_or_fix_markers_remain():
    result = sanitize_juliet_source(LEAKY_SOURCE, sample_id="markers")
    assert "POTENTIAL FLAW" not in result["source_code"]
    assert "FIX:" not in result["source_code"]
    assert "TEMPLATE GENERATED" not in result["source_code"]
    assert "BadSource" not in result["source_code"]
    assert "AbstractTestCase" not in result["source_code"]


def test_cwe_metadata_not_in_package_or_class():
    result = sanitize_juliet_source(LEAKY_SOURCE, sample_id="cwe")
    assert "package testcase.sample;" in result["source_code"]
    assert "CWE89_SQL_Injection" not in result["source_code"]
    assert "class SampleCase" in result["source_code"]


def test_build_sanitized_split_alignment(tmp_path: Path, monkeypatch):
    from src.dataset import juliet_sanitize as mod

    src = tmp_path / "external_juliet.jsonl"
    dst = tmp_path / "external_juliet_sanitized.jsonl"
    reports = tmp_path / "reports" / "evaluation"
    reports.mkdir(parents=True)
    row = {
        "sample_id": "WSA-TEST-1",
        "label": 1,
        "language": "java",
        "cwe_id": "CWE-89",
        "source_code": LEAKY_SOURCE,
        "provenance": {"source": "nist-sard-juliet"},
    }
    src.write_text(json.dumps(row) + "\n", encoding="utf-8")
    monkeypatch.setattr(mod, "REPORTS_DIR", tmp_path / "reports")
    report = build_sanitized_juliet_split(src, dst)
    assert report["records"] == 1
    assert report["failures"] == 0
    sanitized = json.loads(dst.read_text(encoding="utf-8").strip())
    assert sanitized["sample_id"] == "WSA-TEST-1"
    assert sanitized["label"] == 1
    assert "POTENTIAL FLAW" not in sanitized["source_code"]
    assert sanitized["provenance"]["sanitized_for_evaluation"] is True
    # Label present on record, not as source cue.
    assert "label" in sanitized
    assert "FIX:" not in sanitized["source_code"]


def test_sanitized_source_keeps_brace_structure():
    result = sanitize_juliet_source(LEAKY_SOURCE, sample_id="syntax")
    src = result["source_code"]
    assert src.count("{") == src.count("}")
    assert "class SampleCase" in src
    assert "package testcase.sample;" in src
    assert "testcasesupport" not in src
    assert "extends SupportBase" not in src
    assert "extends AbstractTestCase" not in src


def test_sanitizer_repairs_truncated_extract_braces():
    truncated = """
package testcases.CWE327;
public class CWE327_x extends AbstractTestCase
{
    private void good2() throws Throwable
    {
        if (true)
        {
            /* FIX: AES */
            Cipher.getInstance("AES");
        }
}
"""
    result = sanitize_juliet_source(truncated, sample_id="brace-repair")
    assert result["source_code"].count("{") == result["source_code"].count("}")
    assert any(item.startswith("brace_balance_repair:") for item in result["removals"])
    assert "testcasesupport" not in result["source_code"]
