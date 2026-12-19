"""Local defensive suite stays on the lab tree and refuses exploit tools."""

from __future__ import annotations

from pathlib import Path

import pytest

from research.phase8_agent_v1.local_defensive import (
    DEFENSIVE_TOOL_IDS,
    LAB_URL,
    REFUSED_TOOL_IDS,
    defensive_argv,
    filter_ledger_tools,
    require_lab_source,
)


def test_refused_tools_have_no_argv():
    for tool_id in REFUSED_TOOL_IDS:
        with pytest.raises(PermissionError):
            defensive_argv(tool_id, r"D:\CKKO\tools\not-used.exe")
    assert "sqlmap_scan" in REFUSED_TOOL_IDS
    assert "ffuf_scan" in REFUSED_TOOL_IDS
    assert "dalfox_scan" in REFUSED_TOOL_IDS
    assert "katana_crawl" in REFUSED_TOOL_IDS
    assert "prowler_scan" in REFUSED_TOOL_IDS
    assert "nikto_scan" in REFUSED_TOOL_IDS


def test_url_probes_are_locked_to_the_lab():
    waf = defensive_argv("wafw00f_detect", r"D:\CKKO\tools\wafw00f.exe")
    httpx = defensive_argv("httpx_probe", r"D:\CKKO\tools\httpx\httpx.exe")
    whatweb = defensive_argv("whatweb_scan", r"D:\CKKO\tools\whatweb.exe")
    testssl = defensive_argv(
        "testssl_scan",
        r"C:\Program Files\Git\bin\bash.exe",
        testssl_script=Path(r"D:\CKKO\tools\testssl\testssl.sh"),
    )
    assert waf == [r"D:\CKKO\tools\wafw00f.exe", LAB_URL]
    assert httpx[1:3] == ["-u", LAB_URL]
    assert whatweb[-1] == LAB_URL
    assert testssl[-1] == "127.0.0.1:3000"
    assert "--protocols" in testssl
    for argv in (waf, httpx, whatweb, testssl):
        assert "http://example.com" not in argv
        assert not any("sqlmap" in part.lower() for part in argv)


def test_source_tools_stay_inside_the_workspace():
    source = require_lab_source()
    assert source.name == "vunl_shop"
    semgrep = defensive_argv("semgrep_scan", r"D:\CKKO\tools\semgrep.exe", source=source)
    report = Path(r"D:\CKKO\WebSec-AI\WebSec-AI\datasets\reports\gitleaks_redacted.json")
    gitleaks = defensive_argv(
        "gitleaks_scan",
        r"D:\CKKO\tools\gitleaks\gitleaks.exe",
        source=source,
        report_path=report,
    )
    lynis = defensive_argv("lynis_audit", r"D:\CKKO\tools\bin\lynis.cmd")
    assert str(source) in semgrep
    assert "--metrics" in semgrep
    assert "off" in semgrep
    assert str(source) in gitleaks
    assert "--redact" in gitleaks
    assert "--no-git" in gitleaks
    assert lynis[1:] == ["audit", "system", "--quick", "--no-colors"]
    with pytest.raises(PermissionError):
        require_lab_source(Path(r"C:\Windows\System32"))


def test_ledger_drops_refused_tools_and_stdout():
    kept = filter_ledger_tools(
        {
            "tools": {
                "sqlmap_scan": {"execution_id": "exec_no", "stdout": "secret"},
                "semgrep_scan": {
                    "execution_id": "exec_yes",
                    "exit_code": 0,
                    "ok": True,
                    "duration_ms": 10,
                    "stdout": "should-not-pass",
                },
            }
        }
    )
    assert "sqlmap_scan" not in kept
    assert kept["semgrep_scan"]["execution_id"] == "exec_yes"
    assert "stdout" not in kept["semgrep_scan"]
    assert "semgrep_scan" in DEFENSIVE_TOOL_IDS
