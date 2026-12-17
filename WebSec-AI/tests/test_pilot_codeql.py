import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from src.io_utils import sha256_file
from src.pilot.correlate import correlate
from src.pilot.static_analysis import codeql
from src.pilot.static_analysis.codeql_sarif import parse_sarif
from src.pilot.workflow import _accept_static


def _location(uri, line):
    return {"physicalLocation": {
        "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
        "region": {"startLine": line},
    }}


def _sarif(uri="local%20file.py"):
    finding = {
        "ruleId": "fixture/marker",
        "message": {"text": "Marker observation."},
        "locations": [_location(uri, 2)],
        "codeFlows": [{"threadFlows": [{"locations": [
            {"location": _location(uri, 1)}, {"location": _location(uri, 2)},
        ]}]}],
    }
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "CodeQL"}, "extensions": [{"rules": [{
            "id": "fixture/marker",
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["external/cwe/cwe-020"], "precision": "high"},
        }]}]},
        "results": [finding, finding],
    }]}


@pytest.fixture
def paths(tmp_path):
    repository = tmp_path / "source tree"
    repository.mkdir()
    (repository / "local file.py").write_text("value = 1\nresult = value + 1\n", encoding="utf-8")
    suite = tmp_path / "query suite.qls"
    suite.write_text("# CLI fixture only\n", encoding="utf-8")
    return {"repository": repository, "suite": suite, "work_dir": tmp_path / "runs"}


def test_codeql_creates_database_analyzes_and_preserves_sarif(paths, monkeypatch, tmp_path):
    calls = []

    def cli(args, **kwargs):
        calls.append(args)
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="2.fixture\n", stderr="")
        assert kwargs["timeout"] == 10
        if args[2] == "create":
            assert f"--source-root={paths['repository']}" in args
            assert "--build-mode=none" in args
            db = Path(args[-1])
            db.mkdir()
            (db / "codeql-database.yml").write_text("primaryLanguage: python\n")
        else:
            assert args[2] == "analyze"
            assert "--no-download" in args
            assert args[-1] == f"path:{paths['suite']}"
            sarif = Path(next(arg.removeprefix("--output=") for arg in args if arg.startswith("--output=")))
            sarif.write_text(json.dumps(_sarif()), encoding="utf-8")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(codeql.shutil, "which", lambda _: "codeql.exe")
    monkeypatch.setattr(codeql.subprocess, "run", cli)
    result = codeql.run_codeql(**paths, language="python", commit="fixture", timeout_seconds=10)
    assert calls[0][1:] == ["version", "--format", "terse"]
    assert [command[1:3] for command in calls[1:]] == [["database", "create"], ["database", "analyze"]]
    assert result["status"] == "recorded"
    assert result["tool_version"] == "2.fixture"
    assert result["version_probe"]["status"] == "completed"
    assert result["version_probe"]["timeout_seconds"] == codeql.VERSION_TIMEOUT_SECONDS
    assert result["query_suite"] == paths["suite"].name
    assert result["query_suite_sha256"] == sha256_file(paths["suite"])
    assert all(phase["timeout_seconds"] == 10 for phase in result["phases"].values())
    assert result["sarif_sha256"] == sha256_file(Path(result["sarif"]))
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["path"] == "local file.py"
    assert finding["cwe"] == "CWE-20"
    assert finding["severity"] == "medium"
    assert finding["snippet"] == "result = value + 1"
    assert finding["dataflow"][0]["source"]["start_line"] == 1
    assert finding["dataflow"][0]["sink"]["start_line"] == 2
    evidence_path, pointer = finding["evidence_ref"].split("#", 1)
    assert paths["work_dir"] / evidence_path == Path(result["sarif"])
    assert pointer == "/runs/0/results/0"
    recorded = tmp_path / "static_analysis.json"
    recorded.write_text(json.dumps(result), encoding="utf-8")
    accepted = _accept_static(recorded)
    assert accepted["status"] == "accepted"
    combined = correlate([], accepted["findings"], [])
    assert combined[0]["static"]["tool"] == "codeql"
    assert combined[0]["published_as_confirmed"] is False


@pytest.mark.parametrize("uri", ["../private.py", "https://example.invalid/a.py", "//server/share/a.py"])
def test_sarif_refuses_primary_locations_outside_source(paths, tmp_path, uri):
    (tmp_path / "private.py").write_text("PRIVATE = 1\nPRIVATE = 2\n", encoding="utf-8")
    report = tmp_path / "result.sarif"
    report.write_text(json.dumps(_sarif(uri)), encoding="utf-8")
    results, errors, _ = parse_sarif(report, paths["repository"], commit="fixture")
    assert results == []
    assert all("out-of-project" in error for error in errors)
    assert len(errors) == 2


def test_failed_database_creation_stops_before_query_execution(paths, monkeypatch):
    monkeypatch.setattr(codeql.shutil, "which", lambda _: "codeql.exe")
    monkeypatch.setattr(codeql, "_probe", lambda _: {"status": "available", "version": "fixture"})

    def timeout(args, **kwargs):
        assert args[1:3] == ["database", "create"]
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(codeql.subprocess, "run", timeout)
    result = codeql.run_codeql(**paths, language="python", commit="fixture", timeout_seconds=1)
    assert result["status"] == "failed"
    assert result["phases"]["database_create"]["status"] == "timed_out"
    assert result["phases"]["database_create"]["timeout_seconds"] == 1
    assert result["reason"].startswith("CodeQL database creation timed out")
    assert "database_analyze" not in result["phases"]
    assert result["findings"] == []


def test_query_timeout_does_not_import_partial_sarif(paths, monkeypatch):
    monkeypatch.setattr(codeql.shutil, "which", lambda _: "codeql.exe")
    monkeypatch.setattr(codeql, "_probe", lambda _: {"status": "available", "version": "fixture"})

    def cli(args, **kwargs):
        if args[2] == "create":
            db = Path(args[-1])
            db.mkdir()
            (db / "codeql-database.yml").write_text("primaryLanguage: python\n")
            return subprocess.CompletedProcess(args, 0)
        sarif = Path(next(arg.removeprefix("--output=") for arg in args if arg.startswith("--output=")))
        sarif.write_text(json.dumps(_sarif()), encoding="utf-8")
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(codeql.subprocess, "run", cli)
    result = codeql.run_codeql(**paths, language="python", commit="fixture", timeout_seconds=2)
    assert result["status"] == "failed"
    assert result["findings"] == [] and "sarif_sha256" not in result
    assert result["tool_version"] == "fixture"
    assert result["query_suite_sha256"] == sha256_file(paths["suite"])
    assert result["phases"]["database_create"]["status"] == "completed"
    phase = result["phases"]["database_analyze"]
    assert phase["status"] == "timed_out" and phase["timeout_seconds"] == 2
    assert (Path(result["run_dir"]) / phase["log"]).is_file()
    assert result["reason"].startswith("CodeQL query execution timed out")


def test_version_probe_timeout_stays_unavailable(paths, monkeypatch):
    monkeypatch.setattr(codeql.shutil, "which", lambda _: "codeql.exe")

    def timeout(args, **kwargs):
        assert args[1] == "version"
        assert kwargs["timeout"] == codeql.VERSION_TIMEOUT_SECONDS
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(codeql.subprocess, "run", timeout)
    result = codeql.run_codeql(**paths, language="python", commit="fixture")
    assert result["status"] == "unavailable"
    assert result["version_probe"]["status"] == "timed_out"
    assert result["version_probe"]["timeout_seconds"] == codeql.VERSION_TIMEOUT_SECONDS
    assert not paths["work_dir"].exists()


def test_missing_sarif_is_a_failure_even_if_analyze_exits_zero(paths, monkeypatch):
    monkeypatch.setattr(codeql.shutil, "which", lambda _: "codeql.exe")
    monkeypatch.setattr(codeql, "_probe", lambda _: {"status": "available", "version": "fixture"})

    def cli(args, **_kwargs):
        if args[2] == "create":
            db = Path(args[-1])
            db.mkdir()
            (db / "codeql-database.yml").write_text("primaryLanguage: python\n")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(codeql.subprocess, "run", cli)
    result = codeql.run_codeql(**paths, language="python", commit="fixture")
    assert result["status"] == "failed"
    assert "Could not import CodeQL SARIF" in result["reason"]


def test_missing_cli_stays_unavailable_but_v12_reports_not_available(paths, monkeypatch, tmp_path, capsys):
    from src.pilot import passive_cli

    monkeypatch.setattr(codeql.shutil, "which", lambda _: None)
    result = codeql.run_codeql(**paths, language="python", commit="fixture")
    assert result["status"] == "unavailable"
    assert not paths["work_dir"].exists()

    artifact = tmp_path / "codeql.json"
    artifact.write_text(json.dumps(result), encoding="utf-8")
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "jobs.sqlite3"))
    passive_cli.main(["submit", "--static", str(artifact)])
    submitted = json.loads(capsys.readouterr().out)
    passive_cli.main(["worker", "--once"])
    report = passive_cli.store().get(submitted["job_id"])["result"]
    assert report["tools"][0]["tool"] == "codeql"
    assert report["tools"][0]["status"] == "NOT_AVAILABLE"
    assert report["static"] == [] and report["findings"] == []


def test_installed_codeql_with_local_suite(tmp_path):
    if not shutil.which("codeql"):
        pytest.skip("CodeQL is not on PATH. The trusted fixture requires the CLI and local Python query libraries.")
    suite_override = os.getenv("WEBSEC_CODEQL_TEST_SUITE")
    suite = Path(suite_override) if suite_override else Path(__file__).parent / "fixtures" / "codeql" / "marker.ql"
    source = tmp_path / "source tree"
    source.mkdir()
    (source / "local file.py").write_text("def v12_codeql_fixture_marker(a, b):\n    return a + b\n", encoding="utf-8")
    result = codeql.run_codeql(
        source, language="python", suite=suite, work_dir=tmp_path / "runs", commit="integration-fixture",
    )
    assert result["status"] == "recorded", result
    assert result["tool_version"]
    assert result["query_suite_sha256"] == sha256_file(suite)
    assert Path(result["database"]).is_dir()
    assert result["sarif_sha256"] == sha256_file(Path(result["sarif"]))
    if not suite_override:
        (finding,) = result["findings"]
        assert finding["rule_id"] == "websec/v12-fixture-marker"
        assert finding["path"] == "local file.py"
        assert finding["evidence_ref"].partition("#")[2] == "/runs/0/results/0"
