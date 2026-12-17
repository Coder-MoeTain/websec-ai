import json
import subprocess

from src.pilot.static_analysis import semgrep
from src.pilot.workflow import _accept_static


def test_semgrep_errors_and_outside_source_cannot_be_imported_as_complete(tmp_path, monkeypatch):
    repo = tmp_path / "source"
    repo.mkdir()
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []", encoding="utf-8")
    outside = tmp_path / "private.py"
    outside.write_text("PRIVATE = 1", encoding="utf-8")
    payload = {
        "results": [{"check_id": "test", "path": str(outside), "start": {"line": 1}}],
        "errors": [{"message": "a file could not be analyzed"}],
    }
    monkeypatch.setattr(semgrep, "semgrep_status", lambda: {"status": "available", "binary": "semgrep"})
    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a[0], 0, stdout=json.dumps(payload), stderr="",
    ))
    result = semgrep.run_semgrep(repo, config=str(rules), commit="fixture")
    assert result["status"] == "partial"
    assert result["findings"] == []
    assert len(result["errors"]) == 2
    assert result["exit_code"] == 0
    assert result["duration_seconds"] >= 0
    artifact = tmp_path / "static_analysis.json"
    artifact.write_text(json.dumps(result), encoding="utf-8")
    assert _accept_static(artifact)["status"] == "rejected"


def test_semgrep_empty_stdout_is_a_failure(tmp_path, monkeypatch):
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []", encoding="utf-8")
    monkeypatch.setattr(semgrep, "semgrep_status", lambda: {"status": "available", "binary": "semgrep"})
    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a[0], 0, stdout="", stderr="",
    ))
    assert semgrep.run_semgrep(tmp_path, config=str(rules))["status"] == "failed"
