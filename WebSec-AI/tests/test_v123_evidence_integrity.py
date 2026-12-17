"""V12.3 evidence lineage and export contracts, using offline fixtures only."""

import hashlib
import json
import subprocess
from html.parser import HTMLParser

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.pilot import model_predictor, passive_cli
from src.pilot.passive import static_records
from src.pilot.static_analysis import semgrep
from src.web.passive_api import router
from tests.conftest_auth import ANALYST_TOKEN, TOKEN_MAP_JSON, auth_header


class ReportPre(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.data = []
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag == "pre":
            self.active = True

    def handle_endtag(self, tag):
        if tag == "pre":
            self.active = False

    def handle_data(self, data):
        if self.active:
            self.data.append(data)


@pytest.mark.parametrize("separator", [" ", "\u2028", "\u2029", "\u0085"], ids=["space", "ls", "ps", "nel"])
def test_published_reports_have_identical_mixed_evidence_and_provenance(tmp_path, monkeypatch, capsys, separator):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    for setting in ("WEBSEC_API_TOKENS_FILE", "WEBSEC_AUTH_FINGERPRINT_KEY", "WEBSEC_AUTH_FINGERPRINT_KEY_FILE"):
        monkeypatch.delenv(setting, raising=False)
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "jobs.sqlite3"))
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/docs")\ndef docs(): ...\n', encoding="utf-8",
    )
    location = {"repository": "docs", "commit": "rev-1", "path": "app.py", "start_line": 3, "end_line": 4}
    title = f"Local <fixture>&{separator}observation"
    root = "https://capture.invalid"
    url = f"{root}/docs?example=query-sentinel"
    http_fixture = {"records": [
        {"url": url, "method": "GET", "status": 200, "request_headers": {"Authorization": "header-sentinel"},
         "response_headers": {"Set-Cookie": "example=cookie-sentinel"}, "response_body": "body-sentinel"},
        {"url": "not-an-http-url", "method": "GET"},
    ]}
    zap_fixture = {"alerts": [
        {"url": url, "method": "GET", "sourceid": "3", "risk": "Low",
         "alert": "Observed header", "alertRef": "10021", "evidence": "zap-sentinel"},
    ]}
    static_fixture = {"tool": "codeql", "status": "recorded", "tool_version": "fixture",
                      "findings": [{**location, "finding_id": "marker", "rule_id": "local-marker", "title": title,
                                    "evidence_ref": "fixture/results.sarif#/runs/0/results/0",
                                    "snippet": "raw-static-sentinel", "severity": "medium"}]}
    snippets = {"items": [
        {**location, "snippet_id": "match", "input_kind": "source_code", "language": "python",
         "source_code": "# raw-model-sentinel\nx = 1"},
        {**location, "commit": "rev-2", "snippet_id": "wrong-revision", "input_kind": "source_code",
         "language": "python", "source_code": "# raw-model-sentinel\nx = 1"},
    ]}
    def fixture_predictor(source_code, language):
        assert source_code.endswith("x = 1") and language == "python"
        return {"p_vulnerable": 0.99, "p_secure": 0.01}

    fixture_predictor.model_version = "fixture-model"
    fixture_predictor.checkpoint_sha256 = "a" * 64
    fixture_predictor.classification_threshold = 0.45
    fixture_predictor.provenance = {"kind": "test stub"}
    monkeypatch.setattr(model_predictor, "build_predictor", lambda **_: fixture_predictor)

    expected_inputs = []

    def input_file(name, kind, value, suffix=b""):
        raw = json.dumps(value).encode() + suffix
        path = tmp_path / name
        path.write_bytes(raw)
        expected_inputs.append({"kind": kind, "sha256": hashlib.sha256(raw).hexdigest()})
        return str(path)

    first = input_file("capture.json", "http", http_fixture)
    second = input_file("capture-copy.json", "http", http_fixture, suffix=b"\n")
    zap = input_file("zap.json", "zap", zap_fixture)
    static = input_file("static.json", "static", static_fixture)
    source_snippets = input_file("snippets.json", "source_snippets", snippets)
    passive_cli.main([
        "submit", "--source", str(source), "--origin", root, "--repository", "docs", "--revision", "rev-1",
        "--capture", "http", first, "--capture", "http", second, "--capture", "zap", zap,
        "--static", static, "--snippets", source_snippets,
    ])
    job = json.loads(capsys.readouterr().out)
    passive_cli.main(["worker", "--once"])

    app = FastAPI()
    app.include_router(router)
    headers = auth_header(ANALYST_TOKEN)
    job_url = f"/api/passive/jobs/{job['job_id']}"
    with TestClient(app) as client:
        stored = client.get(job_url, headers=headers)
        assert stored.status_code == 200 and stored.json()["status"] == "succeeded"
        exports = {fmt: client.get(job_url + f"/report?fmt={fmt}", headers=headers) for fmt in ("json", "html", "md")}
    for fmt, response in exports.items():
        assert response.status_code == 200
        assert response.headers["content-disposition"] == f'attachment; filename="passive-{job["job_id"]}.{fmt}"'
        for marker in ("query-sentinel", "header-sentinel", "cookie-sentinel", "body-sentinel", "zap-sentinel",
                       "raw-static-sentinel", "raw-model-sentinel"):
            assert marker not in response.text
        (tmp_path / f"report.{fmt}").write_bytes(response.content)

    pre = ReportPre()
    pre.feed(exports["html"].text)
    assert pre.tags.count("pre") == 1 and "fixture" not in pre.tags
    md_header, md_code = exports["md"].text.removesuffix("\n").split("\n\n", 1)
    assert md_header == "# Passive and static assessment"
    md_lines = md_code.split("\n")
    assert all(line.startswith("    ") for line in md_lines)
    expected = stored.json()
    assert exports["json"].json() == json.loads("".join(pre.data)) == expected

    report = expected["result"]
    assert report["inputs"] == expected_inputs
    assert report["warnings"] == ["records[1]: invalid record"] * 2
    assert report["tested_endpoints"] is None
    route, = report["routes"]
    traffic, = report["traffic"]
    assert traffic["url"] == f"{root}/docs" and traffic["route_id"] == route["id"]
    assert traffic["evidence_refs"] == [
        {"kind": "http", "collection": "records", "index": 0, "input_sha256": digest}
        for digest in sorted(item["sha256"] for item in expected_inputs[:2])
    ]
    alert, = report["alerts"]
    assert alert["classification"] == "passive"
    assert alert["evidence_refs"] == [
        {"kind": "zap", "collection": "alerts", "index": 0, "input_sha256": expected_inputs[2]["sha256"]},
    ]
    observation, = report["static"]
    assert observation["evidence_ref"] == static_fixture["findings"][0]["evidence_ref"]
    assert observation["title"] == title and observation["commit"] == "rev-1"
    assert report["model"]["checkpoint_sha256"] == "a" * 64
    assert len(report["predictions"]) == 2
    assert all(row["label"] == 1 and row["confirms_vulnerability"] is False for row in report["predictions"])
    zap_finding, static_finding = report["findings"]
    assert zap_finding["observation_id"] == alert["id"] and zap_finding["traffic_ids"] == [traffic["id"]]
    assert static_finding["observation_id"] == observation["id"] and static_finding["route_ids"] == [route["id"]]
    assert static_finding["prediction_ids"] == ["match"] and static_finding["risk"]["score"] == 4
    assert all(row["status"] == "needs_validation" and row["confirmed"] is False for row in report["findings"])
    assert json.loads("\n".join(line[4:] for line in md_lines)) == expected


def test_nested_semgrep_path_imports_as_portable_provenance(tmp_path, monkeypatch):
    source = tmp_path / "source"
    marker = source / "nested" / "fixture.py"
    marker.parent.mkdir(parents=True)
    marker.write_text("fixture_marker = 1\n", encoding="utf-8")
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []", encoding="utf-8")
    reply = {"results": [
        {"check_id": "fixture", "path": str(marker), "start": {"line": 1}, "end": {"line": 1}},
    ], "errors": []}
    monkeypatch.setattr(semgrep, "semgrep_status", lambda: {
        "tool": "semgrep", "status": "available", "binary": "semgrep", "version": "fixture",
    })
    monkeypatch.setattr(semgrep.subprocess, "run", lambda args, **_: subprocess.CompletedProcess(
        args, 0, stdout=json.dumps(reply), stderr="",
    ))
    result = semgrep.run_semgrep(source, config=str(rules), commit="fixture")
    assert result["status"] == "recorded"
    row, = static_records(result)
    assert row["path"] == "nested/fixture.py"
    assert row["evidence_ref"] == "semgrep/fixture:nested/fixture.py:1"
