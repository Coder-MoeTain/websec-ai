import json
from html import unescape

from fastapi.testclient import TestClient

from src.pilot.passive_cli import store
from src.web.app import create_app
from tests.conftest_auth import ANALYST_TOKEN, TOKEN_MAP_JSON, auth_header


def test_passive_exports_share_redaction_and_preserve_relative_evidence(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBSEC_ENV", "production")
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "assessments.sqlite3"))
    queue = store()
    job = queue.submit({}, "fixture")
    private = r"C:\assessment-private\sentinel.py"
    evidence_ref = "codeql-fixture/results.sarif#/runs/0/results/0"
    assert queue.work_once(lambda _: {
        "findings": [{"confirmed": False, "status": "needs_validation", "evidence_ref": evidence_ref}],
        "static": [{"path": private}],
    })
    path = "/api/passive/jobs/" + job["job_id"] + "/report"
    with TestClient(create_app()) as client:
        auth = auth_header(ANALYST_TOKEN)
        default = client.get(path, headers=auth)
        html = client.get(path, params={"fmt": "html"}, headers=auth)
        markdown = client.get(path, params={"fmt": "md"}, headers=auth)
    assert {default.status_code, html.status_code, markdown.status_code} == {200}
    assert "assessment-private" not in "\n".join([default.text, html.text, markdown.text])
    expected = default.json()
    assert expected["result"]["findings"][0]["evidence_ref"] == evidence_ref
    assert json.loads(unescape(html.text.split("<pre>", 1)[1].split("</pre>", 1)[0])) == expected
    assert json.loads("\n".join(line[4:] for line in markdown.text.splitlines()[2:])) == expected
