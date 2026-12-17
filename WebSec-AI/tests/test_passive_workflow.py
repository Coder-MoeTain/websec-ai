import json

import httpx
import pytest
from fastapi.testclient import TestClient

from src.pilot import passive_cli
from src.pilot.passive import correlate
from src.pilot.zap import evidence
from src.web.app import create_app
from tests.conftest_auth import ANALYST_TOKEN, RESEARCHER_TOKEN, TOKEN_MAP_JSON, VIEWER_TOKEN, auth_header


def test_correlates_only_explicit_binding_and_unambiguous_metadata():
    source = {"repository": "shop", "commit": "rev-1", "path": "app.py", "start_line": 4, "end_line": 4}
    request = {"url": "http://127.0.0.1:3000/orders/17", "method": "GET"}
    prediction = {"snippet_id": "p1", "status": "scored", "p_vulnerable": 0.97, **source}
    payload = {
        "routes": [{"id": "r1", "file": "app.py", "line": 4, "path": "/orders/{id:int}",
                    "methods": ["GET"], "resolved": True}],
        "traffic": [{"id": "t1", **request}, {"id": "t2", **request, "method": "POST"}],
        "alerts": [{"id": "a1", **request, "title": "Missing header", "severity": "medium"}] * 2,
        "static": [{"id": "s1", **source, "rule_id": "rule", "tool": "semgrep", "severity": "low"}],
        "predictions": [prediction, {**prediction, "snippet_id": "p2", "commit": "rev-2"}],
        "source_binding": {"origin": "http://127.0.0.1:3000", "repository": "shop", "commit": "rev-1"},
    }
    joined = correlate(payload)
    assert joined == correlate(payload) and "route_id" not in payload["traffic"][0]
    assert joined["tested_endpoints"] is None
    assert len(joined["alerts"]) == 1
    zap, static = joined["findings"]
    assert zap["route_id"] == "r1" and zap["traffic_ids"] == ["t1"]
    assert static["route_ids"] == ["r1"] and static["prediction_ids"] == ["p1"]
    assert not any(item["confirmed"] for item in joined["findings"])
    assert static["risk"]["score"] == 2  # Not the model probability.
    payload["routes"].append({**payload["routes"][0], "id": "r2", "path": "/orders/17"})
    assert correlate(payload)["findings"][0]["route_id"] is None
    payload["source_binding"]["origin"] = "http://127.0.0.1:3001"
    assert correlate(payload)["traffic"][0]["route_id"] is None


def test_zap_collect_never_contacts_lab_in_passive_mode():
    requested = []
    replies = {"version": "fixture-version", "urls": [evidence.LAB_ORIGIN + "/"],
               "alerts": [], "recordsToScan": "0"}

    def respond(request):
        assert request.method == "GET" and request.url.port == 8090
        assert "/view/" in request.url.path
        requested.append(request.url.path)
        name = request.url.path.rstrip("/").split("/")[-1]
        return httpx.Response(200, json={name: replies[name]})

    pending = []
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert evidence.version(client, zap_url=evidence.ZAP_ORIGIN) == "fixture-version"
        result = evidence.collect(client, lab_url=evidence.LAB_ORIGIN, zap_url=evidence.ZAP_ORIGIN,
                                  verify_lab_homepage=False, on_passive_pending=pending.append)
    assert result["target_verification"] == "exact_origin_filter_only"
    assert pending == [0] and len(requested) == 5


def test_v12_live_adapter_only_normalizes_identified_passive_alerts(monkeypatch, tmp_path, capsys):
    url = evidence.LAB_ORIGIN + "/"
    snapshot = {"version": "fixture-version", "target": evidence.LAB_ORIGIN, "imported_at": "fixture-time",
                "passive_queue_remaining": 0, "passive_wait": {"polls": 2}, "truncated": False,
                "discovered_urls": [url], "alerts": [
                    {"url": url, "alert": "Observed header", "sourceid": "3", "method": "GET",
                     "risk": "Low", "evidence": "not-retained"},
                    {"url": url, "alert": "Manual history", "sourceid": "2"},
                    {"url": url, "alert": "Unattributed"},
                ]}
    monkeypatch.setattr(passive_cli, "collect_zap", lambda *, wait: snapshot)
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "jobs.sqlite3"))
    passive_cli.main(["submit", "--zap", "--wait-passive-seconds", "3"])
    job = json.loads(capsys.readouterr().out)
    passive_cli.main(["worker", "--once"])
    result = passive_cli.store().get(job["job_id"])["result"]
    assert result["tools"][0]["alerts_without_passive_provenance_excluded"] == 2
    assert result["alerts"][0]["classification"] == "passive"
    assert result["findings"][0]["source"] == "zap"
    assert len(result["alerts"]) == 1
    assert "not-retained" not in json.dumps(result)


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "jobs.sqlite3"))
    return TestClient(create_app())


def capture():
    return {"log": {"version": "1.2", "entries": [{
        "startedDateTime": "2026-12-10T12:00:00Z",
        "request": {"method": "GET", "url": "http://127.0.0.1:3000/?secret=query-secret",
                    "headers": [{"name": "Authorization", "value": "Bearer capture-secret"}]},
        "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "sid=cookie-secret"}],
                     "content": {"mimeType": "text/html", "text": "raw-body-secret"}},
    }]}}


def test_api_ingests_redacted_evidence_then_worker_publishes_reports(api):
    researcher, analyst, viewer = (auth_header(token) for token in (RESEARCHER_TOKEN, ANALYST_TOKEN, VIEWER_TOKEN))
    assert api.get("/api/passive/jobs").status_code == 401
    assert api.get("/api/passive/jobs", headers=viewer).status_code == 403
    assert api.post("/api/passive/jobs/har", json=capture(), headers=analyst).status_code == 403
    assert api.post("/api/passive/jobs/har", json={"invalid": "shape"}, headers=researcher).status_code == 422
    assert api.post("/api/passive/jobs/har", content=b"<archive>", headers={
        **researcher, "Content-Type": "application/zip",
    }).status_code == 415
    created = api.post("/api/passive/jobs/har", json=capture(), headers=researcher)
    assert created.status_code == 202, created.text
    url = f"/api/passive/jobs/{created.json()['job_id']}"
    assert api.get(url + "/report", headers=analyst).status_code == 409
    assert passive_cli.store().work_once(correlate)
    result = api.get(url, headers=analyst).json()
    assert result["status"] == "succeeded"
    assert result["result"]["traffic"][0]["status"] == 200
    assert result["result"]["inputs"][0]["kind"] == "har"
    for fmt in ("json", "html", "md"):
        report = api.get(url + f"/report?fmt={fmt}", headers=analyst)
        assert report.status_code == 200
        assert f'.{fmt}"' in report.headers["Content-Disposition"]
        assert "passive_static" in report.text
        assert not any(value in report.text for value in
                       ("capture-secret", "query-secret", "cookie-secret", "raw-body-secret"))
    assert api.get("/api/passive/audit", headers=researcher).status_code == 403
    assert len(api.get("/api/passive/audit", headers=auth_header()).json()["events"]) == 3
    assert api.get("/api/passive/jobs", headers=analyst).json()["worker"]["status"] == "online"


def test_cancel_requires_privilege_and_cookie_marker(api):
    assert api.post("/api/auth/session", json={"token": RESEARCHER_TOKEN}).status_code == 200
    assert api.post("/api/passive/jobs/har", json=capture()).status_code == 403
    job = api.post("/api/passive/jobs/har", json=capture(), headers={"X-WebSec-Assessment": "1"}).json()
    path = f"/api/passive/jobs/{job['job_id']}/cancel"
    assert api.post(path, headers=auth_header(ANALYST_TOKEN)).status_code == 403
    assert api.post(path).status_code == 403
    assert api.post(path, headers={"X-WebSec-Assessment": "1"}).json()["status"] == "cancelled"
    assert not passive_cli.store().work_once(correlate)


def test_cli_source_and_capture_assessment(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "queue.sqlite3"))
    src = tmp_path / "source"
    src.mkdir()
    (src / "app.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef index(): ...\n', encoding="utf-8",
    )
    saved = tmp_path / "captured.har"
    saved.write_text(json.dumps(capture()), encoding="utf-8")
    passive_cli.main(["submit", "--source", str(src), "--origin", "http://127.0.0.1:3000",
                      "--capture", "har", str(saved)])
    job = json.loads(capsys.readouterr().out)
    # The worker opens the saved queue independently of the submitter.
    passive_cli.main(["worker", "--once"])
    result = passive_cli.store().get(job["job_id"])["result"]
    assert result["traffic"][0]["route_id"] == result["routes"][0]["id"]

    backup = tmp_path / "restored.sqlite3"
    passive_cli.main(["backup", str(backup)])
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(backup))
    assert passive_cli.store().get(job["job_id"])["result"] == result
    with pytest.raises(FileExistsError):
        passive_cli.backup(backup)


def test_same_observation_across_files_retains_both_digests():
    from src.pilot.passive import prepare_capture

    raw = json.dumps(capture()).encode()
    one = prepare_capture(raw, "har")
    two = prepare_capture(raw + b"\n", "har")
    result = correlate({"traffic": one["traffic"] + two["traffic"]})
    assert len(result["traffic"]) == 1
    assert {ref["input_sha256"] for ref in result["traffic"][0]["evidence_refs"]} == {
        one["input_sha256"], two["input_sha256"],
    }
