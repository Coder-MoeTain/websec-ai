import json

import httpx
import pytest

from src.pilot.zap import evidence
from src.pilot.zap import report as renderer


def test_read_only_snapshot_and_report(tmp_path):
    seen = []
    lab, zap = evidence.LAB_ORIGIN, evidence.ZAP_ORIGIN
    identical_alert = {
        "id": "1", "messageId": "17", "url": lab + "/", "method": "GET", "alert": "Fixture alert",
        "evidence": "fixture header", "attack": "omitted", "validation_status": "confirmed",
    }
    expected = {
        "/JSON/core/view/version/": {"version": "fixture-version"},
        "/JSON/core/view/urls/": {"urls": [lab + "/", lab + "/", "http://127.0.0.1:3001/"]},
        "/JSON/alert/view/alerts/": {"alerts": [
            identical_alert,
            identical_alert.copy(),
            {"url": "https://example.invalid/", "alert": "Out of scope"},
        ]},
        "/JSON/pscan/view/recordsToScan/": {"recordsToScan": "3"},
    }

    def respond(request):
        assert request.method == "GET"
        seen.append(request.url.path)
        assert request.url.port == 8090
        assert request.headers["X-ZAP-API-Key"] == "fixture-key"
        assert "apikey" not in request.url.params
        if request.url.path.endswith(("/urls/", "/alerts/")):
            assert request.url.params["baseurl"] == lab + "/"
        return httpx.Response(200, json=expected[request.url.path])

    with httpx.Client(transport=httpx.MockTransport(respond), params={"apikey": "unwanted-default"},
                      headers={"X-ZAP-API-Key": "old-key"}) as client:
        report = evidence.collect(client, lab_url=lab, zap_url=zap, api_key="fixture-key")
    assert seen == list(expected)
    assert report["target_verification"] == "exact_origin_filter_only"
    assert report["discovered_urls"] == [lab + "/"]
    assert report["passive_queue_remaining"] == 3
    assert report["alerts"] == [{"id": "1", "url": lab + "/", "method": "GET",
                                  "alert": "Fixture alert", "evidence": "fixture header", "messageId": "17",
                                  "evidence_ref": "#/alerts/0",
                                  "validation_status": "needs_validation"}]
    path = tmp_path / "snapshot.json"
    evidence.save_report(report, path)
    saved = evidence.read_report(path)
    assert saved == report
    _, collection, index = saved["alerts"][0]["evidence_ref"].split("/")
    assert saved[collection][int(index)]["messageId"] == "17"
    assert "Snapshot evidence reference: #/alerts/0" in renderer.render_html(saved)
    assert "fixture-key" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("target", ["https://example.invalid", "http://localhost:3000",
                                    "http://127.0.0.1:3000/admin", "http://a@127.0.0.1:3000"])
def test_refuse_nonlocal_or_nonorigin_configuration(target):
    def unexpected(request):
        pytest.fail(f"Unexpected request: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(unexpected)) as client, pytest.raises(ValueError):
        evidence.collect(client, lab_url=target, zap_url=evidence.ZAP_ORIGIN)


def test_redirect_is_never_followed():
    seen = []

    def respond(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://example.invalid/"})

    with (
        httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=True) as client,
        pytest.raises(evidence.EvidenceError, match="302"),
    ):
        evidence.collect(client, lab_url=evidence.LAB_ORIGIN, zap_url=evidence.ZAP_ORIGIN,
                         api_key="fixture-key")
    assert seen == [evidence.ZAP_ORIGIN + "/JSON/core/view/version/"]


def test_no_key_and_no_target_homepage():
    def respond(request):
        assert request.url.port == 8090
        assert request.url.path == "/JSON/core/view/version/"
        assert "X-ZAP-API-Key" not in request.headers
        assert not request.url.query
        return httpx.Response(200, json={"version": "fixture-version"})

    with httpx.Client(transport=httpx.MockTransport(respond), params={"apikey": "stale"},
                      headers={"X-ZAP-API-Key": "stale"}) as client:
        assert evidence.version(client, zap_url=evidence.ZAP_ORIGIN) == "fixture-version"
        with pytest.raises(ValueError, match="cannot request the target homepage"):
            evidence.collect(client, lab_url=evidence.LAB_ORIGIN, zap_url=evidence.ZAP_ORIGIN,
                             verify_lab_homepage=True)


def test_malformed_key_fails_before_network():
    with (
        httpx.Client(transport=httpx.MockTransport(lambda _: pytest.fail("unexpected request"))) as client,
        pytest.raises(evidence.EvidenceError, match="printable ASCII") as err,
    ):
        evidence.version(client, zap_url=evidence.ZAP_ORIGIN, api_key="invalid-key\n")
    assert "invalid-key" not in str(err.value)


@pytest.mark.parametrize(("failure", "message", "paths"), [
    ("unavailable", "ConnectError", ["version"]),
    ("denied", "HTTP 403", ["version"]),
    ("invalid-json", "invalid JSON", ["version", "urls", "alerts"]),
    ("unexpected-schema", "unexpected response", ["version", "urls", "alerts"]),
    ("malformed-page", "malformed alert page", ["version", "urls", "alerts"]),
    ("read-timeout", "Timed out reading", ["version", "urls", "alerts"]),
])
def test_failed_zap_read_leaves_published_snapshot_untouched(
    monkeypatch, tmp_path, capsys, failure, message, paths,
):
    path = tmp_path / "published.json"
    original = b'{"status":"imported","version":"previous"}\r\n'
    path.write_bytes(original)
    requested = []
    key = "test-header-secret"

    def respond(request):
        name = request.url.path.rstrip("/").rsplit("/", 1)[-1]
        requested.append(name)
        assert request.method == "GET"
        assert request.url.port == 8090
        assert request.headers["X-ZAP-API-Key"] == key
        assert key not in str(request.url)
        assert request.extensions["timeout"]["read"] == 5
        if failure == "unavailable":
            raise httpx.ConnectError(key, request=request)
        if failure == "denied":
            return httpx.Response(403, json={"code": "bad_api_key", "message": key})
        if name != "alerts":
            return httpx.Response(200, json={name: {"version": "fixture", "urls": []}[name]})
        if failure == "invalid-json":
            return httpx.Response(200, content=(key + "<not JSON>").encode())
        if failure == "unexpected-schema":
            return httpx.Response(200, json={"alerts": key})
        if failure == "malformed-page":
            return httpx.Response(200, json={"alerts": [key]})
        raise httpx.ReadTimeout(key, request=request)

    client = httpx.Client(transport=httpx.MockTransport(respond))
    save = evidence.save_report
    monkeypatch.setattr(evidence.httpx, "Client", lambda **_: client)
    monkeypatch.setattr(evidence, "save_report", lambda report: save(report, path))
    monkeypatch.setenv("WEBSEC_ZAP_API_KEY", key)
    monkeypatch.setenv("WEBSEC_ZAP_API_URL", evidence.ZAP_ORIGIN)
    monkeypatch.setenv("WEBSEC_ZAP_LAB_URL", evidence.LAB_ORIGIN)
    monkeypatch.setattr("sys.argv", ["evidence"])
    with pytest.raises(SystemExit) as exc:
        evidence.main()
    errors = capsys.readouterr().err
    assert exc.value.code == 1 and message in errors and key not in errors
    assert requested == paths
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]


def test_v12_zap_reference_and_published_job_survive_failed_refresh(monkeypatch, tmp_path, capsys):
    from src.pilot import passive_cli

    lab_url = evidence.LAB_ORIGIN + "/"
    key = "test-header-secret"
    fail = False

    def respond(request):
        assert request.method == "GET" and request.url.port == 8090
        assert request.headers["X-ZAP-API-Key"] == key
        assert not request.url.params.get("apikey")
        name = request.url.path.rstrip("/").rsplit("/", 1)[-1]
        if name == "alerts" and fail:
            return httpx.Response(200, content=b"broken JSON")
        return httpx.Response(200, json={name: {
            "version": "fixture-version", "urls": [lab_url], "recordsToScan": "0",
            "alerts": [
                {"url": lab_url, "method": "GET", "alert": "Observed header", "sourceid": "3"},
                {"url": lab_url, "method": "GET", "alert": "Manual history", "sourceid": "2"},
            ],
        }[name]})

    real_client = httpx.Client
    monkeypatch.setattr(evidence.httpx, "Client",
                        lambda **opts: real_client(transport=httpx.MockTransport(respond), **opts))
    monkeypatch.setenv("WEBSEC_ZAP_API_KEY", key)
    monkeypatch.setenv("WEBSEC_ZAP_API_URL", evidence.ZAP_ORIGIN)
    monkeypatch.setenv("WEBSEC_ZAP_LAB_URL", evidence.LAB_ORIGIN)
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "jobs.sqlite3"))
    passive_cli.main(["submit", "--zap"])
    job = json.loads(capsys.readouterr().out)
    passive_cli.main(["worker", "--once"])
    queue = passive_cli.store()
    published = queue.get(job["job_id"])
    result = published["result"]
    (alert,) = result["alerts"]
    assert alert["classification"] == "passive"
    (ref,) = alert["evidence_refs"]
    assert ref["kind"] == "zap" and ref["collection"] == "alerts" and ref["index"] == 0
    assert ref["input_sha256"] in {item["sha256"] for item in result["inputs"] if item["kind"] == "zap"}
    assert key not in json.dumps(result)

    fail = True
    with pytest.raises(SystemExit) as exc:
        passive_cli.main(["submit", "--zap"])
    assert exc.value.code == 1
    diagnostic = capsys.readouterr().err
    assert "invalid JSON" in diagnostic and key not in diagnostic
    assert queue.get(job["job_id"]) == published
    assert len(queue.list()) == 1


@pytest.mark.parametrize(
    ("queue_counts", "timeout", "error"),
    [
        ([3, 1, 0, 0], 5, None),
        ([3, 2], 2, "Timed out"),
        ([0, 1], 5, "no longer empty"),
    ],
)
def test_existing_passive_queue_wait(monkeypatch, queue_counts, timeout, error):
    seen = []
    counts = iter(queue_counts)
    clock = [0.0]
    monkeypatch.setattr(evidence, "monotonic", lambda: clock[0])

    def advance(seconds):
        clock[0] += seconds

    monkeypatch.setattr(evidence, "sleep", advance)
    queue_url = "/JSON/pscan/view/recordsToScan/"
    snapshot_urls = ["/JSON/core/view/urls/", "/JSON/alert/view/alerts/"]

    def respond(request):
        assert request.method == "GET"
        path = request.url.path
        seen.append(path)
        if path == queue_url:
            assert request.url.port == 8090
            return httpx.Response(200, json={"recordsToScan": next(counts)})
        if path == "/JSON/core/view/version/":
            return httpx.Response(200, json={"version": "fixture-version"})
        return httpx.Response(200, json={
            snapshot_urls[0]: {"urls": []},
            snapshot_urls[1]: {"alerts": []},
        }[path])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        def capture():
            return evidence.collect(client, lab_url=evidence.LAB_ORIGIN, zap_url=evidence.ZAP_ORIGIN,
                                    wait_passive_seconds=timeout)

        if error:
            with pytest.raises(evidence.EvidenceError, match=error):
                capture()
        else:
            report = capture()
            assert report["passive_wait"] == {"polls": 3, "elapsed_seconds": 2.0, "timeout_seconds": 5}
            assert report["passive_queue_remaining"] == 0

    assert seen[0] == "/JSON/core/view/version/"
    assert seen.count(queue_url) == len(queue_counts)
    assert (snapshot_urls[1] in seen) == (error != "Timed out")
    if not error:
        assert seen[1:] == [queue_url] * 3 + snapshot_urls + [queue_url]


def test_cancelled_import_does_not_replace_saved_snapshot(monkeypatch, tmp_path, capsys):
    path = tmp_path / "snapshot.json"
    original = {"status": "imported", "version": "previous"}
    evidence.save_report(original, path)
    save = evidence.save_report

    def interrupt(*_args, **kwargs):
        assert kwargs["wait_passive_seconds"] == 5
        raise KeyboardInterrupt

    monkeypatch.setattr(evidence, "collect", interrupt)
    monkeypatch.setattr(evidence, "save_report", lambda report: save(report, path))
    monkeypatch.setattr("sys.argv", ["evidence", "--wait-passive-seconds", "5"])
    with pytest.raises(SystemExit) as exc:
        evidence.main()
    assert exc.value.code == 130
    assert "no scan was stopped" in capsys.readouterr().err
    assert evidence.read_report(path) == original


def test_dashboard_reads_only_saved_snapshot(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from src.web.app import create_app
    from tests.conftest_auth import TOKEN_MAP_JSON, auth_header

    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    path = tmp_path / "snapshot.json"
    read = evidence.read_report
    monkeypatch.setattr(evidence, "read_report", lambda: read(path))
    client = TestClient(create_app())
    assert client.get("/api/pilot/zap").status_code == 401
    assert client.get("/api/pilot/zap", headers=auth_header()).json() == {"status": "not_imported"}
    assert client.get("/api/pilot/zap?download=true", headers=auth_header()).status_code == 404
    evidence.save_report({"status": "imported", "alerts": []}, path)
    response = client.get("/api/pilot/zap?download=true", headers=auth_header())
    assert response.status_code == 200
    assert "attachment" in response.headers["Content-Disposition"]
    assert response.json() == {"status": "imported", "alerts": []}
    legacy = client.get("/api/pilot/zap?fmt=md", headers=auth_header())
    assert legacy.status_code == 200
    assert "Wait for existing passive queue" not in legacy.text

    evidence.save_report({
        "status": "imported",
        "passive_wait": {"polls": 3, "elapsed_seconds": 2.0, "timeout_seconds": 5},
        "alerts": [{"url": evidence.LAB_ORIGIN + "/", "evidence": "<script>fixture</script>",
                    "messageId": "17"}],
    }, path)
    for fmt in ("html", "md"):
        response = client.get(f"/api/pilot/zap?fmt={fmt}", headers=auth_header())
        assert response.status_code == 200
        assert response.headers["Content-Disposition"].endswith(f'.{fmt}"')
        assert "Needs validation" in response.text
        assert "ZAP message ID: 17" in response.text
        assert "No model inference" in response.text
        assert "No manual validation" in response.text
        assert "Tested endpoint count: Not established" in response.text
        assert "Wait for existing passive queue: 2.0 seconds, 3 checks." in response.text
        if fmt == "html":
            assert "&lt;script&gt;fixture&lt;/script&gt;" in response.text
            assert "<script>" not in response.text
        else:
            assert "\n    Evidence: <script>fixture</script>" in response.text
