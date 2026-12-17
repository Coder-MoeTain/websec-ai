import hashlib
import json

import pytest

from src.pilot import traffic_evidence
from src.pilot.traffic_evidence import ingest


def _raw(payload):
    return json.dumps(payload, ensure_ascii=True).encode("utf-8")


def _ingest(payload, kind):
    return ingest(_raw(payload), kind)


def test_har_keeps_only_safe_request_and_response_metadata():
    payload = {"log": {"version": "1.2", "entries": [{
        "startedDateTime": "2026-03-15T12:15:00.123+01:00",
        "request": {
            "method": "POST",
            "url": "https://user-private:pass-private@Example.invalid:8443/catalog/items?token=query-private#fragment-private",
            "queryString": [{"name": "token", "value": "query-private"}],
            "headers": [
                {"name": "Authorization", "value": "Bearer authorization-private"},
                {"name": "Cookie", "value": "session=cookie-private"},
                {"name": "X-Private-Name", "value": "header-private"},
                {"name": "Content-Type", "value": "Application/JSON; boundary=parameter-private"},
            ],
            "cookies": [{"name": "request-cookie-name-private", "value": "cookie-private"}],
            "postData": {"text": "request-body-private", "mimeType": "application/json"},
        },
        "response": {
            "status": 201,
            "headers": [
                {"name": "Set-Cookie", "value": "session=response-cookie-private"},
                {"name": "Location", "value": "location-private"},
            ],
            "cookies": [{"name": "response-cookie-name-private", "value": "response-cookie-private",
                         "secure": True, "httpOnly": True}],
            "content": {"mimeType": "text/html; charset=utf-8", "text": "response-body-private"},
        },
    }]}}
    raw = _raw(payload)
    result = ingest(raw, "har")
    assert result["schema_version"] == 1
    assert result["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["alerts"] == result["warnings"] == []
    entry, = result["traffic"]
    assert entry["url"] == "https://example.invalid:8443/catalog/items"
    assert entry["method"] == "POST"
    assert entry["status"] == 201
    assert entry["timestamp"] == "2026-03-15T11:15:00.123000Z"
    assert entry["source"] == {"kind": "har", "collection": "log.entries", "index": 0}
    assert entry["request"] == {
        "header_names": ["authorization", "content-type", "cookie"],
        "content_type": "application/json", "cookies": {"count": 1},
    }
    assert entry["response"] == {
        "header_names": ["location", "set-cookie"], "content_type": "text/html",
        "cookies": {"count": 1, "secure": 1, "http_only": 1},
    }
    assert "private" not in json.dumps(result).lower()


def test_zap_core_messages_and_urls_do_not_conflate_discovery_with_traffic():
    result = _ingest({"messages": [{
        "id": "42",
        "timestamp": "1773572400000",
        "requestHeader": (
            "GET https://example.invalid:8443/catalog?token=private HTTP/1.1\r\n"
            "Host: example.invalid:8443\r\nCookie: a=private; b=private\r\n"
            "Authorization: Basic private\r\n\r\nX-Private: not-a-header-private"
        ),
        "responseHeader": (
            "HTTP/1.1 200 private-reason\r\nSet-Cookie: a=private; HttpOnly\r\n"
            "Set-Cookie: b=private; Secure; Path=/private\r\nContent-Type: text/html; x=private\r\n\r\n"
            "Content-Type: application/json"
        ),
        "requestBody": "request-body-private",
        "responseBody": "response-body-private",
    }], "urls": ["https://example.invalid:8443/catalog?token=private", "https://example.invalid:8443/catalog"]}, "zap")
    message, discovery = result["traffic"]
    assert result["warnings"] == []
    assert message["url"] == discovery["url"] == "https://example.invalid:8443/catalog"
    assert message["observation"] == "http_message"
    assert message["method"] == "GET"
    assert message["status"] == 200
    assert message["timestamp"] == "2026-03-15T11:00:00Z"
    assert message["request"]["cookies"] == {"count": 2}
    assert message["response"]["cookies"] == {"count": 2, "secure": 1, "http_only": 1}
    assert message["response"]["content_type"] == "text/html"
    assert discovery["observation"] == "discovered_url"
    assert discovery["method"] is discovery["status"] is None
    assert "private" not in json.dumps(result).lower()


def test_zap_origin_form_requires_recorded_scheme_and_consistent_authority():
    five = [
        {"requestHeader": "GET /ok?a=b HTTP/1.1\nHost: example.invalid:8443\n\n"},
        {"requestHeader": "GET /path-from-line HTTP/1.1\nHost: other.invalid\n\n"},
        {"requestHeader": "GET /duplicate-host HTTP/1.1\nHost: example.invalid:8443\nHost: other.invalid\n\n"},
        {"requestHeader": "GET /explicit-scheme HTTP/1.1\nHost: other.invalid\n\n", "scheme": "http"},
        {"requestHeader": "GET /missing-host HTTP/1.1\n\n", "url": "https://example.invalid:8443/other"},
    ]
    result = _ingest({"origin": "https://example.invalid:8443", "messages": five}, "zap")
    assert [row["url"] for row in result["traffic"]] == [
        "https://example.invalid:8443/ok", "https://example.invalid:8443/missing-host",
    ]
    assert result["warnings"] == [f"messages[{index}]: invalid record" for index in (1, 2, 3)]
    assert _ingest({"messages": [five[0]]}, "zap")["traffic"] == []
    assert _ingest({"messages": [five[3]]}, "zap")["traffic"][0]["url"] == "http://other.invalid/explicit-scheme"


def test_saved_zap_snapshot_keeps_passive_provenance_separate():
    common = {
        "url": "https://lab.invalid/page?private=private",
        "method": "get", "alert": "Missing response header", "risk": "Low",
        "confidence": "Medium", "alertRef": "10020-1",
        "evidence": "evidence-private", "attack": "attack-private",
        "description": "description-private", "solution": "solution-private",
        "param": "param-private", "messageId": "message-private", "id": "id-private",
    }
    snapshot = {
        "status": "imported", "source": "OWASP ZAP", "discovered_urls": ["https://lab.invalid/page"],
        "passive_queue_remaining": 0,
        "alerts": [
            {**common, "source": "passive"}, {**common, "source": "passive"},  # Same alert.
            {**common, "sourceid": "2"},  # Numeric source is not inferred.
            {**common, "title": "Another alert", "sourceid": True, "classification": "passive"},
            {**common, "title": "Unattributed alert"},
            {**common, "title": "Conflicting metadata", "source": "passive", "sourceid": 1},
            {**common, "title": "Alert with copied evidence-private", "alertRef": "", "pluginId": 10020},
        ],
    }
    result = _ingest(snapshot, "zap")
    assert result["warnings"] == []
    assert len(result["traffic"]) == 1
    assert [(a["classification"], a["source"]["index"]) for a in result["alerts"]] == [
        ("passive", 0), ("unknown", 2), ("unknown", 3), ("unknown", 4), ("unknown", 5), ("unknown", 6),
    ]
    passive = result["alerts"][0]
    assert passive["url"] == "https://lab.invalid/page"
    assert passive["method"] == "GET"
    assert passive["title"] == "Missing response header"
    assert (passive["severity"], passive["confidence"], passive["rule_id"]) == ("low", "medium", "10020-1")
    assert result["alerts"][-1]["title"] == "Untitled alert"
    assert result["alerts"][-1]["rule_id"] == "10020"
    assert "private" not in json.dumps(result).lower()
    assert _ingest({"alerts": [snapshot["alerts"][0]]}, "http")["alerts"][0]["classification"] == "unknown"


def test_assessment_imports_inline_only_and_tracks_first_occurrence():
    first = {"method": "GET", "url": "https://[2001:db8::1]:9443/catalog?one=1", "status": 200}
    duplicate = {**first, "url": "https://[2001:db8::1]:9443/catalog?one=2#removed"}
    different = {**first, "status": "204"}
    payload = {
        "schema_version": 1, "traffic": [first, 7, duplicate],
        "alerts": [{"url": first["url"], "title": "Recorded alert", "sourceid": 2}],
        "artifacts": [
            {"kind": "http", "data": [duplicate, different]},
            {"kind": "zap", "data": {"urls": [first["url"]]}},
            {"kind": "zap", "path": "never-open-this-file.json"},
            {"kind": "assessment", "data": {"traffic": [first]}},
        ],
    }
    result = _ingest(payload, "assessment")
    assert result == _ingest(payload, "assessment")
    assert len(result["traffic"]) == 3
    assert len({row["id"] for row in result["traffic"]}) == 3
    assert all(row["url"] == "https://[2001:db8::1]:9443/catalog" for row in result["traffic"])
    direct, embedded, discovered = result["traffic"]
    assert direct["source"] == {"kind": "assessment", "collection": "traffic", "index": 0}
    assert direct["id"] == _ingest([duplicate], "http")["traffic"][0]["id"]
    assert embedded["status"] == 204
    assert embedded["source"] == {"kind": "http", "collection": "artifacts[0].data", "index": 1}
    assert discovered["source"] == {"kind": "zap", "collection": "artifacts[1].data.urls", "index": 0}
    assert result["alerts"][0]["classification"] == "unknown"
    assert result["warnings"] == [
        "traffic[1]: invalid record",
        "artifacts[2]: expected inline HAR, ZAP, or HTTP data",
        "artifacts[3]: expected inline HAR, ZAP, or HTTP data",
    ]


@pytest.mark.parametrize("raw", [
    b"<session>raw-private</session>",
    b"PK\x03\x04session-private",
    b"\xff",
    b'{"records": [], "records": []}',
    b'{"ignored": NaN, "records": []}',
    b'{"ignored": 1e999, "records": []}',
    b"[" * 40 + b"]" * 40,
    b"[" * 2_000 + b"]" * 2_000,
], ids=["xml", "archive", "invalid-utf8", "duplicate-keys", "nan", "infinity", "deep", "extremely-deep"])
def test_invalid_or_unbounded_json_yields_safe_warning(raw):
    result = ingest(raw, "http")
    assert result["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["traffic"] == result["alerts"] == []
    assert result["warnings"]
    assert "private" not in json.dumps(result)


def test_invalid_records_are_skipped_and_optional_values_are_bounded():
    result = _ingest({"records": [
        {"url": "file://secret.invalid/a", "method": "GET"},
        {"url": "https://example.invalid:99999/", "method": "GET"},
        {"url": "https://example.invalid/has\ud800surrogate", "method": "GET"},
        {"url": "https://example.invalid/" + "a" * 4096, "method": "GET"},
        {"url": "https://example.invalid/", "method": True},
        {"url": "https://example.invalid/", "method": "HEAD", "status": True, "timestamp": "any-private",
         "response_headers": {"Content-Type": "application/private", "X-Private": "private"}},
    ]}, "http")
    entry, = result["traffic"]
    assert entry["source"]["index"] == 5
    assert entry["status"] is entry["timestamp"] is None
    assert entry["response"]["content_type"] is None
    assert entry["response"]["header_names"] == ["content-type"]
    assert result["warnings"] == [f"records[{index}]: invalid record" for index in range(5)]
    assert "private" not in json.dumps(result)


def test_input_byte_node_and_record_limits(monkeypatch):
    raw = b"{} " * 5
    with monkeypatch.context() as limits:
        limits.setattr(traffic_evidence, "MAX_INPUT_BYTES", 10)
        assert ingest(raw, "zap")["warnings"] == ["input byte limit exceeded"]
    with monkeypatch.context() as limits:
        limits.setattr(traffic_evidence, "MAX_JSON_NODES", 3)
        assert _ingest([1, 2, 3], "http")["warnings"] == ["JSON structural limit exceeded"]
    with monkeypatch.context() as limits:
        limits.setattr(traffic_evidence, "MAX_RECORDS", 2)
        result = _ingest({"urls": [False, "https://example.invalid/"], "alerts": [{}]}, "zap")
        assert len(result["traffic"]) == 1
        assert result["alerts"] == []
        assert result["warnings"] == ["urls[0]: invalid record", "alerts: record limit exceeded"]
    assert ingest(b"{}", "private")["warnings"] == ["unsupported input kind"]


def test_header_metadata_is_bounded_and_folded_field_values_arent_guessed(monkeypatch):
    monkeypatch.setattr(traffic_evidence, "MAX_HEADERS", 2)
    result = _ingest({"origin": "http://example.invalid", "messages": [
        {
            "requestHeader": "GET http://example.invalid/ HTTP/1.1\r\n\r\n",
            "responseHeader": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n folded\r\n\r\n",
        },
        {
            "requestHeader": (
                "GET /not-attributed HTTP/1.1\r\nHost: example.invalid\r\n"
                "Server: private\r\nHost: other.invalid\r\n\r\n"
            ),
        },
    ]}, "zap")
    response = result["traffic"][0]["response"]
    assert response["content_type"] is None
    assert response["header_names"] == ["content-type"]
    assert result["warnings"] == ["messages[1]: invalid record"]
    assert "private" not in json.dumps(result)
