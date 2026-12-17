"""Verify real read-only ZAP views; optionally seed an isolated daemon from a synthetic HAR."""

import argparse
import base64
import json
import os
import secrets
import subprocess
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

import httpx

from src.pilot.zap import evidence
from tests.zap_reviewed_session_acceptance import summarize

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "zap" / "offline-headers.har"
CONTAINER_HAR = "/tmp/websec-zap-offline.har"
COLLECTOR_VIEWS = {
    "/JSON/core/view/version/", "/JSON/core/view/urls/", "/JSON/alert/view/alerts/",
    "/JSON/pscan/view/recordsToScan/",
}
FETCH = """
import base64, http.client, json, os, sys, urllib.error, urllib.request
headers = {'X-ZAP-API-Key': os.environ['WEBSEC_TEST_ZAP_KEY']} if sys.argv[2] == 'yes' else {}
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
try:
    response = opener.open(urllib.request.Request(sys.argv[1], headers=headers), timeout=3)
except urllib.error.HTTPError as error:
    response = error
except http.client.RemoteDisconnected:
    print(json.dumps({'disconnected': True}))
    raise SystemExit(0)
except urllib.error.URLError as error:
    print(json.dumps({'unreachable': type(error.reason).__name__}))
    raise SystemExit(0)
with response:
    body = response.read(4 * 1024 * 1024 + 1)
    print(json.dumps({'status': response.code, 'body': base64.b64encode(body).decode('ascii')}))
"""


def verify_offline_snapshot(report, messages, raw_alerts, began, ended):
    entries = json.loads(FIXTURE.read_bytes())["log"]["entries"]
    expected_messages = {}
    for entry in entries:
        timestamp = str(int(datetime.fromisoformat(entry["startedDateTime"]).timestamp() * 1000))
        expected_messages[timestamp] = entry
    # ZAP also creates sites-tree placeholders, which have type 0 and no real response.
    recorded = [message for message in messages if message["type"] != "0"]
    assert Counter(message["timestamp"] for message in recorded) == Counter(expected_messages.keys())
    messages_by_id = {message["id"]: message for message in recorded}
    for message in recorded:
        entry = expected_messages[message["timestamp"]]
        assert message["requestHeader"].splitlines()[0] == f"GET {entry['request']['url']} HTTP/1.1"
        status, *headers = message["responseHeader"].strip().splitlines()
        assert status == "HTTP/1.1 200 OK"
        assert set(headers) == {f"{header['name']}: {header['value']}" for header in entry["response"]["headers"]}
        assert message["responseBody"] == entry["response"]["content"]["text"]

    url = evidence.LAB_ORIGIN + "/offline/guide.html"
    assert report["discovered_urls"] == [evidence.LAB_ORIGIN + "/offline", url]
    assert report["target_verification"] == "exact_origin_filter_only"
    assert report["passive_queue_remaining"] == 0 and not report["truncated"]
    imported = datetime.fromisoformat(report["imported_at"])
    assert imported.utcoffset() == timezone.utc.utcoffset(imported) and began <= imported <= ended

    expected_alerts = {
        "10020-1": ("Medium", ""),  # Missing Anti-clickjacking Header
        "10038-1": ("Medium", ""),  # Content Security Policy Header Not Set
        "10036-2": ("Low", "ExampleDocs/1.0"),  # Server version disclosed
        "10021": ("Low", ""),  # X-Content-Type-Options Header Missing
    }
    # The duplicate in-scope response is a distinct message, but ZAP returns
    # each rule once for that URL. The other origin independently raised alerts.
    fixture_urls = {entry["request"]["url"] for entry in entries}
    assert Counter((alert["url"], alert["alertRef"]) for alert in raw_alerts) == Counter(
        (fixture_url, ref) for fixture_url in fixture_urls for ref in expected_alerts
    )
    alerts = report["alerts"]
    assert len(alerts) == len(expected_alerts)
    assert {alert["alertRef"]: (alert["risk"], alert["evidence"]) for alert in alerts} == expected_alerts
    for index, alert in enumerate(alerts):
        assert alert["sourceid"] == "3" and alert["method"] == "GET" and alert["url"] == url
        assert alert["validation_status"] == "needs_validation" and alert["evidence_ref"] == f"#/alerts/{index}"
        message = messages_by_id[alert["messageId"]]
        assert expected_messages[message["timestamp"]]["request"]["url"] == url

    return {
        "recorded_message_times": [expected_messages[ts]["startedDateTime"] for ts in sorted(expected_messages)],
        "snapshot_imported_at": report["imported_at"],
        "in_scope_urls": report["discovered_urls"],
        "in_scope_alerts": [
            {field: alert[field] for field in ("alertRef", "alert", "risk", "evidence", "messageId", "evidence_ref")}
            for alert in alerts
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline-har", action="store_true", help="Import only the checked-in synthetic capture.")
    args = parser.parse_args()
    label = "websec-zap-acceptance-" + uuid.uuid4().hex[:12]
    key = secrets.token_hex(24)
    env = {**os.environ, "WEBSEC_TEST_ZAP_KEY": key}
    image = os.environ.get("WEBSEC_TEST_ZAP_IMAGE", IMAGE)
    relay_image = os.environ.get("WEBSEC_TEST_ZAP_RELAY_IMAGE")

    def docker(*args, check=True):
        result = subprocess.run(["docker", *args], env=env, text=True, capture_output=True, timeout=20)
        if check and result.returncode:
            stderr = result.stderr.replace(key, "[redacted]").strip()
            raise RuntimeError(f"docker {args[0]} failed ({result.returncode}): {stderr}")
        return result.stdout.strip()

    try:
        fixture_mount = (
            "--mount", f"type=bind,source={FIXTURE},target={CONTAINER_HAR},readonly",
        ) if args.offline_har else ()
        docker("run", "--pull", "never", "--detach", "--name", label, "--init", "--network", "none",
               *fixture_mount, "--env", "WEBSEC_TEST_ZAP_KEY", "--entrypoint", "/bin/sh", image, "-c",
               'exec /zap/zap.sh -daemon -host 127.0.0.1 -port 8090 '
               '-config "api.key=$WEBSEC_TEST_ZAP_KEY" -config api.nokeyforviews=false '
               '-config autoupdate.checkOnStart=false')
        if docker("inspect", "--format", "{{.HostConfig.NetworkMode}}", label) != "none" or docker("port", label):
            raise RuntimeError("The disposable ZAP daemon must have network mode none and no published ports.")

        used = []
        # If the ZAP image lacks Python, use a local relay image in the same
        # network-disabled namespace. Neither image is pulled by the harness.
        command = (
            ("run", "--pull", "never", "--rm", "--network", f"container:{label}",
             "--env", "WEBSEC_TEST_ZAP_KEY", "--entrypoint", "python3", relay_image)
            if relay_image else ("exec", label, "python3")
        )

        def fetch(url, *, authenticated):
            return json.loads(docker(*command, "-c", FETCH, str(url), "yes" if authenticated else "no"))

        def relay(request):
            if (request.method != "GET" or request.url.scheme != "http"
                    or request.url.host != "127.0.0.1" or request.url.port != 8090
                    or request.url.path not in COLLECTOR_VIEWS or "apikey" in request.url.params):
                raise AssertionError("Only read-only requests to the isolated ZAP API are allowed.")
            used.append(request.url.path)
            authenticated = request.headers.get("X-ZAP-API-Key") == key
            received = fetch(request.url, authenticated=authenticated)
            if received.get("disconnected"):
                raise httpx.RemoteProtocolError("The ZAP daemon closed the connection.", request=request)
            if "unreachable" in received:
                raise httpx.ConnectError("The isolated ZAP daemon has not started yet.", request=request)
            return httpx.Response(received["status"], content=base64.b64decode(received["body"]))

        def test_api(path):
            received = fetch(evidence.ZAP_ORIGIN + path, authenticated=True)
            if "body" not in received:
                raise AssertionError(f"ZAP did not answer the acceptance-only request to {path}: {received}")
            payload = json.loads(base64.b64decode(received["body"]))
            if received["status"] != 200:
                raise AssertionError(f"ZAP returned HTTP {received['status']} for {path}: {payload}")
            return payload

        def snapshot(client):
            return evidence.collect(
                client, lab_url=evidence.LAB_ORIGIN, zap_url=evidence.ZAP_ORIGIN, api_key=key,
                verify_lab_homepage=False, wait_passive_seconds=30,
            )

        details = {}
        with httpx.Client(transport=httpx.MockTransport(relay), trust_env=False) as client:
            deadline = time.monotonic() + 90
            while True:
                try:
                    release = evidence.version(client, zap_url=evidence.ZAP_ORIGIN, api_key=key)
                    break
                except evidence.EvidenceError as error:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("The isolated ZAP API did not become ready.") from error
                    time.sleep(0.5)
            try:
                evidence.version(client, zap_url=evidence.ZAP_ORIGIN)
            except evidence.EvidenceError:
                pass
            else:
                raise AssertionError("ZAP accepted a view without the configured key.")
            report = snapshot(client)
            assert report["passive_queue_remaining"] == 0
            assert not report["discovered_urls"] and not report["alerts"], "Fresh daemon was not empty."
            if args.offline_har:
                assert release == "2.17.1", f"Expected ZAP 2.17.1 for HAR acceptance, got {release}."
                # This is outside the collector relay. The add-on imports the stored
                # responses only; it is never allowed to send the recorded requests.
                query = urlencode({"filePath": CONTAINER_HAR, "sendRequests": "false"})
                began = datetime.now(timezone.utc)
                result = test_api("/JSON/exim/action/importHar/?" + query)
                assert result == {"Result": "OK"}, result
                report = snapshot(client)
                ended = datetime.now(timezone.utc)
                details = verify_offline_snapshot(
                    report, test_api("/JSON/core/view/messages/")["messages"],
                    test_api("/JSON/alert/view/alerts/")["alerts"], began, ended,
                )
                first = summarize(report)
                second = summarize(snapshot(client))
                assert first["snapshot_sha256"] == second["snapshot_sha256"]
                details["fixture_snapshot_stable"] = True
        assert set(used) == COLLECTOR_VIEWS
        print(json.dumps({"zap_version": release, "unauthenticated_view_rejected": True,
                          "queue_pending": report["passive_queue_remaining"],
                          "discovered_urls": len(report["discovered_urls"]), "alerts": len(report["alerts"]),
                          "evidence": "synthetic offline HAR" if args.offline_har else "fresh isolated daemon",
                          "views": sorted(set(used)), **details}))
    finally:
        docker("rm", "-f", label, check=False)


if __name__ == "__main__":
    main()
