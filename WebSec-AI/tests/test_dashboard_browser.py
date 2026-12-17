"""Opt-in browser E2E: real FastAPI on loopback, Chrome, and isolated SQLite."""

import json
import os
from pathlib import Path
import re
import socket
from threading import Event, Thread
import time

import pytest
import uvicorn

from src.pilot.passive import correlate
from src.pilot.passive_jobs import Store
from src.web import jobs
from src.web.app import create_app
from tests.conftest_auth import ADMIN_TOKEN, ANALYST_TOKEN, TOKEN_MAP_JSON, VIEWER_TOKEN

if not os.environ.get("WEBSEC_DASHBOARD_BROWSER"):
    pytest.skip("Set WEBSEC_DASHBOARD_BROWSER=1 to run the optional Chromium suite.", allow_module_level=True)

from playwright.sync_api import expect, sync_playwright


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    database = tmp_path / "dashboard.sqlite3"
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(database))
    monkeypatch.setenv("WEBSEC_ENV", "development")
    monkeypatch.setenv("WEBSEC_COOKIE_SECURE", "0")
    monkeypatch.setenv("WEBSEC_CODEBERT_V22_RESEARCH", "1")
    for key in ("TRAIN_STATE", "TRAIN_LOG", "EVAL_STATE", "EVAL_LOG"):
        monkeypatch.setattr(jobs, key, tmp_path / getattr(jobs, key).name)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(create_app(), log_level="warning", access_log=False))
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(150):
                if server.started:
                    break
                assert thread.is_alive()
                time.sleep(.02)
            assert server.started
            yield f"http://127.0.0.1:{sock.getsockname()[1]}", Store(database)
        finally:
            server.should_exit = True
            thread.join(10)


@pytest.fixture
def browser():
    with sync_playwright() as pw:
        channel = os.environ.get("WEBSEC_DASHBOARD_CHANNEL")
        instance = pw.chromium.launch(channel=channel) if channel else pw.chromium.launch()
        yield instance
        instance.close()


def screenshot(page, name):
    if folder := os.environ.get("WEBSEC_DASHBOARD_SCREENSHOTS"):
        root = Path(folder)
        root.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=root / f"{name}.png", full_page=True, animations="disabled")


def sign_in(browser, url, token, *, viewport=None, wrong_token=False):
    page = browser.new_page(viewport=viewport or {"width": 1440, "height": 1000}, accept_downloads=True)
    page.goto(url)
    field = page.locator("#auth-token")
    if wrong_token:
        field.fill("wrong-test-credential")
        with page.expect_response("**/api/auth/session") as response:
            page.get_by_role("button", name="Sign in").click()
        assert response.value.status == 401
        expect(page.locator("#auth-error")).to_be_visible()
    field.fill(token)
    with page.expect_response("**/api/auth/session") as response:
        page.get_by_role("button", name="Sign in").click()
    assert response.value.ok
    expect(page.locator("#auth-gate")).to_be_hidden()
    expect(page.get_by_role("heading", name="Security overview")).to_be_visible()
    return page


def nav(page, key):
    page.locator(f'#primary-nav [data-view="{key}"]').click()
    expect(page.locator(f"#view-{key}")).to_be_visible()


def upload(page, file, *, status=202):
    page.locator("#assessment-file").set_input_files(file)
    with page.expect_response(lambda response: response.request.method == "POST"
                              and "/api/passive/jobs/" in response.url) as reply:
        page.get_by_role("button", name="Queue import").click()
    response = reply.value
    assert response.status == status
    return response


def test_dashboard_evidence_lifecycle_and_downloads(browser, workspace):
    url, queue = workspace
    page = sign_in(browser, url, ADMIN_TOKEN, wrong_token=True)
    errors = []
    outside = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: outside.append(request.url) if request.url.startswith("https://offline-fixture.test") else None)
    expect(page.get_by_text("No assessments yet", exact=True)).to_be_visible()
    page.locator(".dash-header-button[data-dash-action=repository]").click()
    expect(page.locator("#assessment-repository")).to_be_focused()
    evidence = {"name": "captured.json", "mimeType": "application/json",
                "buffer": json.dumps({"alerts": [{"url": "https://offline-fixture.test/ping", "alert": "Captured note",
                                                  "method": "GET", "risk": "High", "confidence": "False Positive", "cweid": "79"}]}).encode()}
    page.locator("#assessment-kind").select_option("zap")
    page.locator("#assessment-repository").fill("team/audit")
    page.locator("#assessment-file").set_input_files(evidence)
    page.get_by_role("button", name="Queue import").click()
    expect(page.locator("#assessment-upload-status")).to_have_text("Provide a repository identifier and revision together.")
    assert queue.list() == []
    page.locator("#assessment-revision").fill("test-revision")
    upload(page, {**evidence, "buffer": b"not-json"}, status=422)
    expect(page.locator("#assessment-upload-status")).to_contain_text("not valid")
    assert queue.list() == []
    response = upload(page, evidence)
    assert response.request.headers["x-websec-assessment"] == "1"
    assert "repository=team%2Faudit" in response.url and "revision=test-revision" in response.url
    job = response.json()["job_id"]
    expect(page.get_by_role("heading", name="Assessment · queued")).to_be_visible()
    assert Store(queue.path).get(job)["status"] == "queued"

    release = Event()
    running = Event()

    def process(payload):
        running.set()
        assert release.wait(25), "test must release the worker"
        return correlate(payload)

    worker = Thread(target=queue.work_once, args=(process,), daemon=True)
    worker.start()
    try:
        assert running.wait(5)
        expect(page.get_by_role("heading", name="Assessment · running")).to_be_visible(timeout=9000)
    finally:
        release.set()
        worker.join(8)
    expect(page.get_by_role("heading", name="Assessment · succeeded")).to_be_visible(timeout=9000)
    assert queue.get(job)["result"]["source_binding"]["repository"] == "team/audit"
    page.get_by_role("button", name="Load audit log").click()
    expect(page.locator("#assessment-audit-output")).to_contain_text("succeeded")
    page.locator("[data-evidence-section=findings] > summary").click()
    page.locator("[data-evidence-section=findings] li summary").click()
    expect(page.locator("[data-evidence-section=findings] pre")).to_contain_text("Captured note")

    expect(page.locator("[data-dash-action=scan]").first).to_be_visible()
    page.locator(".dash-header-button[data-dash-action=scan]").click()
    expect(page.locator("#assessment-kind")).to_be_focused()
    page.locator("#assessment-kind").select_option("zap")
    cancelled = upload(page, evidence).json()["job_id"]
    assert cancelled != job
    with page.expect_response(f"**/api/passive/jobs/{cancelled}/cancel") as cancellation:
        page.get_by_role("button", name="Cancel assessment").click()
    assert cancellation.value.json()["status"] == queue.get(cancelled)["status"] == "cancelled"
    expect(page.get_by_role("heading", name="Assessment · cancelled")).to_be_visible()
    expect(page.get_by_role("button", name="Cancel assessment")).to_have_count(0)
    page.locator(f'[data-assessment="{job}"]').click()
    expect(page.get_by_role("heading", name="Assessment · succeeded")).to_be_visible()

    nav(page, "overview")
    expect(page.locator(".dash-summary").filter(has_text="Total scans").locator("strong")).to_have_text("2")
    expect(page.locator(".dash-summary").filter(has_text="False positives").locator("strong")).to_have_text("1")
    expect(page.locator(".dash-summary").filter(has_text="Potential vulnerabilities").locator("strong")).to_have_text("1")
    expect(page.locator(".dash-legend").get_by_text("Cross-Site Scripting")).to_be_visible()
    page.locator("#dash-protocol").select_option("independent")
    expect(page.get_by_text("Awaiting a fresh, reviewed repository holdout.")).to_be_visible()
    expect(page.get_by_text("5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22")).to_be_visible()
    screenshot(page, "dashboard")

    page.get_by_role("button", name="View issues").click()
    page.get_by_label("Severity", exact=True).select_option("Low")
    expect(page.get_by_text("No observations match the filters.")).to_be_visible()
    page.get_by_label("Severity", exact=True).select_option("High")
    page.get_by_label("Language", exact=True).select_option("Python")
    expect(page.get_by_text("No observations match the filters.")).to_be_visible()
    page.get_by_label("Language", exact=True).select_option("Unknown")
    page.get_by_label("Filter issues").fill("cwe-79")
    with page.expect_response(f"**/api/passive/jobs/{job}"):
        page.get_by_role("button", name="Captured note").click()
    expect(page.get_by_role("dialog").get_by_text("Risk rationale")).to_be_visible()
    expect(page.get_by_role("dialog").get_by_text("Not recorded").first).to_be_visible()
    screenshot(page, "finding-details")
    page.get_by_role("button", name="Open assessment").click()
    expect(page.get_by_role("heading", name="Assessment · succeeded")).to_be_visible()
    nav(page, "repositories")
    expect(page.locator("#view-repositories").get_by_text("team/audit", exact=True)).to_be_visible()
    expect(page.get_by_text(re.compile("Standalone repository creation"))).to_be_visible()
    nav(page, "reports")
    page.route("**/report?fmt=json", lambda route: route.fulfill(status=409, json={
        "detail": {"message": "Test-only report unavailable."},
    }))
    page.get_by_role("link", name="JSON", exact=True).click()
    expect(page.locator("#toast")).to_have_text("Report download failed: Test-only report unavailable.")
    expect(page.locator("#view-reports")).to_be_visible()
    page.unroute("**/report?fmt=json")
    for fmt in ("json", "html", "md"):
        with page.expect_download() as downloaded, page.expect_response(f"**/report?fmt={fmt}") as report:
            page.get_by_role("link", name=fmt.upper(), exact=True).click()
        assert report.value.ok and "attachment" in report.value.headers["content-disposition"]
        assert downloaded.value.suggested_filename == f"passive-{job}.{fmt}"
        assert "team/audit" in Path(downloaded.value.path()).read_text(encoding="utf-8")
    screenshot(page, "reports")
    assert not errors and not outside


def test_dashboard_navigation_settings_and_role_gates(browser, workspace):
    url, _ = workspace
    page = sign_in(browser, url, VIEWER_TOKEN)
    expect(page.get_by_text(re.compile("Your role cannot view assessment evidence"))).to_be_visible()
    expect(page.locator(".dash-header-button[data-dash-action=scan]")).to_be_hidden()
    assert page.request.get(f"{url}/api/dashboard/model").ok
    assert page.request.get(f"{url}/api/dashboard/assessments").status == 403
    page.get_by_role("button", name="Collapse sidebar").click()
    page.get_by_role("button", name="Expand sidebar").click()
    page.get_by_role("button", name="Recent activity").click()
    expect(page.get_by_role("dialog").get_by_text(re.compile("cannot view assessment"))).to_be_visible()
    page.get_by_role("button", name="Close dialog").click()
    page.keyboard.press("Control+k")
    page.get_by_role("searchbox", name="Find a page or action").fill("Repositories")
    page.get_by_role("searchbox", name="Find a page or action").press("Enter")
    expect(page.locator("#view-repositories")).to_be_visible()
    page.go_back()
    expect(page.locator("#view-overview")).to_be_visible()
    page.get_by_role("button", name="Settings", exact=True).click()
    for key in ("teams", "rules", "context", "keys"):
        page.locator(f'#primary-nav [data-dash-action="{key}"]').click()
        expect(page.locator(f'[data-dash-setting="{key}"]')).to_have_attribute("aria-pressed", "true")
    nav(page, "settings")
    expect(page.locator('[data-dash-setting="general"]')).to_have_attribute("aria-pressed", "true")
    theme = page.locator("html").get_attribute("data-theme")
    page.locator('#view-settings [data-dash-action="theme"]').click()
    expect(page.locator("html")).not_to_have_attribute("data-theme", theme)
    page.reload()
    expect(page.locator("html")).not_to_have_attribute("data-theme", theme)
    nav(page, "documentation")
    with page.expect_navigation() as schema:
        page.get_by_role("link", name="OpenAPI schema (JSON)").click()
    assert schema.value.ok and "/api/dashboard/assessments" in schema.value.json()["paths"]
    page.go_back()
    expect(page.locator("#view-documentation")).to_be_visible()
    page.locator(".dash-research > summary").click()
    for key in ("readiness", "dataset", "train", "model", "experiments", "evaluate", "detect", "pilot"):
        nav(page, key)
        assert page.url.endswith(f"#{key}")
        if key == "train":
            expect(page.locator("#btn-smoke-train")).to_be_disabled()
            page.get_by_text("Training config", exact=True).click()
            expect(page.locator("#view-train details")).to_have_attribute("open", "")
        elif key == "evaluate":
            expect(page.locator("#btn-eval-run")).to_be_disabled()
            page.get_by_role("tab", name="protocols").click()
            expect(page.get_by_role("tab", name="protocols")).to_have_attribute("aria-selected", "true")
            with page.expect_response("**/api/evaluate/latest"):
                page.get_by_role("button", name="Refresh latest").click()
        elif key == "detect":
            expect(page.locator("#btn-detect")).to_be_disabled()
            page.get_by_role("button", name="Load example").click()
            assert page.locator("#detect-code").input_value()
    nav(page, "passive")
    expect(page.locator("#assessment-state")).to_contain_text(re.compile("permission|role|forbidden", re.I))
    page.get_by_role("button", name="Session profile").click()
    expect(page.get_by_role("dialog").get_by_text("viewer", exact=True)).to_be_visible()
    with page.expect_response("**/api/auth/logout") as logout:
        page.get_by_role("button", name="Log out").click()
    assert logout.value.ok
    expect(page.locator("#auth-gate")).to_be_visible()
    assert page.request.get(f"{url}/api/dashboard/model").status == 401


def test_mobile_invalid_response_and_v22_browser_validation(browser, workspace):
    url, _ = workspace
    page = sign_in(browser, url, ANALYST_TOKEN, viewport={"width": 390, "height": 844})
    page.get_by_role("button", name="Toggle navigation").click()
    nav(page, "issues")
    expect(page.get_by_role("button", name="Toggle navigation")).to_have_attribute("aria-expanded", "false")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.route("**/api/dashboard/assessments", lambda route: route.fulfill(json={"scans": {"total": 42}}))
    page.get_by_role("button", name="Refresh dashboard data").click()
    expect(page.get_by_text(re.compile("invalid dashboard response"))).to_be_visible()
    page.unroute("**/api/dashboard/assessments")
    page.get_by_role("button", name="Refresh dashboard data").click()
    expect(page.get_by_text("No findings have been published in this report window.")).to_be_visible()
    screenshot(page, "issues-mobile")
    assert page.request.get(f"{url}/research/codebert-v22").status == 403

    admin = sign_in(browser, url, ADMIN_TOKEN)
    admin.get_by_role("link", name="Open V2.2 advisory inference").click()
    expect(admin.get_by_role("heading", name="CodeBERT V2.2 research")).to_be_visible()
    admin.get_by_label("Language").select_option("javascript")
    admin.get_by_label("Source file label").fill("example.js")
    admin.get_by_label("Source code").fill("   ")
    with admin.expect_response("**/api/research/codebert-v22/predict") as response:
        admin.get_by_role("button", name="Run advisory inference").click()
    assert response.value.status == 422
    assert response.value.request.post_data_json["source_file"] == "example.js"
    expect(admin.locator("#research-result")).to_contain_text("empty_source")

    admin.get_by_role("link", name="WebSec-AI console").click()
    admin.locator(".dash-research > summary").click()
    with admin.expect_response("**/api/evaluate/threshold") as legacy:
        nav(admin, "detect")
    assert legacy.value.ok
    binding = legacy.value.json()["binding"]
    checkpoint = admin.request.get(f"{url}/api/detect/checkpoint").json()
    if binding["accepted"] is False and checkpoint["mode"] != "unavailable":
        expect(admin.locator("#detect-checkpoint")).to_contain_text("validation threshold does not match")
        expect(admin.locator("#btn-detect")).to_be_disabled()
        posts = []
        admin.on("request", lambda request: posts.append(request) if request.url.endswith("/api/detect") else None)
        admin.locator("#detect-code").fill("print(1)")
        admin.locator("#detect-code").press("Control+Enter")
        assert not posts

    nav(admin, "train")
    training_posts = []
    admin.on("request", lambda request: training_posts.append(request) if request.url.endswith("/api/train/start") else None)
    admin.get_by_role("button", name="Start full fine-tune").click()
    confirm = admin.locator("#confirm-train")
    expect(confirm).to_be_visible()
    confirm.get_by_role("button", name="Cancel", exact=True).click()
    expect(confirm).to_be_hidden()
    admin.get_by_label("Epochs", exact=True).fill("0")
    admin.get_by_role("button", name="Run smoke").click()
    expect(admin.locator("#toast")).to_have_text("Epochs must be a positive whole number")
    assert not training_posts
    nav(admin, "pilot")
    with admin.expect_response("**/api/pilot/status") as pilot:
        admin.get_by_role("button", name="Refresh saved evidence").click()
    assert pilot.value.json()["tools"]["zap"]["active_scan"] == "not_run"
