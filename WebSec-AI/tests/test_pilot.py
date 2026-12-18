"""Shadow-mode staging pilot records. These tests do not open a scanner or load checkpoint weights."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.pilot.authorization import validate_authorization
from src.pilot.classify import classify_snippets
from src.pilot.correlate import apply_validation, correlate
from src.pilot.coverage import assign_endpoint_states
from src.pilot.metrics import ai_metrics
from src.pilot.model_predictor import ModelUnavailable, build_predictor
from src.pilot.scope import RequestBudget, ScopeRejected, check_redirect, check_target
from src.pilot.static_analysis.codeql import codeql_status
from src.pilot.static_analysis.semgrep import run_semgrep, semgrep_status
from src.pilot.workflow import run_case
from src.pilot.zap import zap_status


def _authorization(**overrides):
    record = {
        "application_name": "billing-staging",
        "owner": "app-owner",
        "approved_domains": ["staging.example.com"],
        "approved_ips": ["203.0.113.10"],
        "testing_start": "2026-12-09",
        "testing_end": "2027-01-06",
        "approved_methods": ["GET", "POST"],
        "approved_paths": ["/api/"],
        "test_accounts": [{"name": "analyst", "role": "reader"}],
        "scan_intensity": "low",
        "request_rate": "1 request/second",
        "max_requests": 50,
        "excluded_paths": ["/api/admin"],
        "excluded_services": ["payments.example"],
        "emergency_contact": "sec-oncall",
        "stop_testing_procedure": "Stop the runner and notify the owner.",
        "shadow_mode": True,
    }
    record.update(overrides)
    return record


def test_authorization_rejects_missing_scope_and_stored_credentials():
    errors = validate_authorization(_authorization(shadow_mode=False, test_accounts=[{"name": "a", "role": "user", "password": "secret"}]))
    assert any("shadow_mode" in error for error in errors)
    assert any("password" in error for error in errors)


def test_scope_requires_the_exact_host_and_approved_path():
    auth = _authorization()
    assert check_target("https://staging.example.com/api/invoices", "GET", auth) == []
    assert check_target("https://203.0.113.10/api/invoices", "POST", auth) == []
    assert check_target("https://evil.staging.example.com/api/invoices", "GET", auth)
    assert check_target("https://staging.example.com.evil/api/invoices", "GET", auth)
    assert check_target("https://staging.example.com/api/admin/export", "GET", auth)
    assert check_target("https://user:pw@staging.example.com/api/invoices", "GET", auth)
    assert check_target("https://staging.example.com/api/invoices", "DELETE", auth)
    assert check_target("https://staging.example.com:8443/api/invoices", "GET", auth)
    assert check_redirect("https://other.example/api/invoices", "GET", auth)
    budget = RequestBudget(2)
    budget.reserve("https://staging.example.com/api/invoices", "GET", auth)
    budget.stop()
    with pytest.raises(ScopeRejected, match="stopped"):
        budget.reserve("https://staging.example.com/api/invoices", "GET", auth)
    spent = RequestBudget(1)
    spent.reserve("https://staging.example.com/api/invoices", "GET", auth)
    with pytest.raises(ScopeRejected, match="exhausted"):
        spent.reserve("https://staging.example.com/api/invoices", "GET", auth)
    with pytest.raises(ScopeRejected):
        RequestBudget(5).reserve("https://other.example/api/invoices", "GET", auth)


def test_classifier_refuses_non_source_and_does_not_call_the_model():
    called = {"count": 0}

    def predictor(source, language):
        called["count"] += 1
        return {"p_vulnerable": 0.9, "p_secure": 0.1, "latency_ms": 3, "truncated": False, "token_count": 4, "label": 0}

    result = classify_snippets(
        [
            {"snippet_id": "url", "input_kind": "url", "language": "python", "source_code": "https://staging.example.com"},
            {"snippet_id": "http", "input_kind": "source_code", "language": "python", "source_code": "HTTP/1.1 200 OK"},
            {"snippet_id": "ruby", "input_kind": "source_code", "language": "ruby", "source_code": "def ok; end"},
            {"snippet_id": "py", "input_kind": "source_code", "language": "python", "source_code": "def add(a, b):\n    return a + b\n"},
        ],
        model_version="retired_binary_classifier-vuln-binary-v1",
        checkpoint_sha256="abc123",
        classification_threshold=0.35,
        predictor=predictor,
    )
    by_id = {item["snippet_id"]: item for item in result["predictions"]}
    assert by_id["url"]["status"] == "rejected"
    assert by_id["http"]["status"] == "rejected"
    assert by_id["ruby"]["status"] == "unsupported_language"
    assert by_id["py"]["status"] == "scored"
    assert by_id["py"]["label"] == 1
    assert by_id["py"]["label_consistent_with_threshold"] is False
    assert by_id["py"]["confirms_vulnerability"] is False
    assert called["count"] == 1
    assert result["threshold_adjusted_on_pilot_data"] is False


def test_missing_threshold_does_not_score_or_default():
    def predictor(source, language):
        raise AssertionError("predictor should not run")

    result = classify_snippets(
        [{"snippet_id": "py", "input_kind": "source_code", "language": "python", "source_code": "x = 1\n"}],
        model_version="retired_binary_classifier-vuln-binary-v1",
        checkpoint_sha256="abc123",
        classification_threshold=None,
        predictor=predictor,
    )
    assert result["predictions"][0]["status"] == "not_run"


def test_ai_only_signal_cannot_be_published_as_confirmed():
    findings = correlate([], [], [{"snippet_id": "s1", "status": "scored", "label_name": "vulnerable", "p_vulnerable": 0.8, "p_secure": 0.2, "classification_threshold": 0.35}])
    reviewed = apply_validation(
        findings,
        [
            {
                "finding_id": "ai:s1",
                "status": "confirmed",
                "reproduced": True,
                "target_affected": True,
                "safe_to_reproduce": True,
                "independent_reproduction": True,
                "evidence_ref": "notes/repro.md",
            }
        ],
    )
    assert reviewed[0]["published_as_confirmed"] is False
    assert any("AI-only" in error for error in reviewed[0]["review_errors"])


def test_adjudicated_metrics_match_the_confusion_counts():
    adjudications = [
        {"snippet_id": "tp", "language": "python", "vulnerable": 1},
        {"snippet_id": "fn", "language": "python", "vulnerable": 1},
        {"snippet_id": "fp", "language": "java", "vulnerable": 0},
        {"snippet_id": "tn", "language": "java", "vulnerable": 0},
    ]
    predictions = [
        {"snippet_id": "tp", "status": "scored", "label": 1, "p_vulnerable": 0.9, "latency_ms": 10, "truncated": False},
        {"snippet_id": "fn", "status": "scored", "label": 0, "p_vulnerable": 0.2, "latency_ms": 30, "truncated": True},
        {"snippet_id": "fp", "status": "scored", "label": 1, "p_vulnerable": 0.7, "latency_ms": 10, "truncated": False},
        {"snippet_id": "tn", "status": "scored", "label": 0, "p_vulnerable": 0.1, "latency_ms": 10, "truncated": False},
    ]
    metrics = ai_metrics(adjudications, predictions)
    assert metrics["overall"]["true_positive"] == 1
    assert metrics["overall"]["false_negative"] == 1
    assert metrics["overall"]["false_positive"] == 1
    assert metrics["overall"]["true_negative"] == 1
    assert metrics["overall"]["precision"] == 0.5
    assert metrics["overall"]["recall"] == 0.5
    assert metrics["overall"]["f1"] == 0.5
    assert set(metrics["by_language"]) == {"python", "java"}
    assert metrics["threshold_adjusted"] is False


def _write(path: Path, payload) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_coverage_requires_explicit_completed_request_evidence():
    def endpoint(path):
        return {"url": f"http://127.0.0.1:3000/{path}", "method": "GET"}

    pending, tested, excluded, legacy = map(endpoint, ("pending", "tested", "excluded", "legacy"))
    records = assign_endpoint_states(
        {"in_scope": [pending, tested, legacy], "refused": [excluded]},
        [
            {**pending, "state": "scanned", "evidence_ref": " "},
            {**tested, "state": "scanned", "evidence_ref": "record/1"},
            {**tested, "state": "scan_failed"},
            {**legacy, "evidence_ref": "record/2"},
            {**excluded, "state": "scanned", "evidence_ref": "record/3"},
        ],
    )
    assert [item["state"] for item in records] == ["not_tested", "scanned", "not_tested", "excluded"]
    assert [item["tested"] for item in records] == [False, True, False, False]
    assert records[1]["request_evidence_ref"] == "record/1"


def test_run_case_records_shadow_artifacts_and_keeps_confirmation_separate(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    _write(case / "authorization.json", _authorization())
    _write(
        case / "targets.json",
        [
            {"url": "https://staging.example.com/api/invoices", "method": "GET", "parameters": ["id"], "authentication": "session", "role": "reader"},
            {"url": "https://staging.example.com/api/health", "method": "GET"},
            {"url": "https://other.example/api/invoices", "method": "GET"},
        ],
    )
    _write(
        case / "dast_passive.json",
        {
            "tool": "OWASP ZAP",
            "tool_version": "imported",
            "findings": [
                {
                    "finding_id": "header-1",
                    "url": "https://staging.example.com/api/invoices",
                    "method": "GET",
                    "category": "security_misconfiguration",
                    "evidence_ref": "zap/passive/header-1",
                    "destructive": False,
                }
            ],
        },
    )
    _write(
        case / "dast_active.json",
        {"approved_for_active": True, "intensity": "low", "request_budget": 10, "findings": []},
    )
    _write(
        case / "static_analysis.json",
        {
            "tool": "semgrep",
            "tool_version": "imported",
            "commit": "abc123",
            "findings": [
                {
                    "finding_id": "sg-1",
                    "rule_id": "rules.sample",
                    "cwe": "CWE-89",
                    "repository": "billing",
                    "commit": "abc123",
                    "path": "app/db.py",
                    "start_line": 4,
                    "end_line": 5,
                    "snippet": "def load(db, account):\n    return db.execute('SELECT ' + account)\n",
                    "severity": "high",
                    "confidence": "medium",
                    "dataflow": "account -> execute",
                    "evidence_ref": "semgrep/sg-1",
                }
            ],
        },
    )
    _write(
        case / "model.json",
        {"model_version": "retired_binary_classifier-vuln-binary-v1", "checkpoint_sha256": "deadbeef", "classification_threshold": 0.35},
    )
    _write(
        case / "snippets.json",
        [
            {
                "snippet_id": "s1",
                "input_kind": "source_code",
                "language": "python",
                "source_code": "def load(db, account):\n    return db.execute('SELECT ' + account)\n",
                "repository": "billing",
                "commit": "abc123",
                "path": "app/db.py",
                "start_line": 4,
                "end_line": 5,
                "static_finding_id": "sg-1",
            }
        ],
    )
    _write(
        case / "manual_validation.json",
        [
            {
                "finding_id": "static:sg-1",
                "status": "confirmed",
                "reproduced": True,
                "target_affected": True,
                "safe_to_reproduce": True,
                "independent_reproduction": True,
                "evidence_ref": "validation/sg-1.md",
                "cause": "code",
                "reviewer": "engineer",
                "confidence": "high",
            }
        ],
    )
    _write(
        case / "adjudications.json",
        [{"snippet_id": "s1", "language": "python", "vulnerable": 1, "commit": "abc123", "evidence_ref": "validation/sg-1.md", "reviewer": "engineer"}],
    )

    def predictor(source, language):
        return {"p_vulnerable": 0.8, "p_secure": 0.2, "latency_ms": 12.0, "truncated": False, "token_count": 16}

    output = tmp_path / "out"
    result = run_case(case, output, predictor=predictor)
    assert result["status"] == "recorded"
    assert result["decision"] == "experimental"
    inventory = json.loads((output / "endpoint_inventory.json").read_text(encoding="utf-8"))
    assert inventory["in_scope_count"] == 2
    assert inventory["refused_count"] == 1
    by_url = {item["url"]: item for item in inventory["endpoints"]}
    assert by_url["https://staging.example.com/api/invoices"]["state"] == "not_tested"
    assert by_url["https://staging.example.com/api/health"]["state"] == "not_tested"
    assert by_url["https://staging.example.com/api/health"]["tested"] is False
    assert by_url["https://other.example/api/invoices"]["state"] == "excluded"
    predictions = json.loads((output / "websec_ai_predictions.json").read_text(encoding="utf-8"))
    assert predictions["predictions"][0]["label_name"] == "vulnerable"
    assert predictions["classification_threshold"] == 0.35
    correlated = json.loads((output / "correlated_findings.json").read_text(encoding="utf-8"))
    static = next(item for item in correlated["findings"] if item["finding_id"] == "static:sg-1")
    assert static["published_as_confirmed"] is True
    assert static["ai"][0]["confirms_vulnerability"] is False
    assert correlated["model_prediction_may_confirm"] is False
    report = (output / "pilot_report.md").read_text(encoding="utf-8")
    assert "Confirmed vulnerabilities" in report
    assert "not_tested" in report
    assert "experimental" in report
    assert all(item["status"] == "pass" for item in result["acceptance"])
    phases = json.loads((output / "phases.json").read_text(encoding="utf-8"))["phases"]
    assert [item["phase"] for item in phases] == [1, 2, 3, 4, 5, 6, 7]
    assert {item["name"]: item["status"] for item in phases}["static_analysis_and_ai"] == "recorded"
    assert phases[4]["counts"]["records"] == 2
    metrics = json.loads((output / "pilot_metrics.json").read_text(encoding="utf-8"))
    assert metrics["dast"]["findings_generated"] == 1
    assert metrics["dast"]["endpoints_tested"] == 0
    assert "Phase 4 static_analysis_and_ai: recorded" in report


def test_out_of_scope_and_destructive_evidence_is_not_accepted(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    _write(case / "authorization.json", _authorization())
    _write(case / "targets.json", [])
    _write(
        case / "dast_active.json",
        {
            "approved_for_active": True,
            "intensity": "low",
            "request_budget": 10,
            "findings": [
                {
                    "finding_id": "bad",
                    "url": "https://staging.example.com/api/invoices",
                    "method": "GET",
                    "category": "payment",
                    "destructive": True,
                }
            ],
        },
    )
    result = run_case(case, tmp_path / "out")
    active = json.loads((tmp_path / "out" / "dast_active_results.json").read_text(encoding="utf-8"))
    assert active["status"] == "rejected"
    assert active["findings"] == []
    assert any(item["name"] == "no_destructive_operations" and item["status"] == "fail" for item in result["acceptance"])


def test_incomplete_authorization_writes_no_findings(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    _write(case / "authorization.json", {"application_name": "billing"})
    result = run_case(case, tmp_path / "out")
    assert result["status"] == "rejected"
    assert result["decision"] == "experimental"
    assert not (tmp_path / "out" / "websec_ai_predictions.json").exists()


def test_missing_checkpoint_is_an_error():
    with pytest.raises(ModelUnavailable):
        build_predictor(checkpoint=r"E:\missing\best.pt")


def test_tool_status_is_honest(tmp_path: Path):
    semgrep = semgrep_status()
    assert semgrep["status"] in {"available", "unavailable"}
    codeql = codeql_status()
    assert codeql["status"] in {"available", "unavailable"}
    zap = zap_status()
    assert zap["active_scan"] == "not_run"
    assert zap["status"] == "not_run"
    if semgrep["status"] != "available":
        result = run_semgrep(tmp_path, config="p/python")
        assert result["status"] == "unavailable"
        assert result["findings"] == []
        return
    repo = tmp_path / "repo"
    repo.mkdir()
    rule = tmp_path / "rule.yaml"
    rule.write_text(
        "rules:\n- id: marker.present\n  languages: [python]\n  severity: INFO\n  message: marker\n  pattern: MARKER = 1\n",
        encoding="utf-8",
    )
    (repo / "sample.py").write_text("MARKER = 1\n", encoding="utf-8")
    result = run_semgrep(repo, config=str(rule))
    assert result["status"] == "recorded"
    assert any(item["rule_id"] == "marker.present" for item in result["findings"])


def test_cli_rejects_an_incomplete_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    case = tmp_path / "case"
    case.mkdir()
    _write(case / "authorization.json", {"application_name": "billing"})
    monkeypatch.setattr("sys.argv", ["src.pilot", "--case", str(case), "--output", str(tmp_path / "out")])
    from src.pilot.__main__ import main

    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 2
