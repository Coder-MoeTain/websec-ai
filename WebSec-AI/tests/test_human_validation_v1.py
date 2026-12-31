"""Human Validation Center: auth, isolation, blinding, metrics, and integrity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from research.human_validation_v1 import importer, metrics
from src.web.app import create_app
from src.web.auth import fingerprint
from tests.conftest_auth import ADMIN_TOKEN, ANALYST_TOKEN, RESEARCHER_TOKEN, VIEWER_TOKEN, auth_header

REVIEWER_A = "test-reviewer-a-token-websec"
REVIEWER_B = "test-reviewer-b-token-websec"
REVIEWER_C = "test-reviewer-c-token-websec"

TOKEN_MAP = json.dumps(
    {
        ADMIN_TOKEN: "admin",
        VIEWER_TOKEN: "viewer",
        ANALYST_TOKEN: "analyst",
        RESEARCHER_TOKEN: "researcher",
        REVIEWER_A: "analyst",
        REVIEWER_B: "analyst",
        REVIEWER_C: "researcher",
    }
)


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP)
    monkeypatch.setenv("WEBSEC_REQUIRE_AUTH", "1")
    monkeypatch.setenv("WEBSEC_OPEN_ACCESS", "0")
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "1000")
    monkeypatch.setenv("WEBSEC_HV_DB", str(tmp_path / "hv.sqlite3"))
    monkeypatch.setenv("WEBSEC_HV_EXPORT_DIR", str(tmp_path / "exports"))
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def _projects(client: TestClient) -> list[dict]:
    response = client.get("/api/human-validation/projects", headers=auth_header(RESEARCHER_TOKEN))
    assert response.status_code == 200, response.text
    return response.json()["projects"]


def _vulnshop(client: TestClient) -> dict:
    return next(p for p in _projects(client) if p["slug"] == "vulnshop-ground-truth")


def _assign_all(client: TestClient, project_id: str) -> None:
    response = client.post(
        "/api/human-validation/assignments",
        headers=auth_header(RESEARCHER_TOKEN),
        json={
            "project_id": project_id,
            "assign_all": True,
            "reviewer_a": fingerprint(REVIEWER_A),
            "reviewer_b": fingerprint(REVIEWER_B),
        },
    )
    assert response.status_code == 200, response.text


def _first_case(client: TestClient, project_id: str, token: str) -> dict:
    listing = client.get(
        f"/api/human-validation/projects/{project_id}/cases?page_size=5",
        headers=auth_header(token),
    )
    assert listing.status_code == 200, listing.text
    case_id = listing.json()["items"][0]["id"]
    detail = client.get(f"/api/human-validation/cases/{case_id}", headers=auth_header(token))
    assert detail.status_code == 200, detail.text
    return detail.json()


def _submit(client: TestClient, token: str, case: dict, decision: str, rationale: str) -> dict:
    response = client.post(
        "/api/human-validation/reviews",
        headers=auth_header(token),
        json={
            "case_id": case["id"],
            "decision": decision,
            "confidence": "HIGH",
            "rationale": rationale,
            "evidence_references": "source excerpt",
            "case_hash": case["content_hash"],
            "submit": True,
        },
    )
    return response


def test_unauthenticated_human_validation_returns_401(client: TestClient):
    response = client.get("/api/human-validation/projects")
    assert response.status_code == 401


def test_viewer_without_assignment_sees_no_projects(client: TestClient):
    response = client.get("/api/human-validation/projects", headers=auth_header(VIEWER_TOKEN))
    assert response.status_code == 200
    assert response.json()["projects"] == []


def test_analyst_cannot_read_agreement(client: TestClient):
    project = _vulnshop(client)
    response = client.get(
        f"/api/human-validation/projects/{project['id']}/agreement",
        headers=auth_header(ANALYST_TOKEN),
    )
    assert response.status_code == 403


def test_import_counts_and_no_gold(client: TestClient):
    projects = {p["slug"]: p for p in _projects(client)}
    assert projects["phase5-human-review"]["statistics"]["total_cases"] == 160
    assert projects["vulnshop-ground-truth"]["statistics"]["total_cases"] == 20
    assert projects["independent-evaluation-review"]["statistics"]["total_cases"] == 56
    gold = client.get("/api/human-validation/sealed-gold", headers=auth_header(ADMIN_TOKEN))
    assert gold.status_code == 403
    hashes = importer.verify_sources()
    assert hashes["independent_gold"] == importer.EXPECTED["independent_gold"]


def test_reviewer_isolation_and_blind_payload(client: TestClient):
    project = _vulnshop(client)
    _assign_all(client, project["id"])
    case_a = _first_case(client, project["id"], REVIEWER_A)
    blob = json.dumps(case_a).lower()
    for leak in ("place_id", "arm", "gold", "strategy_e", "checkpoint", "prediction"):
        assert leak not in blob
    submit_a = _submit(client, REVIEWER_A, case_a, "SUPPORTED", "The source shows the candidate weakness.")
    assert submit_a.status_code == 200, submit_a.text
    review_id = submit_a.json()["id"]
    leak = client.get(f"/api/human-validation/reviews/{review_id}", headers=auth_header(REVIEWER_B))
    assert leak.status_code == 403
    case_b = client.get(f"/api/human-validation/cases/{case_a['id']}", headers=auth_header(REVIEWER_B))
    assert case_b.status_code == 200
    assert "my_review" not in case_b.json() or case_b.json().get("my_review") in (None, {})
    other = json.dumps(case_b.json())
    assert "The source shows the candidate weakness." not in other


def test_duplicate_and_immutable_submission(client: TestClient):
    project = _vulnshop(client)
    _assign_all(client, project["id"])
    case = _first_case(client, project["id"], REVIEWER_A)
    first = _submit(client, REVIEWER_A, case, "SUPPORTED", "First locked rationale.")
    assert first.status_code == 200
    second = _submit(client, REVIEWER_A, case, "NOT_SUPPORTED", "Attempted change.")
    assert second.status_code == 409


def test_same_user_cannot_hold_both_slots(client: TestClient):
    project = _vulnshop(client)
    listing = client.get(
        f"/api/human-validation/projects/{project['id']}/cases?page_size=1",
        headers=auth_header(RESEARCHER_TOKEN),
    )
    case_id = listing.json()["items"][0]["id"]
    first = client.post(
        "/api/human-validation/assignments",
        headers=auth_header(RESEARCHER_TOKEN),
        json={"project_id": project["id"], "case_id": case_id, "reviewer_user_id": fingerprint(REVIEWER_A), "slot": "A"},
    )
    assert first.status_code == 200
    second = client.post(
        "/api/human-validation/assignments",
        headers=auth_header(RESEARCHER_TOKEN),
        json={"project_id": project["id"], "case_id": case_id, "reviewer_user_id": fingerprint(REVIEWER_A), "slot": "B"},
    )
    assert second.status_code == 409


def test_case_hash_mismatch_rejected(client: TestClient):
    project = _vulnshop(client)
    _assign_all(client, project["id"])
    case = _first_case(client, project["id"], REVIEWER_A)
    response = client.post(
        "/api/human-validation/reviews",
        headers=auth_header(REVIEWER_A),
        json={
            "case_id": case["id"],
            "decision": "SUPPORTED",
            "confidence": "HIGH",
            "rationale": "hash check",
            "case_hash": "0" * 64,
            "submit": True,
        },
    )
    assert response.status_code == 409


def test_agreement_hidden_until_both_locked_then_adjudication_preserves_reviews(client: TestClient):
    project = _vulnshop(client)
    _assign_all(client, project["id"])
    listing = client.get(
        f"/api/human-validation/projects/{project['id']}/cases?page_size=100",
        headers=auth_header(REVIEWER_A),
    )
    items = listing.json()["items"]
    first = client.get(f"/api/human-validation/cases/{items[0]['id']}", headers=auth_header(REVIEWER_A)).json()
    incomplete = client.get(
        f"/api/human-validation/projects/{project['id']}/agreement",
        headers=auth_header(RESEARCHER_TOKEN),
    )
    assert incomplete.json()["status"] == "incomplete"
    assert incomplete.json()["cohen_kappa"]["value"] is None

    for item in items:
        case_a = client.get(f"/api/human-validation/cases/{item['id']}", headers=auth_header(REVIEWER_A)).json()
        case_b = client.get(f"/api/human-validation/cases/{item['id']}", headers=auth_header(REVIEWER_B)).json()
        decision_b = "NOT_SUPPORTED" if item["id"] == first["id"] else "SUPPORTED"
        assert _submit(client, REVIEWER_A, case_a, "SUPPORTED", "Reviewer A rationale.").status_code == 200
        early = client.get(
            f"/api/human-validation/projects/{project['id']}/disagreements",
            headers=auth_header(RESEARCHER_TOKEN),
        )
        if item["id"] == first["id"]:
            assert early.json()["count"] == 0
        assert _submit(client, REVIEWER_B, case_b, decision_b, "Reviewer B rationale.").status_code == 200

    agreement = client.get(
        f"/api/human-validation/projects/{project['id']}/agreement",
        headers=auth_header(RESEARCHER_TOKEN),
    )
    assert agreement.status_code == 200
    body = agreement.json()
    assert body["status"] == "complete"
    disagreements = client.get(
        f"/api/human-validation/projects/{project['id']}/disagreements",
        headers=auth_header(RESEARCHER_TOKEN),
    ).json()
    assert disagreements["count"] == 1
    case_id = disagreements["items"][0]["case_id"]
    review_a_id = disagreements["items"][0]["review_a"]["id"]
    adj = client.post(
        "/api/human-validation/adjudications",
        headers=auth_header(RESEARCHER_TOKEN),
        json={"case_id": case_id, "decision": "UNDETERMINED", "rationale": "Evidence remains mixed."},
    )
    assert adj.status_code == 200, adj.text
    preserved = client.get(f"/api/human-validation/reviews/{review_a_id}", headers=auth_header(RESEARCHER_TOKEN))
    assert preserved.status_code == 200
    assert preserved.json()["decision"] == "SUPPORTED"


def test_export_permissions_and_no_model_predictions(client: TestClient):
    project = _vulnshop(client)
    denied = client.post(
        f"/api/human-validation/projects/{project['id']}/export",
        headers=auth_header(ANALYST_TOKEN),
        json={"format": "json"},
    )
    assert denied.status_code == 403
    created = client.post(
        f"/api/human-validation/projects/{project['id']}/export",
        headers=auth_header(RESEARCHER_TOKEN),
        json={"format": "json"},
    )
    assert created.status_code == 200, created.text
    export_id = created.json()["id"]
    fetched = client.get(f"/api/human-validation/exports/{export_id}", headers=auth_header(RESEARCHER_TOKEN))
    assert fetched.status_code == 200
    content = fetched.json()["content"]
    assert "raw_independent_human_decisions" in content
    parsed = json.loads(content)
    assert "model_predictions" not in parsed
    assert parsed.get("note")
    analyst_get = client.get(f"/api/human-validation/exports/{export_id}", headers=auth_header(ANALYST_TOKEN))
    assert analyst_get.status_code == 403


def test_kappa_edge_cases():
    assert metrics.cohen_kappa(["SUPPORTED"], ["SUPPORTED"])["status"] == "insufficient_samples"
    assert metrics.cohen_kappa(["SUPPORTED", "SUPPORTED"], ["SUPPORTED", "SUPPORTED"])["status"] == "single_class"
    missing = metrics.agreement_report([], required_pairs=2, reviewer_a_complete=0, reviewer_b_complete=0, total_cases=2)
    assert missing["status"] == "incomplete"
    assert missing["cohen_kappa"]["status"] == "missing_reviews"
    ok = metrics.cohen_kappa(
        ["SUPPORTED", "NOT_SUPPORTED", "SUPPORTED", "UNDETERMINED"],
        ["SUPPORTED", "NOT_SUPPORTED", "UNDETERMINED", "UNDETERMINED"],
    )
    assert ok["status"] == "ok"
    assert ok["value"] is not None


def test_phase5_and_independent_payloads_hide_keys(client: TestClient):
    projects = {p["slug"]: p for p in _projects(client)}
    for slug, token_needed in (
        ("phase5-human-review", True),
        ("independent-evaluation-review", True),
    ):
        project = projects[slug]
        _assign_all(client, project["id"])
        case = _first_case(client, project["id"], REVIEWER_A)
        blob = json.dumps(case).lower()
        assert "gold.jsonl" not in blob
        assert "arm_key" not in blob
        if slug == "phase5-human-review":
            assert "strategy_e_ckpt20" not in blob
            assert '"arm"' not in blob
        _ = token_needed


def test_rationale_required(client: TestClient):
    project = _vulnshop(client)
    _assign_all(client, project["id"])
    case = _first_case(client, project["id"], REVIEWER_A)
    response = client.post(
        "/api/human-validation/reviews",
        headers=auth_header(REVIEWER_A),
        json={
            "case_id": case["id"],
            "decision": "SUPPORTED",
            "confidence": "LOW",
            "rationale": "   ",
            "case_hash": case["content_hash"],
            "submit": True,
        },
    )
    assert response.status_code == 400
