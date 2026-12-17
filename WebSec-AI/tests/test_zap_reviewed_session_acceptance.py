import pytest

from tests.zap_reviewed_session_acceptance import summarize


@pytest.fixture
def snapshot():
    url = "http://127.0.0.1:3000/documentation"
    return {
        "version": "2.17.1", "target": "http://127.0.0.1:3000",
        "imported_at": "2026-01-02T03:04:05Z",
        "passive_queue_remaining": 0, "truncated": False, "discovered_urls": [url],
        "alerts": [
            {"sourceid": "3", "url": url, "alertRef": "10038-1", "method": "GET",
             "alert": "Missing Content Security Policy Header", "risk": "Medium", "evidence": "",
             "validation_status": "needs_validation", "evidence_ref": "#/alerts/0"},
            {"sourceid": "2", "url": url, "alertRef": "manual-1", "alert": "Manual observation",
             "risk": "Informational", "validation_status": "needs_validation", "evidence_ref": "#/alerts/1"},
        ],
    }


def test_summary_excludes_non_passive_and_ignores_acquisition_time(snapshot):
    first = summarize(snapshot)
    snapshot["imported_at"] = "2026-01-02T03:04:06Z"
    second = summarize(snapshot)
    assert second["snapshot_sha256"] == first["snapshot_sha256"]
    assert second["severity_counts"] == {"medium": 1}
    assert second["other_alerts_excluded"] == 1
    assert "documentation" not in repr(second)


@pytest.mark.parametrize(("change", "message"), [
    ({"alerts": []}, "No in-scope"),
    ({"truncated": True}, "incomplete"),
    ({"passive_queue_remaining": 1}, "incomplete"),
    ({"discovered_urls": ["http://127.0.0.1:3001/documentation"]}, "out-of-scope"),
])
def test_summary_rejects_empty_partial_or_out_of_scope_sessions(snapshot, change, message):
    snapshot.update(change)
    with pytest.raises(ValueError, match=message):
        summarize(snapshot)


def test_summary_rejects_duplicate_passive_records(snapshot):
    snapshot["alerts"].append({**snapshot["alerts"][0], "evidence_ref": "#/alerts/2"})
    with pytest.raises(ValueError, match="duplicate"):
        summarize(snapshot)
