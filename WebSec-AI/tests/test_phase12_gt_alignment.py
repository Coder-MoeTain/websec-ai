"""Phase 12 — GT alignment unit tests (offline)."""

from __future__ import annotations

from research.phase8_agent_v1.gt_alignment import cohen_kappa, score_findings_against_gt


def test_score_misconfig_maps_to_a05():
    gt = [
        {
            "gt_id": "vs_a05_misconfig",
            "owasp_id": "A05",
            "match_keywords": ["misconfiguration"],
            "endpoints": ["/debug"],
            "in_scope_for_passive_agent": True,
        },
        {
            "gt_id": "vs_a03_sqli",
            "owasp_id": "A03",
            "match_keywords": ["sqli"],
            "endpoints": ["/products"],
            "in_scope_for_passive_agent": False,
        },
    ]
    findings = [
        {
            "finding_id": "f1",
            "detection_type": "template_match",
            "title": "Cookies without Secure attribute",
            "details": {"type": "template_match"},
        }
    ]
    s = score_findings_against_gt(findings, gt)
    assert "vs_a05_misconfig" in s["matched_gt_ids"]
    assert s["tp"] >= 1


def test_cohen_kappa_perfect():
    assert cohen_kappa(["a", "b", "a"], ["a", "b", "a"]) == 1.0


def test_cohen_kappa_empty():
    assert cohen_kappa([], []) is None
