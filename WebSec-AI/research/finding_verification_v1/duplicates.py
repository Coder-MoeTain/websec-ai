"""Conservative duplicate analysis for Task 8.6."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


# Cross-tool hypothesis keys: same underlying issue from different scanners.
CROSS_TOOL_HYPOTHESES: dict[str, dict[str, Any]] = {
    "cookie_httponly_missing": {
        "zap_titles": {"Cookie No HttpOnly Flag"},
        "nuclei_templates": {"cookies-without-httponly"},
        "nuclei_matchers": set(),
        "normalized_titles_substr": (),
    },
    "cookie_samesite_related": {
        "zap_titles": {"Cookie without SameSite Attribute"},
        "nuclei_templates": {"missing-cookie-samesite-strict"},
        "nuclei_matchers": set(),
        "note": (
            "Related cookie SameSite claims; ZAP reports attribute absence, "
            "Nuclei reports missing SameSite=Strict. Conservative: potential_same_issue, not exact merge."
        ),
    },
    "csp_header_missing": {
        "zap_titles": {"Content Security Policy (CSP) Header Not Set"},
        "nuclei_templates": {"http-missing-security-headers"},
        "nuclei_matchers": {"content-security-policy"},
    },
    "x_frame_options_missing": {
        "zap_titles": {"Missing Anti-clickjacking Header"},
        "nuclei_templates": {"http-missing-security-headers"},
        "nuclei_matchers": {"x-frame-options"},
    },
    "x_content_type_options_missing": {
        "zap_titles": {"X-Content-Type-Options Header Missing"},
        "nuclei_templates": {"http-missing-security-headers"},
        "nuclei_matchers": {"x-content-type-options"},
    },
    "sri_missing": {
        "zap_titles": {"Sub Resource Integrity Attribute Missing"},
        "nuclei_templates": {"missing-sri"},
        "nuclei_matchers": set(),
    },
}


def _fingerprint(f: dict[str, Any]) -> tuple:
    o = f["original"]
    return (
        o.get("finding_id"),
        o.get("scanner_source"),
        o.get("alert") or o.get("template_id"),
        f.get("scanner_template_or_rule_id"),
        f.get("matcher_or_evidence_type"),
        o.get("artifact_sha256"),
        o.get("observation_id"),
    )


def analyze_duplicates(normalized: dict[str, Any]) -> dict[str, Any]:
    findings = normalized["findings"]
    decisions: list[dict[str, Any]] = []

    # A. Exact duplicate alerts within candidate list (identical finding_id + scanner + alert/template)
    by_exact: dict[tuple, list[str]] = defaultdict(list)
    for f in findings:
        o = f["original"]
        key = (
            o.get("finding_id"),
            o.get("scanner_source"),
            o.get("alert") or o.get("template_id"),
        )
        by_exact[key].append(f["normalized_finding_id"])

    exact_dup_groups = []
    for key, ids in by_exact.items():
        if len(ids) > 1:
            exact_dup_groups.append(
                {
                    "decision": "A_exact_duplicate_alerts",
                    "finding_ids": ids,
                    "original_key": {
                        "finding_id": key[0],
                        "scanner": key[1],
                        "alert_or_template": key[2],
                    },
                    "supporting_rationale": (
                        "Identical candidate records repeated in candidate_findings.json; "
                        "preserve all originals; do not count as independent findings."
                    ),
                    "evidence_references": [
                        findings[int(i.split("_")[1])]["artifact_reference"]
                        for i in ids
                        if i.split("_")[1].isdigit()
                    ],
                    "confidence": "high",
                    "reviewer_status": "NOT_REVIEWED",
                    "merge": False,
                    "keep_separate_records": True,
                }
            )
            decisions.append(exact_dup_groups[-1])

    # Within-scanner nuclei: same template+matcher assigned once is not duplicate;
    # inflated candidates without raw attach are exact dups of first.
    nuclei_by_tid_matcher: dict[tuple, list[str]] = defaultdict(list)
    for f in findings:
        if f["original_scanner_name"] != "nuclei_scan":
            continue
        if not f.get("raw_nuclei_attached") and f["original"].get("template_id"):
            # unattached inflated rows — treat as exact dup of template id group
            nuclei_by_tid_matcher[(f["original"].get("template_id"), "UNATTACHED")].append(
                f["normalized_finding_id"]
            )

    for key, ids in nuclei_by_tid_matcher.items():
        if len(ids) >= 1:
            decisions.append(
                {
                    "decision": "A_exact_duplicate_alerts",
                    "finding_ids": ids,
                    "original_key": {"template_id": key[0], "kind": "unattached_inflated"},
                    "supporting_rationale": (
                        "Nuclei candidate rows without a distinct raw nuclei_findings.jsonl "
                        "line are list inflation / exact duplicates of an already-attached raw hit."
                    ),
                    "evidence_references": [],
                    "confidence": "high",
                    "reviewer_status": "NOT_REVIEWED",
                    "merge": False,
                    "keep_separate_records": True,
                }
            )

    # B/C cross-tool potential same issue
    cross_groups = []
    for hyp, spec in CROSS_TOOL_HYPOTHESES.items():
        zap_ids = []
        nuc_ids = []
        for f in findings:
            o = f["original"]
            if o.get("scanner_source") == "zap_passive_or_active":
                if o.get("alert") in spec.get("zap_titles", set()):
                    zap_ids.append(f["normalized_finding_id"])
            elif o.get("scanner_source") == "nuclei_scan":
                tid = o.get("template_id")
                matcher = f.get("scanner_template_or_rule_id") and f.get("matcher_or_evidence_type")
                # matcher_or_evidence_type may be evidence type string; prefer rule+matcher
                m = f.get("matcher_or_evidence_type")
                if tid in spec.get("nuclei_templates", set()):
                    wanted = spec.get("nuclei_matchers") or set()
                    if not wanted:
                        if f.get("raw_nuclei_attached"):
                            nuc_ids.append(f["normalized_finding_id"])
                    else:
                        if m in wanted and f.get("raw_nuclei_attached"):
                            nuc_ids.append(f["normalized_finding_id"])
        if zap_ids and nuc_ids:
            decision = (
                "C_different_evidence_same_hypothesis"
                if hyp == "cookie_samesite_related"
                else "B_same_underlying_issue_multi_scanner"
            )
            cross_groups.append(
                {
                    "decision": decision,
                    "hypothesis_key": hyp,
                    "finding_ids": zap_ids + nuc_ids,
                    "zap_finding_ids": zap_ids,
                    "nuclei_finding_ids": nuc_ids,
                    "supporting_rationale": spec.get("note")
                    or (
                        "Independent scanners reported equivalent security-control absence "
                        "on the same authorized asset. Not auto-merged; counted as corroboration candidates."
                    ),
                    "evidence_references": [
                        {
                            "normalized_finding_id": i,
                            "artifact_sha256": next(
                                x["artifact_reference"]["artifact_sha256"]
                                for x in findings
                                if x["normalized_finding_id"] == i
                            ),
                        }
                        for i in zap_ids + nuc_ids
                    ],
                    "confidence": "medium" if hyp == "cookie_samesite_related" else "high",
                    "reviewer_status": "NOT_REVIEWED",
                    "merge": False,
                    "keep_separate_records": True,
                }
            )
            decisions.append(cross_groups[-1])

    # E. Explicit non-merges for related-but-distinct
    csp_weak = [
        f["normalized_finding_id"]
        for f in findings
        if f["original"].get("alert") == "CSP: Failure to Define Directive with No Fallback"
    ]
    csp_missing = [
        f["normalized_finding_id"]
        for f in findings
        if f["original"].get("alert") == "Content Security Policy (CSP) Header Not Set"
    ]
    if csp_weak and csp_missing:
        decisions.append(
            {
                "decision": "E_similar_must_remain_separate",
                "finding_ids": csp_weak + csp_missing,
                "supporting_rationale": (
                    "CSP weak/misconfigured vs CSP header absent are different hypotheses; "
                    "do not merge solely due to shared CSP category or URL."
                ),
                "evidence_references": [],
                "confidence": "high",
                "reviewer_status": "NOT_REVIEWED",
                "merge": False,
                "keep_separate_records": True,
            }
        )

    # D. Distinct vulns same endpoint — informational default for remaining ZAP-only
    # Count distinct hypotheses
    distinct_keys = set()
    for f in findings:
        if f["original_scanner_name"] == "nuclei_scan" and not f.get("raw_nuclei_attached"):
            continue  # inflated dup
        if f["original_scanner_name"] == "zap_passive_or_active":
            distinct_keys.add(("zap", f["original"].get("alert")))
        else:
            distinct_keys.add(
                (
                    "nuclei",
                    f.get("scanner_template_or_rule_id"),
                    f.get("matcher_or_evidence_type")
                    if f.get("matcher_or_evidence_type")
                    not in (
                        "nuclei_template_match",
                        "nuclei_template_match_with_response",
                        "scanner_alert",
                    )
                    else None,
                )
            )

    # Extra rows beyond one survivor per identical (finding_id, scanner, alert/template) key.
    n_exact_extra = sum(len(ids) - 1 for ids in by_exact.values() if len(ids) > 1)
    n_inflated_unattached = sum(
        1
        for f in findings
        if f["original_scanner_name"] == "nuclei_scan" and not f.get("raw_nuclei_attached")
    )
    # Prefer key-based exact extras; report unattached inflation separately (subset/overlap possible).
    return {
        "n_original_candidates": len(findings),
        "n_exact_duplicate_extra_rows": n_exact_extra,
        "n_nuclei_unattached_inflated_rows": n_inflated_unattached,
        "n_exact_duplicate_groups": len(exact_dup_groups),
        "n_cross_tool_hypothesis_groups": len(cross_groups),
        "n_distinct_hypotheses_conservative": len(distinct_keys),
        "decisions": decisions,
        "policy": (
            "Conservative: never merge solely for shared IP/URL/severity/broad category. "
            "Preserve all original alerts."
        ),
    }
