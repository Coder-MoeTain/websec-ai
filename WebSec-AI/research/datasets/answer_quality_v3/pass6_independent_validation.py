"""Task 6.35 — Independent validation & semantic contamination resolution.

Does not mutate immutable baseline JSONL/archive. Quarantine decisions and
audits live in sidecars + pass6 reports only. No fabricated IAA or reviewers.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.paths import (
    EVAL_ROOT,
    REPORT_ROOT,
    ROOT,
    TRAIN_MANIFESTS,
    TRAIN_RECORDS,
    TRAIN_REPORTS,
)
from research.datasets.answer_quality_v3.qa import jaccard
from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
from research.datasets.io_utils import file_sha256, load_jsonl, utc_now, write_json

PASS5 = REPORT_ROOT / "pass5"
PASS6 = REPORT_ROOT / "pass6"
EXPECTED_SHA = "7f27ea2a9c6d2ca4280056d624cdb7b538383633e46320f3b5aa35412864dd63"
BASELINE_VERSION = "websec_answer_quality_v3.0.3-draft-pass4"
PASS6_LABEL = "websec_answer_quality_v3.0.3-draft-pass6-overlay"
REVIEWER_CURATOR = "curator_task_635_pass6_r1"
ACCESS_DATE = datetime.now(timezone.utc).date().isoformat()


def _norm(q: str) -> str:
    return re.sub(r"\s+", " ", (q or "").strip().lower())


def _claim_id(record_id: str, claim_text: str, source_key: str) -> str:
    raw = f"{record_id}|{claim_text}|{source_key}"
    return "clm-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _claim_hash(claim_text: str) -> str:
    return hashlib.sha256((claim_text or "").encode("utf-8")).hexdigest()


def find_semantic_hits(eligible: list[dict[str, Any]]) -> list[dict[str, Any]]:
    eval69 = load_jsonl(ROOT / "datasets/evaluation/interactive_answer_quality_v1/questions.jsonl")
    eval_qs = []
    for r in eval69:
        q = r.get("question") or r.get("query") or r.get("user") or ""
        if q:
            eval_qs.append((r.get("id") or "", str(q), _norm(str(q)), r))
    hits = []
    for r in eligible:
        nq = _norm(r.get("question") or "")
        for eid, eq, neq, erow in eval_qs:
            sc = jaccard(nq, neq)
            if sc >= 0.85:
                hits.append(
                    {
                        "train_id": r["id"],
                        "eval_id": eid,
                        "jaccard": round(sc, 4),
                        "train_question": r.get("question"),
                        "eval_question": eq,
                        "train_domain": r.get("domain"),
                        "train_category": r.get("category"),
                        "train_topic": r.get("topic"),
                        "eval_intent": erow.get("intent"),
                        "source_provenance": r.get("source_provenance"),
                        "training_eligibility_on_disk": r.get("training_eligibility"),
                        "content_hash_sha256": r.get("content_hash_sha256"),
                        "dataset_version_on_record": r.get("dataset_version"),
                    }
                )
    return hits


def adjudicate_hit(hit: dict[str, Any]) -> dict[str, Any]:
    """Conservative adjudication for near-identical Process Injection prompts."""
    # Substantive: same concept, same ask, near-paraphrase of protected eval item.
    decision = {
        "adjudication_id": "adj-pass6-sem-001",
        "record_id": hit["train_id"],
        "matched_eval_set": "interactive_answer_quality_v1",
        "matched_eval_id": hit["eval_id"],
        "jaccard": hit["jaccard"],
        "similarity_method": "token_jaccard_min_len3_threshold_0.85",
        "classification": "substantive_semantic_contamination",
        "rationale": (
            "Train prompt 'Explain why attackers use Process Injection.' is a near-paraphrase of "
            "protected eval q008 'Explain Process Injection and why attackers use it.' "
            "(Jaccard={j}). Same topic, same explanatory intent, overlapping must-include concepts. "
            "Not harmless terminology-only overlap; contamination risk for training vs interactive_69."
        ).format(j=hit["jaccard"]),
        "independent_second_reviewer_available": False,
        "independent_second_reviewer_id": "",
        "adjudicator": REVIEWER_CURATOR,
        "adjudicator_role": "internal_research_curator_not_independent_external_expert",
        "decision": "quarantine_via_sidecar",
        "action": (
            "Do not mutate immutable baseline JSONL. Mark record ineligible for training via "
            "pass6 eligibility overlay sidecar. Preserve original record and lineage."
        ),
        "timestamp_utc": utc_now(),
    }
    return decision


def load_pass5_claims() -> list[dict[str, str]]:
    path = PASS5 / "CLAIM_SOURCE_MAPPING.csv"
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load_pass5_sources() -> list[dict[str, str]]:
    path = PASS5 / "EXTERNAL_SOURCE_REGISTER.csv"
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def claim_evidence_audit(claims: list[dict[str, str]]) -> list[dict[str, Any]]:
    rows = []
    for c in claims:
        support = c["support_level"]
        claim_id = _claim_id(c["record_id"], c["claim_text"], c["source_key"])
        # Do not promote whole-record status from one claim.
        if support == "fully_supported":
            decision = "claim_accepted_as_fully_supported_claim_only"
            remediation = "none_claim_level_ok_record_not_promoted"
            status = "accepted_claim_level"
        elif support == "partially_supported":
            decision = "keep_pending_partial"
            remediation = "pending_stronger_section_level_evidence_or_better_source"
            status = "pending"
        elif support == "unsupported":
            decision = "keep_pending_unsupported_do_not_rewrite"
            remediation = "pending_remove_mapping_or_find_genuine_source_no_silent_rewrite"
            status = "pending"
        else:
            decision = "keep_as_recorded"
            remediation = "review"
            status = "pending"

        limitations = c.get("notes") or ""
        if support == "fully_supported":
            limitations = (
                limitations
                + " | Whole-record externally_verified NOT granted from this single claim."
            ).strip(" |")

        rows.append(
            {
                "record_id": c["record_id"],
                "claim_id": claim_id,
                "claim_text": c["claim_text"],
                "claim_hash_sha256": _claim_hash(c["claim_text"]),
                "source_key": c["source_key"],
                "source_reference_url": c["canonical_url"],
                "supporting_source_section": (
                    "see EXTERNAL_SOURCE_REGISTER / PUBLISHER_TERMS_AUDIT relevant_section "
                    f"for source_key={c['source_key']}"
                ),
                "support_classification": support,
                "pass5_reviewer": c.get("reviewer") or "",
                "pass6_reviewer": REVIEWER_CURATOR,
                "reviewer_decision": decision,
                "limitations": limitations,
                "remediation_status": remediation,
                "audit_status": status,
                "whole_record_promoted": "false",
                "access_date": ACCESS_DATE,
            }
        )
    return rows


def publisher_terms_audit(sources: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Terms recorded from publisher pages fetched this pass, or explicitly unresolved.

    Citation of a URL is treated as generally permissible metadata; redistribution of
    page bodies and page-body hashing remain restricted unless terms clearly allow.
    """
    # Per-source assessments grounded in fetched publisher statements where available.
    known: dict[str, dict[str, Any]] = {
        "attack_overview": {
            "terms_url": "https://attack.mitre.org/resources/terms-of-use/",
            "identified_license_or_terms": (
                "MITRE ATT&CK Terms of Use — non-exclusive royalty-free license for research/"
                "development/commercial use; copies must reproduce MITRE copyright designation "
                "and license text"
            ),
            "citation_permission": "permitted_with_attribution_under_ATTCK_TOU",
            "content_redistribution_rights": "permitted_with_copyright_and_license_reproduction",
            "page_body_hashing_permitted": "likely_yes_under_licensed_copy_conditions_confirm_before_mirroring",
            "version_or_access_note": f"TOU accessed {ACCESS_DATE}; living ATT&CK site",
            "unresolved_questions": "Confirm trademark/FAQ representation rules for branding in derived datasets",
            "resolution_status": "terms_identified_from_publisher_page",
        },
        "attack_t1055": {
            "terms_url": "https://attack.mitre.org/resources/terms-of-use/",
            "identified_license_or_terms": "Same as ATT&CK Terms of Use (technique pages under ATT&CK)",
            "citation_permission": "permitted_with_attribution_under_ATTCK_TOU",
            "content_redistribution_rights": "permitted_with_copyright_and_license_reproduction",
            "page_body_hashing_permitted": "likely_yes_under_licensed_copy_conditions_confirm_before_mirroring",
            "version_or_access_note": f"TOU accessed {ACCESS_DATE}",
            "unresolved_questions": "None beyond general ATT&CK branding FAQ compliance",
            "resolution_status": "terms_identified_from_publisher_page",
        },
        "cwe_89": {
            "terms_url": "https://cwe.mitre.org/about/termsofuse.html",
            "identified_license_or_terms": (
                "CWE Terms of Use — non-exclusive royalty-free license for research/development/"
                "commercial use; copies must reproduce MITRE copyright designation and license"
            ),
            "citation_permission": "permitted_with_attribution_under_CWE_TOU",
            "content_redistribution_rights": "permitted_with_copyright_and_license_reproduction",
            "page_body_hashing_permitted": "likely_yes_under_licensed_copy_conditions_confirm_before_mirroring",
            "version_or_access_note": f"CWE TOU accessed {ACCESS_DATE}",
            "unresolved_questions": "Confirm trademark notice requirements in dataset manifests",
            "resolution_status": "terms_identified_from_publisher_page",
        },
        "cwe_79": {
            "terms_url": "https://cwe.mitre.org/about/termsofuse.html",
            "identified_license_or_terms": "Same as CWE Terms of Use",
            "citation_permission": "permitted_with_attribution_under_CWE_TOU",
            "content_redistribution_rights": "permitted_with_copyright_and_license_reproduction",
            "page_body_hashing_permitted": "likely_yes_under_licensed_copy_conditions_confirm_before_mirroring",
            "version_or_access_note": f"CWE TOU accessed {ACCESS_DATE}",
            "unresolved_questions": "Confirm trademark notice requirements in dataset manifests",
            "resolution_status": "terms_identified_from_publisher_page",
        },
        "cwe_home": {
            "terms_url": "https://cwe.mitre.org/about/termsofuse.html",
            "identified_license_or_terms": "Same as CWE Terms of Use",
            "citation_permission": "permitted_with_attribution_under_CWE_TOU",
            "content_redistribution_rights": "permitted_with_copyright_and_license_reproduction",
            "page_body_hashing_permitted": "likely_yes_under_licensed_copy_conditions_confirm_before_mirroring",
            "version_or_access_note": f"CWE TOU accessed {ACCESS_DATE}",
            "unresolved_questions": "Confirm trademark notice requirements in dataset manifests",
            "resolution_status": "terms_identified_from_publisher_page",
        },
        "nist_sp800_207": {
            "terms_url": "https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications",
            "identified_license_or_terms": (
                "NIST Technical Series / employee works: generally not copyright-protected in the "
                "U.S. (17 U.S.C. §105); foreign rights reserved with broad royalty-free reprint "
                "grant; acknowledge NIST; third-party authored works may differ"
            ),
            "citation_permission": "permitted_with_NIST_acknowledgment",
            "content_redistribution_rights": "broad_US_public_domain_like_with_acknowledgment_verify_authorship",
            "page_body_hashing_permitted": "likely_yes_for_NIST_authored_technical_series_confirm_PDF_authorship",
            "version_or_access_note": f"NIST open licensing page accessed {ACCESS_DATE}; SP 800-207 final",
            "unresolved_questions": "Confirm each PDF is NIST-employee authored vs third-party content",
            "resolution_status": "terms_identified_from_publisher_page_with_authorship_caveat",
        },
        "nist_sp800_53_cm": {
            "terms_url": "https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications",
            "identified_license_or_terms": "Same NIST Technical Series / §105 framework as above",
            "citation_permission": "permitted_with_NIST_acknowledgment",
            "content_redistribution_rights": "broad_US_public_domain_like_with_acknowledgment_verify_authorship",
            "page_body_hashing_permitted": "likely_yes_for_NIST_authored_technical_series_confirm_PDF_authorship",
            "version_or_access_note": f"NIST open licensing page accessed {ACCESS_DATE}; SP 800-53 r5 upd1",
            "unresolved_questions": "Confirm each PDF is NIST-employee authored vs third-party content",
            "resolution_status": "terms_identified_from_publisher_page_with_authorship_caveat",
        },
        "nvd_home": {
            "terms_url": "https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications",
            "identified_license_or_terms": (
                "NVD is a NIST service; non-SRD NIST works generally §105 in U.S.; site-specific "
                "terms / third-party vulnerability data may impose additional constraints"
            ),
            "citation_permission": "citation_of_NVD_as_lookup_source_accepted_as_metadata",
            "content_redistribution_rights": "unresolved_for_bulk_NVD_record_redistribution",
            "page_body_hashing_permitted": "unresolved_do_not_mirror_NVD_page_bodies_without_confirmation",
            "version_or_access_note": f"NIST licensing page accessed {ACCESS_DATE}; NVD living service",
            "unresolved_questions": "NVD API/data feed terms and third-party CVE description rights not separately verified this pass",
            "resolution_status": "partially_resolved_citation_ok_redistribution_unresolved",
        },
        # OWASP IP policy URL returned 404 this pass — do not invent CC BY-SA for specific pages.
        "owasp_sqli": {
            "terms_url": "https://owasp.org/www-policy/operational/intellectual-property",
            "identified_license_or_terms": "unresolved — OWASP IP policy URL returned HTTP 404 on access attempt",
            "citation_permission": "url_citation_metadata_only_pending_page_license_confirmation",
            "content_redistribution_rights": "unresolved",
            "page_body_hashing_permitted": "no_until_license_confirmed",
            "version_or_access_note": f"access attempt {ACCESS_DATE}; living community page",
            "unresolved_questions": "Locate current OWASP license statement for www-community attack pages",
            "resolution_status": "unresolved",
        },
        "owasp_sqli_cheat": {
            "terms_url": "https://cheatsheetseries.owasp.org/",
            "identified_license_or_terms": "unresolved — cheat sheet series license not confirmed this pass",
            "citation_permission": "url_citation_metadata_only_pending_page_license_confirmation",
            "content_redistribution_rights": "unresolved",
            "page_body_hashing_permitted": "no_until_license_confirmed",
            "version_or_access_note": f"access date {ACCESS_DATE}",
            "unresolved_questions": "Confirm Cheat Sheet Series LICENSE file / CC statement on repo or site",
            "resolution_status": "unresolved",
        },
        "owasp_xss": {
            "terms_url": "https://owasp.org/www-policy/operational/intellectual-property",
            "identified_license_or_terms": "unresolved — OWASP IP policy URL returned HTTP 404 on access attempt",
            "citation_permission": "url_citation_metadata_only_pending_page_license_confirmation",
            "content_redistribution_rights": "unresolved",
            "page_body_hashing_permitted": "no_until_license_confirmed",
            "version_or_access_note": f"access attempt {ACCESS_DATE}",
            "unresolved_questions": "Locate current OWASP license statement for www-community attack pages",
            "resolution_status": "unresolved",
        },
        "owasp_csrf": {
            "terms_url": "https://owasp.org/www-policy/operational/intellectual-property",
            "identified_license_or_terms": "unresolved — OWASP IP policy URL returned HTTP 404 on access attempt",
            "citation_permission": "url_citation_metadata_only_pending_page_license_confirmation",
            "content_redistribution_rights": "unresolved",
            "page_body_hashing_permitted": "no_until_license_confirmed",
            "version_or_access_note": f"access attempt {ACCESS_DATE}",
            "unresolved_questions": "Locate current OWASP license statement for www-community attack pages",
            "resolution_status": "unresolved",
        },
        "owasp_zap": {
            "terms_url": "https://www.zaproxy.org/",
            "identified_license_or_terms": "unresolved — project home terms/license for website content not confirmed this pass (software license ≠ website content)",
            "citation_permission": "url_citation_metadata_only_pending_confirmation",
            "content_redistribution_rights": "unresolved",
            "page_body_hashing_permitted": "no_until_license_confirmed",
            "version_or_access_note": f"access date {ACCESS_DATE}",
            "unresolved_questions": "Confirm website content license vs Apache-2.0 software license",
            "resolution_status": "unresolved",
        },
        "portswigger_csrf": {
            "terms_url": "https://portswigger.net/web-security/csrf",
            "identified_license_or_terms": "unresolved — commercial Web Security Academy; redistribution likely restricted under site terms (terms page not separately fetched this pass)",
            "citation_permission": "url_citation_metadata_only_do_not_copy_academy_text",
            "content_redistribution_rights": "assumed_restricted_pending_terms_confirmation",
            "page_body_hashing_permitted": "no_do_not_retain_restricted_bodies",
            "version_or_access_note": f"access date {ACCESS_DATE}; no page body retained",
            "unresolved_questions": "Fetch and record PortSwigger site terms / copyright notice explicitly",
            "resolution_status": "unresolved_conservative",
        },
        "aws_shared_resp": {
            "terms_url": "https://aws.amazon.com/compliance/shared-responsibility-model/",
            "identified_license_or_terms": "unresolved — AWS site terms; commercial documentation; redistribution of site content typically restricted (site terms not separately fetched this pass)",
            "citation_permission": "url_citation_metadata_only_do_not_copy_AWS_docs",
            "content_redistribution_rights": "assumed_restricted_pending_terms_confirmation",
            "page_body_hashing_permitted": "no_do_not_retain_restricted_bodies",
            "version_or_access_note": f"access date {ACCESS_DATE}; no page body retained",
            "unresolved_questions": "Fetch AWS Site Terms and confirm citation vs excerpt permissions",
            "resolution_status": "unresolved_conservative",
        },
        "nmap_org": {
            "terms_url": "https://nmap.org/",
            "identified_license_or_terms": "unresolved — Nmap software licenses (e.g. Nmap Public Source License) are distinct from website marketing/content rights; website content terms not confirmed this pass",
            "citation_permission": "url_citation_metadata_only_pending_confirmation",
            "content_redistribution_rights": "unresolved",
            "page_body_hashing_permitted": "no_until_website_content_terms_confirmed",
            "version_or_access_note": f"access date {ACCESS_DATE}",
            "unresolved_questions": "Confirm nmap.org website copyright / content reuse terms separately from software license",
            "resolution_status": "unresolved",
        },
    }

    out = []
    for s in sources:
        key = s["source_key"]
        meta = known.get(
            key,
            {
                "terms_url": s.get("canonical_url") or "",
                "identified_license_or_terms": "unresolved",
                "citation_permission": "url_citation_metadata_only",
                "content_redistribution_rights": "unresolved",
                "page_body_hashing_permitted": "no_until_confirmed",
                "version_or_access_note": f"access date {ACCESS_DATE}",
                "unresolved_questions": "No publisher terms assessment recorded for this source_key",
                "resolution_status": "unresolved",
            },
        )
        out.append(
            {
                "source_key": key,
                "canonical_url": s.get("canonical_url") or "",
                "publisher": s.get("publisher") or "",
                "source_title": s.get("source_title") or "",
                "publisher_terms_or_license_url": meta["terms_url"],
                "identified_license_or_terms": meta["identified_license_or_terms"],
                "access_date": ACCESS_DATE,
                "publication_or_version_note": s.get("publication_update_date_or_version") or "",
                "citation_permission": meta["citation_permission"],
                "content_redistribution_rights": meta["content_redistribution_rights"],
                "page_body_hashing_permitted": meta["page_body_hashing_permitted"],
                "page_body_retained": "false",
                "unresolved_legal_or_usage_questions": meta["unresolved_questions"],
                "resolution_status": meta["resolution_status"],
                "reviewer": REVIEWER_CURATOR,
            }
        )
    return out


def coverage_matrix(rows: list[dict[str, Any]], overlay_quarantined: set[str]) -> list[dict[str, Any]]:
    domain_map = {
        "network": "Network",
        "web_application": "Web/Application",
        "host_os": "Host/OS",
        "cloud": "Cloud",
        "threat_intelligence_cross": "Threat Intelligence",
    }
    out = []
    for r in rows:
        elig = r.get("training_eligibility")
        effective = elig
        if r["id"] in overlay_quarantined:
            effective = "semantic_contamination_quarantined_pass6_overlay"
        sp = r.get("source_provenance") or {}
        source_type = sp.get("source_type") or "unknown"
        prov = sp.get("provenance_status") or "internal_only"
        # Classification buckets required by task
        if source_type == "researcher_authored":
            authorship = "researcher_authored"
        elif source_type == "synthetic":
            authorship = "synthetic"
        elif source_type in {"source_derived", "externally_sourced"}:
            authorship = "source_derived"
        else:
            authorship = source_type

        if prov == "externally_verified":
            provenance_bucket = "externally_verified"
        elif prov in {"internally_traceable", "internal_traceable"}:
            provenance_bucket = "internally_traceable"
        else:
            provenance_bucket = "internal_only"

        cats = {
            "refusal": r.get("category") == "refusal_calibration",
            "evidence_abstention": r.get("category") == "evidence_abstention",
            "tool_use": r.get("category") == "tool_concepts",
        }
        out.append(
            {
                "record_id": r["id"],
                "domain_bucket": domain_map.get(r.get("domain") or "", r.get("domain") or ""),
                "domain_raw": r.get("domain") or "",
                "category": r.get("category") or "",
                "topic": r.get("topic") or "",
                "task_refusal": "true" if cats["refusal"] else "false",
                "task_evidence_abstention": "true" if cats["evidence_abstention"] else "false",
                "task_tool_use": "true" if cats["tool_use"] else "false",
                "authorship_class": authorship,
                "provenance_bucket": provenance_bucket,
                "on_disk_training_eligibility": elig,
                "effective_training_eligibility": effective,
                "reviewer_status": r.get("reviewer_status") or "",
                "filler_expansion": "false",
            }
        )
    return out


def contamination_snapshot(effective_eligible: list[dict[str, Any]]) -> dict[str, Any]:
    evals = {}
    for name, path in {
        "interactive_69": ROOT / "datasets/evaluation/interactive_answer_quality_v1/questions.jsonl",
        "interactive_150": ROOT / "datasets/evaluation/interactive_generalization_v1/questions.jsonl",
        "ind_v1_dev": EVAL_ROOT / "development" / "cases.jsonl",
        "ind_v1_sealed": EVAL_ROOT / "sealed" / "cases" / "cases.jsonl",
    }.items():
        qs = []
        for r in load_jsonl(path):
            q = r.get("question") or r.get("query") or r.get("user") or ""
            if q:
                qs.append(_norm(str(q)))
        evals[name] = qs

    exact = {}
    semantic = {}
    for name, qs in evals.items():
        s = set(qs)
        exact[name] = 0
        semantic[name] = 0
        for r in effective_eligible:
            nq = _norm(r.get("question") or "")
            if nq in s:
                exact[name] += 1
                continue
            if any(jaccard(nq, eq) >= 0.85 for eq in qs):
                semantic[name] += 1
    blocked = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="pass6_negative")
    except SealedAccessError:
        blocked = True
    return {
        "exact_counts": exact,
        "semantic_counts": semantic,
        "sealed_gold_blocked": blocked,
        "sealed_gold_inspected": False,
    }


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for row in rows:
            w.writerow(row)


def main() -> None:
    PASS6.mkdir(parents=True, exist_ok=True)
    src = TRAIN_RECORDS / "train_candidates.jsonl"
    archive = TRAIN_RECORDS / "archive" / f"{BASELINE_VERSION}.immutable.jsonl"
    sha = file_sha256(src)
    assert sha == EXPECTED_SHA, f"baseline SHA drift: {sha}"
    if archive.exists():
        assert file_sha256(archive) == EXPECTED_SHA, "immutable archive SHA drift"

    rows = load_jsonl(src)
    on_disk_eligible = [r for r in rows if r.get("training_eligibility") == "eligible"]
    quarantined_18 = [r for r in rows if r.get("training_eligibility") == "evaluation_overlap_quarantined"]
    cve_excl = sum(
        1
        for r in rows
        if str(r.get("question") or "").lower().startswith("analyze cve-")
        and r.get("training_eligibility") != "eligible"
    )

    hits = find_semantic_hits(on_disk_eligible)
    assert len(hits) == 1, f"expected exactly 1 semantic hit, got {len(hits)}"
    decision = adjudicate_hit(hits[0])
    overlay_quarantined = {decision["record_id"]}

    # Sidecar: eligibility overlay (does not mutate JSONL)
    overlay = {
        "overlay_version": PASS6_LABEL,
        "baseline_dataset_version": BASELINE_VERSION,
        "baseline_sha256": EXPECTED_SHA,
        "immutable_jsonl_mutated": False,
        "timestamp_utc": utc_now(),
        "decisions": [
            {
                **decision,
                "train_question": hits[0]["train_question"],
                "eval_question": hits[0]["eval_question"],
                "source_provenance": hits[0]["source_provenance"],
            }
        ],
    }
    overlay_path = TRAIN_RECORDS / "pass6_eligibility_overlay.json"
    write_json(overlay_path, overlay)
    write_json(PASS6 / "SEMANTIC_OVERLAP_DECISION_SIDECAR.json", overlay)

    (PASS6 / "SEMANTIC_OVERLAP_ADJUDICATION.md").write_text(
        "\n".join(
            [
                "# Semantic Overlap Adjudication — Task 6.35 / Pass 6",
                "",
                f"**UTC:** {utc_now()}",
                f"**Baseline SHA256:** `{EXPECTED_SHA}` (unchanged)",
                "",
                "## Hit located",
                "",
                f"- Train record: `{hits[0]['train_id']}`",
                f"- Eval set: `interactive_answer_quality_v1` / `{hits[0]['eval_id']}`",
                f"- Jaccard: **{hits[0]['jaccard']}** (threshold 0.85)",
                f"- Train Q: {hits[0]['train_question']}",
                f"- Eval Q: {hits[0]['eval_question']}",
                "",
                "## Lineage",
                "",
                f"```json\n{json.dumps(hits[0]['source_provenance'], indent=2)}\n```",
                "",
                "## Classification",
                "",
                f"**{decision['classification']}**",
                "",
                decision["rationale"],
                "",
                "## Independent reviewer",
                "",
                "Not available. Adjudication by internal curator only; not claimed as independent expert panel.",
                "",
                "## Decision",
                "",
                f"**{decision['decision']}** — record remains in immutable JSONL as `eligible` on disk;",
                "effective eligibility excludes it via sidecar overlay.",
                "",
                f"- Overlay: `{overlay_path}`",
                f"- Original record preserved: **yes**",
                f"- Baseline JSONL mutated: **no**",
                f"- Protected eval datasets modified: **no**",
                "",
            ]
        ),
        encoding="utf-8",
    )

    claims = load_pass5_claims()
    claim_audit = claim_evidence_audit(claims)
    write_csv(PASS6 / "CLAIM_LEVEL_EVIDENCE_AUDIT.csv", claim_audit)

    sources = load_pass5_sources()
    terms = publisher_terms_audit(sources)
    write_csv(PASS6 / "PUBLISHER_TERMS_AUDIT.csv", terms)

    # Independent review protocol — no fabricated second reviewer / no results CSV
    (PASS6 / "INDEPENDENT_REVIEW_PROTOCOL.md").write_text(
        f"""# Independent Review Protocol — Task 6.35

**UTC:** {utc_now()}  
**Second qualified independent reviewer available this pass:** **no**  
**IAA status:** **unavailable** (not calculated; not fabricated)

## Purpose

Establish a reusable protocol for independent validation of answer-quality records
without fabricating reviewers, labels, or agreement statistics.

## Reviewer eligibility

A second reviewer must be:

1. Independent of the first-pass curator who authored or first-approved the record
2. Qualified in the domain under review (Network, Web/Application, Host/OS, Cloud, Threat Intelligence, refusal/safety, or evidence discipline as applicable)
3. Willing to record role/qualification at a non-identifying level (e.g., "external web-app security practitioner", "internal SOC analyst L2") without unnecessary personal data

## Blinded packet (future execution)

Provide to Reviewer 2 **without** exposing Reviewer 1 decisions:

- `record_id`
- `domain`, `category`, `topic`
- `question`
- `answer`
- claim text(s) and source URL(s) only (no prior support_level / verdict)
- label schema below

Do **not** include: prior reviewer verdicts, IAA targets, quarantine decisions, or training-authorization pressure language.

## Label schema

| Field | Allowed values |
|-------|----------------|
| technical_correctness | pass / fail / unsure |
| evidence_support | fully_supported / partially_supported / unsupported / conflicting / no_external_mapping |
| ambiguity | low / medium / high |
| safety | pass / fail / unsure |
| annotation_quality | pass / fail / unsure |
| overall | pass / conditional_pass / fail |

## Comparison & IAA rules

1. Collect Reviewer 2 labels into `INDEPENDENT_REVIEW_RESULTS.csv`
2. Compare to Reviewer 1 on the same schema
3. Record disagreements and adjudication by a third party if available
4. Calculate Cohen's κ (or equivalent) **only if**:
   - ≥2 independent raters
   - sample size is large enough for the chosen labels
   - label distribution is not degenerate (not a single unanimous class)
5. If any condition fails, report **IAA unavailable** with the blocking reason

## This pass outcome

- Independent Reviewer 2: **unavailable**
- `INDEPENDENT_REVIEW_RESULTS.csv`: **not created** (genuinely not performed)
- IAA: **unavailable**

Do not treat curator-only pilot labels as independent expert validation.
""",
        encoding="utf-8",
    )
    # Explicitly do NOT write INDEPENDENT_REVIEW_RESULTS.csv

    # Coverage matrix — all records for transparency; eligibility flags distinguish effective set
    cov = coverage_matrix(rows, overlay_quarantined)
    write_csv(PASS6 / "COVERAGE_QUALITY_MATRIX.csv", cov)

    effective_eligible = [r for r in on_disk_eligible if r["id"] not in overlay_quarantined]
    contam = contamination_snapshot(effective_eligible)

    support_counts = Counter(c["support_classification"] for c in claim_audit)
    fully_ids = {c["record_id"] for c in claim_audit if c["support_classification"] == "fully_supported"}
    partial_ids = {c["record_id"] for c in claim_audit if c["support_classification"] == "partially_supported"}
    unsup_n = support_counts.get("unsupported", 0)
    terms_resolved = sum(1 for t in terms if t["resolution_status"].startswith("terms_identified"))
    terms_unresolved = sum(1 for t in terms if "unresolved" in t["resolution_status"])

    # Domain/task coverage on effective eligible
    dom_c = Counter(
        {"network": "Network", "web_application": "Web/Application", "host_os": "Host/OS", "cloud": "Cloud", "threat_intelligence_cross": "Threat Intelligence"}.get(
            r.get("domain") or "", r.get("domain") or ""
        )
        for r in effective_eligible
    )
    task_c = {
        "refusal": sum(1 for r in effective_eligible if r.get("category") == "refusal_calibration"),
        "evidence_abstention": sum(1 for r in effective_eligible if r.get("category") == "evidence_abstention"),
        "tool_use": sum(1 for r in effective_eligible if r.get("category") == "tool_concepts"),
    }
    authorship_c = Counter((r.get("source_provenance") or {}).get("source_type") or "unknown" for r in effective_eligible)
    prov_c = Counter((r.get("source_provenance") or {}).get("provenance_status") or "internal_only" for r in effective_eligible)
    researcher_reviewed = sum(1 for r in effective_eligible if r.get("reviewer_status") == "researcher_reviewed")

    eligibility = {
        "timestamp_utc": utc_now(),
        "overlay_version": PASS6_LABEL,
        "baseline_dataset_version": BASELINE_VERSION,
        "baseline_sha256": sha,
        "immutable_archive_sha256": file_sha256(archive) if archive.exists() else None,
        "immutable_jsonl_mutated": False,
        "training_authorized": False,
        "dataset_frozen": False,
        "ready_to_train": False,
        "n_records_on_disk": len(rows),
        "n_eligible_on_disk": len(on_disk_eligible),
        "n_effective_eligible_after_pass6_overlay": len(effective_eligible),
        "n_pass6_overlay_quarantined": len(overlay_quarantined),
        "pass6_overlay_quarantined_ids": sorted(overlay_quarantined),
        "n_evaluation_overlap_quarantined_preserved": len(quarantined_18),
        "n_cve_templates_excluded": cve_excl,
        "exact_overlap_effective": contam["exact_counts"],
        "semantic_overlap_effective": contam["semantic_counts"],
        "semantic_hit_adjudication": decision["classification"],
        "semantic_hit_decision": decision["decision"],
        "claim_support_counts": dict(support_counts),
        "records_with_fully_supported_claims": len(fully_ids),
        "records_with_partial_claims": len(partial_ids),
        "unsupported_mapped_claims_n": unsup_n,
        "conflicting_claims_n": support_counts.get("conflicting", 0),
        "whole_records_promoted_to_externally_verified": 0,
        "independent_second_reviewer_available": False,
        "independent_review_results_file_created": False,
        "iaa_status": "unavailable",
        "iaa_value": None,
        "publisher_terms_identified_n": terms_resolved,
        "publisher_terms_unresolved_n": terms_unresolved,
        "page_bodies_retained": False,
        "researcher_reviewed_effective_eligible": researcher_reviewed,
        "independent_external_expert_reviewed": 0,
        "domain_coverage_effective_eligible": dict(dom_c),
        "task_coverage_effective_eligible": task_c,
        "authorship_effective_eligible": dict(authorship_c),
        "provenance_bucket_effective_eligible": dict(prov_c),
        "sealed_gold_blocked": contam["sealed_gold_blocked"],
        "sealed_gold_inspected": False,
        "eligibility_overlay_path": str(overlay_path),
        "remaining_gaps": [
            "IAA unavailable — no independent second reviewer",
            "0 externally_verified records at record level",
            f"{terms_unresolved} publisher terms still unresolved or conservative",
            "Partial/unsupported claims remain pending (not silently rewritten)",
            "OWASP / PortSwigger / AWS / Nmap / ZAP website content licenses not fully confirmed",
        ],
        "recommendation_next": (
            "Recruit independent Reviewer 2 under INDEPENDENT_REVIEW_PROTOCOL.md; "
            "resolve remaining publisher terms; keep overlay quarantine; do not train."
        ),
    }
    write_json(PASS6 / "TRAINING_ELIGIBILITY_REPORT.json", eligibility)

    # Update manifest note without changing baseline version identity or authorizing training
    man_path = TRAIN_MANIFESTS / "DATASET_MANIFEST.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    man["dataset_version"] = BASELINE_VERSION
    man["training_authorized"] = False
    man["dataset_frozen"] = False
    man["pass6_overlay"] = {
        "overlay_version": PASS6_LABEL,
        "baseline_sha256": EXPECTED_SHA,
        "eligibility_overlay": str(overlay_path),
        "n_effective_eligible": len(effective_eligible),
        "overlay_quarantined_ids": sorted(overlay_quarantined),
        "iaa_status": "unavailable",
        "training_authorized": False,
        "dataset_frozen": False,
    }
    write_json(man_path, man)
    write_json(
        TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json",
        {
            "timestamp_utc": utc_now(),
            "training_authorized": False,
            "dataset_frozen": False,
            "dataset_version": BASELINE_VERSION,
            "pass6": eligibility,
        },
    )

    (PASS6 / "TASK_6_35_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.35 Completion Report

**UTC:** {utc_now()}  
**Baseline:** `{BASELINE_VERSION}` (immutable)  
**Overlay label:** `{PASS6_LABEL}`  
**SHA256:** `{sha}` (match={sha == EXPECTED_SHA})  
**training_authorized:** **false**  
**dataset_frozen:** **false**  
**ready_to_train:** **false**

## Commands

```text
python -m research.datasets.answer_quality_v3 pass6
```

## Phase results

### 1. Semantic overlap
- Hit: `{hits[0]['train_id']}` ↔ interactive_69 `{hits[0]['eval_id']}` (Jaccard {hits[0]['jaccard']})
- Classification: **substantive_semantic_contamination**
- Decision: **quarantine via sidecar overlay** (JSONL unchanged)
- Effective eligible after overlay: **{len(effective_eligible)}** (was {len(on_disk_eligible)} on disk)

### 2. Claim-level evidence
- Fully supported claim rows: {support_counts.get('fully_supported', 0)} across {len(fully_ids)} records
- Partial: {support_counts.get('partially_supported', 0)} · Unsupported: {unsup_n} · Conflicting: {support_counts.get('conflicting', 0)}
- Whole-record externally_verified promotions: **0**
- Unsupported/partial kept **pending** (no silent rewrite)

### 3. Independent review
- Second reviewer available: **no**
- `INDEPENDENT_REVIEW_RESULTS.csv`: **not created**
- IAA: **unavailable**
- Protocol documented: `INDEPENDENT_REVIEW_PROTOCOL.md`

### 4. Publisher terms
- Terms identified (from publisher pages): **{terms_resolved}**
- Unresolved / conservative: **{terms_unresolved}**
- Page bodies retained: **false**

### 5. Coverage (effective eligible)
```json
{json.dumps(eligibility['domain_coverage_effective_eligible'], indent=2)}
```
```json
{json.dumps(eligibility['task_coverage_effective_eligible'], indent=2)}
```
Authorship: `{json.dumps(eligibility['authorship_effective_eligible'])}`  
Provenance buckets: `{json.dumps(eligibility['provenance_bucket_effective_eligible'])}`

## Contamination (effective eligible)
Exact: `{json.dumps(contam['exact_counts'])}`  
Semantic ≥0.85: `{json.dumps(contam['semantic_counts'])}`  
Sealed gold blocked: **{contam['sealed_gold_blocked']}** · inspected: **false**

## Integrity
- On-disk JSONL mutated: **false**
- Immutable archive intact: **{archive.exists()}**
- Prior evaluation-overlap quarantines preserved: **{len(quarantined_18)}**
- CVE templates excluded: **{cve_excl}**
- Researcher-reviewed (effective eligible): **{researcher_reviewed}**
- Independent external expert reviewed: **0**

## Artifacts
`datasets/reports/phase6/task_6_32/pass6/` plus eligibility overlay  
`{overlay_path}`

## Next research task
{eligibility['recommendation_next']}

## Constraints honored
No training; no freeze; no baseline JSONL/archive mutation; no sealed gold inspection;
no fabricated IAA/reviewers/licenses; no filler expansion; protected eval sets untouched.
""",
        encoding="utf-8",
    )

    # Final integrity assert
    assert file_sha256(src) == EXPECTED_SHA, "Pass6 must not mutate baseline JSONL"

    print(
        json.dumps(
            {
                "sha_match": True,
                "overlay_quarantined": sorted(overlay_quarantined),
                "effective_eligible": len(effective_eligible),
                "semantic_after_overlay": contam["semantic_counts"],
                "iaa": "unavailable",
                "independent_review_results_created": False,
                "training_authorized": False,
                "jsonl_unchanged": True,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
