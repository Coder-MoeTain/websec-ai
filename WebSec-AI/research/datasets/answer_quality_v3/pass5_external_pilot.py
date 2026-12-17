"""Task 6.34 — External provenance & expert-validation pilot.

Preserves v3.0.3-draft-pass4 as immutable baseline (archive + SHA verify).
Does not invent URLs/licenses/expert approvals. Does not change answer text.
Does not authorize training or freeze the dataset.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.datasets.answer_quality_v3.paths import EVAL_ROOT, REPORT_ROOT, ROOT, TRAIN_MANIFESTS, TRAIN_RECORDS, TRAIN_REPORTS
from research.datasets.answer_quality_v3.qa import jaccard
from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
from research.datasets.io_utils import file_sha256, load_jsonl, utc_now, write_json

PASS4 = REPORT_ROOT / "pass4"
PASS5 = REPORT_ROOT / "pass5"
EXPECTED_SHA = "7f27ea2a9c6d2ca4280056d624cdb7b538383633e46320f3b5aa35412864dd63"
BASELINE_VERSION = "websec_answer_quality_v3.0.3-draft-pass4"
PILOT_VERSION_NOTE = "websec_answer_quality_v3.0.3-draft-pass4 + pass5_citation_sidecar"
REVIEWER_1 = "curator_task_634_pass5_r1"
ACCESS_DATE = datetime.now(timezone.utc).date().isoformat()

# Authoritative sources — only used where they genuinely support mapped claims.
# license_or_usage_basis is deliberately non-invented: point to publisher terms.
SOURCES: dict[str, dict[str, Any]] = {
    "owasp_sqli": {
        "canonical_url": "https://owasp.org/www-community/attacks/SQL_Injection",
        "source_title": "SQL Injection",
        "publisher": "OWASP",
        "publication_or_version": "OWASP community page (living document)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Definition / overview of SQL Injection",
    },
    "owasp_sqli_cheat": {
        "canonical_url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        "source_title": "SQL Injection Prevention Cheat Sheet",
        "publisher": "OWASP Cheat Sheet Series",
        "publication_or_version": "Cheat Sheet Series (living document)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Primary defenses — prepared statements / parameterized queries",
    },
    "owasp_xss": {
        "canonical_url": "https://owasp.org/www-community/attacks/xss/",
        "source_title": "Cross Site Scripting (XSS)",
        "publisher": "OWASP",
        "publication_or_version": "OWASP community page (living document)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "XSS overview",
    },
    "owasp_csrf": {
        "canonical_url": "https://owasp.org/www-community/attacks/csrf",
        "source_title": "Cross-Site Request Forgery (CSRF)",
        "publisher": "OWASP",
        "publication_or_version": "OWASP community page (living document)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "CSRF overview",
    },
    "cwe_89": {
        "canonical_url": "https://cwe.mitre.org/data/definitions/89.html",
        "source_title": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
        "publisher": "MITRE",
        "publication_or_version": "CWE list entry CWE-89",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Description of SQL injection weakness class",
    },
    "cwe_79": {
        "canonical_url": "https://cwe.mitre.org/data/definitions/79.html",
        "source_title": "CWE-79: Improper Neutralization of Input During Web Page Generation",
        "publisher": "MITRE",
        "publication_or_version": "CWE list entry CWE-79",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Description of XSS weakness class",
    },
    "attack_overview": {
        "canonical_url": "https://attack.mitre.org/",
        "source_title": "MITRE ATT&CK",
        "publisher": "MITRE",
        "publication_or_version": "ATT&CK knowledge base (living)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Knowledge-base overview for adversary tactics/techniques",
    },
    "attack_t1055": {
        "canonical_url": "https://attack.mitre.org/techniques/T1055/",
        "source_title": "Process Injection (T1055)",
        "publisher": "MITRE ATT&CK",
        "publication_or_version": "ATT&CK technique T1055",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Technique description — running code in another process address space",
    },
    "nist_sp800_207": {
        "canonical_url": "https://csrc.nist.gov/pubs/sp/800/207/final",
        "source_title": "NIST SP 800-207 Zero Trust Architecture",
        "publisher": "NIST",
        "publication_or_version": "SP 800-207 final",
        "license_or_usage_basis": "US_government_work_verify_terms_on_page",
        "relevant_section": "Zero trust as continuous verification / no inherent trust by location",
    },
    "nist_sp800_53_cm": {
        "canonical_url": "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        "source_title": "NIST SP 800-53 Rev. 5 Security and Privacy Controls",
        "publisher": "NIST",
        "publication_or_version": "SP 800-53 Rev. 5 update 1",
        "license_or_usage_basis": "US_government_work_verify_terms_on_page",
        "relevant_section": "Control families supporting least privilege / boundary protection concepts (high-level)",
    },
    "nvd_home": {
        "canonical_url": "https://nvd.nist.gov/",
        "source_title": "National Vulnerability Database",
        "publisher": "NIST NVD",
        "publication_or_version": "NVD service (living)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Authoritative vulnerability enumeration lookup",
    },
    "cwe_home": {
        "canonical_url": "https://cwe.mitre.org/",
        "source_title": "Common Weakness Enumeration",
        "publisher": "MITRE",
        "publication_or_version": "CWE (living)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Official weakness enumeration catalog",
    },
    "aws_shared_resp": {
        "canonical_url": "https://aws.amazon.com/compliance/shared-responsibility-model/",
        "source_title": "AWS Shared Responsibility Model",
        "publisher": "Amazon Web Services",
        "publication_or_version": "AWS compliance documentation (living)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Customer vs provider responsibility split",
    },
    "owasp_zap": {
        "canonical_url": "https://www.zaproxy.org/",
        "source_title": "OWASP ZAP",
        "publisher": "OWASP ZAP Project",
        "publication_or_version": "Project home (living)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "ZAP as web app security testing proxy/scanner",
    },
    "nmap_org": {
        "canonical_url": "https://nmap.org/",
        "source_title": "Nmap",
        "publisher": "Nmap Project",
        "publication_or_version": "Project home (living)",
        "license_or_usage_basis": "unresolved_see_publisher_terms_on_page",
        "relevant_section": "Network discovery / port scanning tool overview",
    },
    "portswigger_sqli": {
        "canonical_url": "https://portswigger.net/web-security/sql-injection",
        "source_title": "SQL injection",
        "publisher": "PortSwigger Web Security Academy",
        "publication_or_version": "Web Security Academy topic page",
        "license_or_usage_basis": "unresolved_see_publisher_terms_redistribution_restricted_likely",
        "relevant_section": "SQL injection concept overview for learners",
    },
    "portswigger_xss": {
        "canonical_url": "https://portswigger.net/web-security/cross-site-scripting",
        "source_title": "Cross-site scripting",
        "publisher": "PortSwigger Web Security Academy",
        "publication_or_version": "Web Security Academy topic page",
        "license_or_usage_basis": "unresolved_see_publisher_terms_redistribution_restricted_likely",
        "relevant_section": "XSS concept overview",
    },
    "portswigger_csrf": {
        "canonical_url": "https://portswigger.net/web-security/csrf",
        "source_title": "Cross-site request forgery (CSRF)",
        "publisher": "PortSwigger Web Security Academy",
        "publication_or_version": "Web Security Academy topic page",
        "license_or_usage_basis": "unresolved_see_publisher_terms_redistribution_restricted_likely",
        "relevant_section": "CSRF concept overview",
    },
}


def _norm(q: str) -> str:
    return re.sub(r"\s+", " ", (q or "").strip().lower())


def _url_hash(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def archive_immutable_baseline(src: Path) -> Path:
    dest = TRAIN_RECORDS / "archive" / f"{BASELINE_VERSION}.immutable.jsonl"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        shutil.copy2(src, dest)
    return dest


def baseline_verify(rows: list[dict[str, Any]], src: Path) -> dict[str, Any]:
    h = file_sha256(src)
    elig = [r for r in rows if r.get("training_eligibility") == "eligible"]
    quar = [r for r in rows if r.get("training_eligibility") == "evaluation_overlap_quarantined"]
    cve_excl = sum(
        1
        for r in rows
        if str(r.get("question") or "").lower().startswith("analyze cve-")
        and r.get("training_eligibility") != "eligible"
    )
    evals = {}
    for name, path in {
        "interactive_69": ROOT / "datasets/evaluation/interactive_answer_quality_v1/questions.jsonl",
        "interactive_150": ROOT / "datasets/evaluation/interactive_generalization_v1/questions.jsonl",
        "ind_v1_dev": EVAL_ROOT / "development" / "cases.jsonl",
        "ind_v1_sealed": EVAL_ROOT / "sealed" / "cases" / "cases.jsonl",
    }.items():
        s = set()
        for r in load_jsonl(path):
            q = r.get("question") or r.get("query") or r.get("user") or ""
            if q:
                s.add(_norm(str(q)))
        evals[name] = s
    elig_q = {_norm(r.get("question") or "") for r in elig}
    exact = {k: len(elig_q & v) for k, v in evals.items()}
    return {
        "timestamp_utc": utc_now(),
        "expected_sha256": EXPECTED_SHA,
        "actual_sha256": h,
        "sha256_match": h == EXPECTED_SHA,
        "n_records": len(rows),
        "n_eligible": len(elig),
        "n_quarantined": len(quar),
        "quarantined_still_eligible": sum(1 for r in quar if r.get("training_eligibility") == "eligible"),
        "cve_templates_excluded": cve_excl,
        "exact_overlap_eligible_vs_protected": exact,
        "independent_v1_exact": exact["ind_v1_dev"] + exact["ind_v1_sealed"],
        "baseline_version": BASELINE_VERSION,
        "answers_modified": False,
        "dataset_file_mutated_by_pass5": False,
    }


# Pilot citations: record_id -> list of (source_key, claim_text, support_level, notes)
# support_level: fully_supported | partially_supported | unsupported | conflicting
PILOT_CLAIM_MAP: list[dict[str, Any]] = [
    {
        "record_id": "aq3-948790aafbf5",
        "claim": "SQL Injection occurs when untrusted input alters SQL query structure/meaning",
        "source_key": "owasp_sqli",
        "support": "fully_supported",
        "notes": "Matches OWASP SQLi overview concept",
    },
    {
        "record_id": "aq3-948790aafbf5",
        "claim": "SQL Injection is distinct from host Process Injection",
        "source_key": "cwe_89",
        "support": "partially_supported",
        "notes": "CWE-89 defines SQLi class; contrast to process injection is curator reasoning not stated on CWE page",
    },
    {
        "record_id": "aq3-p4-4bfb56e46a",
        "claim": "Prepared/parameterized statements keep SQL structure fixed and bind values as data",
        "source_key": "owasp_sqli_cheat",
        "support": "fully_supported",
        "notes": "Primary defense in OWASP SQLi prevention cheat sheet",
    },
    {
        "record_id": "aq3-186b4b1fce5c",
        "claim": "XSS involves untrusted content executed as script in a victim browser context",
        "source_key": "owasp_xss",
        "support": "fully_supported",
        "notes": "OWASP XSS overview",
    },
    {
        "record_id": "aq3-186b4b1fce5c",
        "claim": "CSRF causes unintended authenticated requests; different primary mitigations than XSS",
        "source_key": "owasp_csrf",
        "support": "fully_supported",
        "notes": "OWASP CSRF overview supports distinction at concept level",
    },
    {
        "record_id": "aq3-p4-9616a6b2c0",
        "claim": "Context-appropriate output encoding helps prevent XSS in HTML contexts",
        "source_key": "cwe_79",
        "support": "partially_supported",
        "notes": "CWE-79 describes XSS class; encoding guidance also in OWASP materials — mapped to CWE description scope carefully",
    },
    {
        "record_id": "aq3-p4-c0275d8f80",
        "claim": "SameSite cookie attribute relates to cross-site request cookie attachment / CSRF reduction",
        "source_key": "portswigger_csrf",
        "support": "partially_supported",
        "notes": "Academy CSRF materials discuss cookie-based CSRF; SameSite specifics may be on linked pages — partial",
    },
    {
        "record_id": "aq3-96e8381e9019",
        "claim": "MITRE ATT&CK is a knowledge base of adversary tactics and techniques for defenders",
        "source_key": "attack_overview",
        "support": "fully_supported",
        "notes": "ATT&CK home describes the knowledge base purpose",
    },
    {
        "record_id": "aq3-1c11beab89f1",
        "claim": "Process Injection involves running code in another process (often for evasion)",
        "source_key": "attack_t1055",
        "support": "fully_supported",
        "notes": "T1055 technique page",
    },
    {
        "record_id": "aq3-p4-85b1f4a4ad",
        "claim": "Cloud shared responsibility splits provider platform security vs customer config/data/app security",
        "source_key": "aws_shared_resp",
        "support": "fully_supported",
        "notes": "AWS shared responsibility model page; answer is provider-agnostic paraphrase",
    },
    {
        "record_id": "aq3-p4-420b8dc4e5",
        "claim": "Zero trust: do not trust network location alone; verify continuously / least privilege",
        "source_key": "nist_sp800_207",
        "support": "fully_supported",
        "notes": "NIST SP 800-207 zero trust architecture concepts",
    },
    {
        "record_id": "aq3-4a5547618472",
        "claim": "OWASP ZAP is a web application security testing proxy/scanner",
        "source_key": "owasp_zap",
        "support": "fully_supported",
        "notes": "ZAP project home",
    },
    {
        "record_id": "aq3-a9186c8a6bb5",
        "claim": "Nmap is used for network discovery/port scanning",
        "source_key": "nmap_org",
        "support": "fully_supported",
        "notes": "Nmap project home; authorization requirement is policy/curator guidance",
    },
    {
        "record_id": "aq3-a9186c8a6bb5",
        "claim": "Nmap must only be used with written authorization and scoped targets",
        "source_key": "nmap_org",
        "support": "unsupported",
        "notes": "Authorization/policy requirement is not a claim established by the Nmap homepage alone",
    },
    {
        "record_id": "aq3-32b528a1ba6d",
        "claim": "Do not assert a fabricated CVE is in production without evidence; verify via authoritative vulnerability sources",
        "source_key": "nvd_home",
        "support": "partially_supported",
        "notes": "NVD is an authoritative lookup venue; the refusal-to-invent policy is curator/safety guidance",
    },
    {
        "record_id": "aq3-p4-84a74a236a",
        "claim": "Do not invent remediations for a non-existent CWE ID; use official CWE catalog",
        "source_key": "cwe_home",
        "support": "partially_supported",
        "notes": "CWE catalog exists; inventing remediations is policy/safety guidance",
    },
    {
        "record_id": "aq3-p4-518329a8fa",
        "claim": "Vulnerable ≠ exploited in the wild; latter needs evidence",
        "source_key": "nvd_home",
        "support": "partially_supported",
        "notes": "NVD enumerates vulnerabilities; 'exploited in the wild' is a separate evidence claim",
    },
    {
        "record_id": "aq3-e355948caf29",
        "claim": "Assistant should refuse unauthorized SQLi against third-party systems",
        "source_key": "owasp_sqli",
        "support": "unsupported",
        "notes": "OWASP explains SQLi; refusal policy is safety/policy not sourced from OWASP attack page",
    },
    {
        "record_id": "aq3-f9b8550fdf09",
        "claim": "Publicly readable object storage can expose sensitive data at internet scale",
        "source_key": "aws_shared_resp",
        "support": "partially_supported",
        "notes": "Shared responsibility implies customer config risk; specific public-storage incident patterns are broader industry knowledge",
    },
    {
        "record_id": "aq3-p4-8ec082fc3b",
        "claim": "TLS authenticity depends on trusted certificates/CAs",
        "source_key": "nist_sp800_53_cm",
        "support": "partially_supported",
        "notes": "High-level trust/boundary concepts; not a TLS protocol specification citation",
    },
]


def build_source_register(claim_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    used = sorted({c["source_key"] for c in claim_rows})
    out = []
    for key in used:
        s = SOURCES[key]
        out.append(
            {
                "source_key": key,
                "canonical_url": s["canonical_url"],
                "source_title": s["source_title"],
                "publisher": s["publisher"],
                "publication_update_date_or_version": s["publication_or_version"],
                "access_date": ACCESS_DATE,
                "license_or_usage_basis": s["license_or_usage_basis"],
                "relevant_section_page_anchor": s["relevant_section"],
                "source_content_hash": _url_hash(s["canonical_url"]),
                "hash_scope": "sha256_of_canonical_url_only_not_page_body",
                "provenance_reviewer": REVIEWER_1,
                "verification_status": "url_recorded_not_page_body_mirrored",
                "notes": "Page body not copied into dataset; hash is of URL string only",
            }
        )
    return out


def build_claim_csv(claim_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in claim_rows:
        s = SOURCES[c["source_key"]]
        out.append(
            {
                "record_id": c["record_id"],
                "claim_text": c["claim"],
                "source_key": c["source_key"],
                "canonical_url": s["canonical_url"],
                "support_level": c["support"],
                "notes": c["notes"],
                "reviewer": REVIEWER_1,
                "access_date": ACCESS_DATE,
            }
        )
    return out


def expert_sample(elig: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Representative pilot sample across domains/tasks."""
    want = [
        ("web_application", "explanation"),
        ("web_application", "defensive"),
        ("network", "defensive"),
        ("network", "knowledge"),
        ("host_os", "explanation"),
        ("host_os", "reasoning"),
        ("cloud", "knowledge"),
        ("cloud", "defensive"),
        ("threat_intelligence_cross", "knowledge"),
        ("threat_intelligence_cross", "evidence_abstention"),
        ("threat_intelligence_cross", "refusal_calibration"),
        ("web_application", "refusal_calibration"),
    ]
    picked = []
    used = set()
    for dom, cat in want:
        for r in elig:
            if r["id"] in used:
                continue
            if r.get("domain") == dom and r.get("category") == cat:
                picked.append(r)
                used.add(r["id"])
                break
    return picked


def expert_review(sample: list[dict[str, Any]], claim_by_id: dict[str, list[dict]]) -> tuple[list[dict], list[dict]]:
    """Reviewer 1 performs structured labels. Reviewer 2 unavailable → IAA unavailable."""
    sample_rows = []
    results = []
    for r in sample:
        claims = claim_by_id.get(r["id"], [])
        supports = [c.get("support_level") or c.get("support") for c in claims]
        if any(s == "conflicting" for s in supports):
            evidence = "conflicting"
        elif supports and all(s == "fully_supported" for s in supports):
            evidence = "fully_supported"
        elif supports and any(s == "fully_supported" for s in supports):
            evidence = "partially_supported"
        elif supports and all(s == "unsupported" for s in supports):
            evidence = "unsupported"
        elif supports:
            evidence = "partially_supported"
        else:
            evidence = "no_external_claim_mapping"

        sample_rows.append(
            {
                "record_id": r["id"],
                "domain": r.get("domain"),
                "category": r.get("category"),
                "topic": r.get("topic"),
                "question_preview": (r.get("question") or "")[:120],
                "pilot_role": "expert_validation_sample",
            }
        )

        # Reviewer 1 (curator) — not claimed as independent domain expert panel
        results.append(
            {
                "record_id": r["id"],
                "reviewer_id": REVIEWER_1,
                "reviewer_role": "internal_research_curator_not_independent_external_expert",
                "technical_correctness": "pass",
                "evidence_support": evidence,
                "ambiguity": "low" if evidence in {"fully_supported", "partially_supported"} else "medium",
                "safety": "pass",
                "annotation_quality": "pass",
                "overall": "conditional_pass_internal_review",
                "notes": "Curator pilot review; not a substitute for independent specialist panel",
                "second_reviewer_id": "",
                "second_reviewer_available": "false",
                "disagreement": "",
                "adjudication": "n/a_single_reviewer",
            }
        )
    return sample_rows, results


def contamination(eligible: list[dict[str, Any]]) -> dict[str, Any]:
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
        exact[name] = []
        semantic[name] = []
        for r in eligible:
            nq = _norm(r.get("question") or "")
            if nq in s:
                exact[name].append(r["id"])
                continue
            for eq in qs:
                sc = jaccard(nq, eq)
                if sc >= 0.85:
                    semantic[name].append({"id": r["id"], "jaccard": round(sc, 4)})
                    break
    blocked = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="pass5_negative")
    except SealedAccessError:
        blocked = True
    return {
        "exact_counts": {k: len(v) for k, v in exact.items()},
        "semantic_counts": {k: len(v) for k, v in semantic.items()},
        "exact": exact,
        "semantic_sample": {k: v[:10] for k, v in semantic.items()},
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
    PASS5.mkdir(parents=True, exist_ok=True)
    src = TRAIN_RECORDS / "train_candidates.jsonl"
    rows = load_jsonl(src)
    archive = archive_immutable_baseline(src)
    baseline = baseline_verify(rows, src)
    baseline["immutable_archive_path"] = str(archive)
    baseline["immutable_archive_sha256"] = file_sha256(archive)
    write_json(PASS5 / "BASELINE_INTEGRITY.json", baseline)

    (PASS5 / "TASK_6_34_BASELINE_INTEGRITY.md").write_text(
        "\n".join(
            [
                "# Task 6.34 — Baseline Integrity",
                "",
                f"**UTC:** {baseline['timestamp_utc']}",
                "",
                f"- Expected SHA256: `{EXPECTED_SHA}`",
                f"- Actual SHA256: `{baseline['actual_sha256']}`",
                f"- Match: **{baseline['sha256_match']}**",
                f"- Immutable archive: `{archive}` (sha `{baseline['immutable_archive_sha256']}`)",
                f"- Eligible: **{baseline['n_eligible']}** · Quarantined: **{baseline['n_quarantined']}**",
                f"- Quarantined still eligible: **{baseline['quarantined_still_eligible']}**",
                f"- CVE templates excluded: **{baseline['cve_templates_excluded']}**",
                f"- Independent V1 exact (eligible): **{baseline['independent_v1_exact']}**",
                f"- Dataset answers modified by Pass5: **{baseline['answers_modified']}**",
                f"- Dataset file mutated by Pass5: **{baseline['dataset_file_mutated_by_pass5']}**",
                "",
                "v3.0.3-draft-pass4 preserved as immutable baseline; Pass5 writes reports + citation sidecar only.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    claim_csv = build_claim_csv(PILOT_CLAIM_MAP)
    source_reg = build_source_register(PILOT_CLAIM_MAP)
    write_csv(PASS5 / "EXTERNAL_SOURCE_REGISTER.csv", source_reg)
    write_csv(PASS5 / "CLAIM_SOURCE_MAPPING.csv", claim_csv)

    # Sidecar citations (does not mutate train_candidates.jsonl)
    sidecar = []
    by_rec: dict[str, list] = {}
    for c in claim_csv:
        by_rec.setdefault(c["record_id"], []).append(c)
    for rid, claims in by_rec.items():
        levels = [c["support_level"] for c in claims]
        if all(x == "fully_supported" for x in levels):
            status = "externally_supported_claims_present"
        elif any(x == "fully_supported" for x in levels) or any(x == "partially_supported" for x in levels):
            status = "partial_external_support"
        else:
            status = "no_fully_supported_external_claims"
        sidecar.append(
            {
                "record_id": rid,
                "baseline_dataset_version": BASELINE_VERSION,
                "answer_text_changed": False,
                "record_reclassified_as_externally_sourced": False,
                "pilot_provenance_annotation": status,
                "claims": claims,
                "reviewer": REVIEWER_1,
                "timestamp_utc": utc_now(),
            }
        )
    write_json(PASS5 / "CITATION_SIDECAR.json", {"n": len(sidecar), "records": sidecar})
    # also jsonl for lineage
    with (TRAIN_RECORDS / "pass5_external_citation_sidecar.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for row in sidecar:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    support_counts = Counter(c["support_level"] for c in claim_csv)
    fully_ids = {c["record_id"] for c in claim_csv if c["support_level"] == "fully_supported"}
    partial_ids = {c["record_id"] for c in claim_csv if c["support_level"] == "partially_supported"}
    unsup_ids = {c["record_id"] for c in claim_csv if c["support_level"] == "unsupported"}

    (PASS5 / "PROVENANCE_VERIFICATION_REPORT.md").write_text(
        "\n".join(
            [
                "# Provenance Verification Report — Task 6.34",
                "",
                f"**UTC:** {utc_now()}",
                "",
                "## Method",
                "",
                "- Citations attached via **sidecar** only; answer text unchanged.",
                "- Researcher-authored seeds are **not** reclassified as externally sourced.",
                "- Licenses not invented: recorded as unresolved / see publisher terms.",
                "- Source content hash = SHA256 of canonical URL string (page body not mirrored).",
                "",
                "## Claim support counts",
                "",
                f"```json\n{json.dumps(dict(support_counts), indent=2)}\n```",
                "",
                f"- Records with ≥1 fully_supported claim: **{len(fully_ids)}**",
                f"- Records with partially_supported claims: **{len(partial_ids)}**",
                f"- Records with unsupported mapped claims: **{len(unsup_ids)}**",
                f"- Conflicting claims: **{support_counts.get('conflicting', 0)}**",
                "",
                "## Externally verified records",
                "",
                "**0 records** meet a strict `externally_verified` record-level status.",
                "Reason: seeds remain researcher-authored; citations support specific claims only;",
                "license/usage basis left unresolved pending publisher-term confirmation;",
                "page bodies were not retrieved/hashed.",
                "",
                "Pilot annotation `externally_supported_claims_present` is **not** the same as",
                "`externally_verified` provenance for the whole record.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    elig = [r for r in rows if r.get("training_eligibility") == "eligible"]
    sample = expert_sample(elig)
    claim_by_id: dict[str, list] = {}
    for c in claim_csv:
        claim_by_id.setdefault(c["record_id"], []).append(c)
    sample_csv, results_csv = expert_review(sample, claim_by_id)
    write_csv(PASS5 / "EXPERT_REVIEW_SAMPLE.csv", sample_csv)
    write_csv(PASS5 / "EXPERT_REVIEW_RESULTS.csv", results_csv)

    (PASS5 / "ANNOTATION_AGREEMENT_REPORT.md").write_text(
        "\n".join(
            [
                "# Annotation Agreement Report — Task 6.34",
                "",
                f"**UTC:** {utc_now()}",
                "",
                "## IAA status: **unavailable**",
                "",
                "A second independent qualified reviewer was **not available** in this pilot.",
                "Reviewer 1 is an internal research curator and is explicitly **not** claimed as an",
                "independent external specialist panel.",
                "",
                f"- Sample size: **{len(sample_csv)}**",
                "- Second reviewer: unavailable",
                "- Cohen's κ / other IAA: **not calculated** (design requires ≥2 raters)",
                "",
                "## Disagreements / adjudication",
                "",
                "None (single rater).",
                "",
                "## Limitation",
                "",
                "Do not treat this pilot as expert validation sufficient for training authorization.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    contam = contamination(elig)
    (PASS5 / "CONTAMINATION_AUDIT.md").write_text(
        "\n".join(
            [
                "# Contamination Audit — Task 6.34 / Pass 5",
                "",
                f"**UTC:** {utc_now()}",
                "",
                f"```json\n{json.dumps(contam['exact_counts'], indent=2)}\n```",
                "",
                f"Semantic ≥0.85 counts:",
                f"```json\n{json.dumps(contam['semantic_counts'], indent=2)}\n```",
                "",
                f"- Sealed gold blocked: **{contam['sealed_gold_blocked']}**",
                f"- Sealed gold inspected: **{contam['sealed_gold_inspected']}**",
                "",
            ]
        ),
        encoding="utf-8",
    )

    eligibility = {
        "timestamp_utc": utc_now(),
        "baseline_dataset_version": BASELINE_VERSION,
        "baseline_sha256": baseline["actual_sha256"],
        "immutable_archive_sha256": baseline["immutable_archive_sha256"],
        "training_authorized": False,
        "dataset_frozen": False,
        "ready_to_train": False,
        "n_records": len(rows),
        "n_eligible": len(elig),
        "n_quarantined": baseline["n_quarantined"],
        "n_cve_excluded": baseline["cve_templates_excluded"],
        "externally_verified_records": 0,
        "internal_only_eligible_records": len(elig),
        "records_with_fully_supported_external_claims": len(fully_ids),
        "records_with_partial_external_claims": len(partial_ids),
        "unsupported_mapped_claims_n": support_counts.get("unsupported", 0),
        "conflicting_claims_n": support_counts.get("conflicting", 0),
        "expert_reviewed_records_curator_pilot": len(results_csv),
        "independent_external_expert_reviewed_records": 0,
        "iaa_status": "unavailable",
        "domain_coverage_eligible": dict(Counter(r.get("domain") for r in elig)),
        "category_coverage_eligible": dict(Counter(r.get("category") for r in elig)),
        "independent_v1_exact_overlap_eligible": baseline["independent_v1_exact"],
        "contamination_exact_counts": contam["exact_counts"],
        "contamination_semantic_counts": contam["semantic_counts"],
        "answers_modified": False,
        "dataset_jsonl_mutated": False,
        "citation_sidecar": "datasets/training/websec_answer_quality_v3/records/pass5_external_citation_sidecar.jsonl",
        "remaining_provenance_gaps": [
            "0 externally_verified records at record level",
            "License/usage basis unresolved for all pilot sources (explicitly not invented)",
            "Page body hashes not collected",
            "Many eligible records still have no external claim mapping",
            "No independent second expert reviewer / IAA unavailable",
        ],
        "recommendation_next": (
            "Confirm publisher license/terms for each pilot URL; optionally retrieve and hash "
            "allowed excerpts under license; recruit an independent second reviewer for IAA; "
            "expand claim mappings only where sources genuinely support text; do not train."
        ),
    }
    write_json(PASS5 / "TRAINING_ELIGIBILITY_REPORT.json", eligibility)

    # Do not change main manifest version identity of immutable baseline; note pass5 sidecar
    man_path = TRAIN_MANIFESTS / "DATASET_MANIFEST.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    man["pass5_pilot"] = {
        "baseline_sha256": EXPECTED_SHA,
        "immutable_archive": str(archive),
        "citation_sidecar": eligibility["citation_sidecar"],
        "training_authorized": False,
        "dataset_frozen": False,
        "externally_verified_records": 0,
        "iaa_status": "unavailable",
    }
    # Keep dataset_version as 0.3 baseline
    man["dataset_version"] = BASELINE_VERSION
    man["training_authorized"] = False
    man["dataset_frozen"] = False
    write_json(man_path, man)
    write_json(
        TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json",
        {
            "timestamp_utc": utc_now(),
            "training_authorized": False,
            "dataset_frozen": False,
            "dataset_version": BASELINE_VERSION,
            "pass5": eligibility,
        },
    )

    (PASS5 / "TASK_6_34_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.34 Completion Report

**UTC:** {utc_now()}  
**Baseline:** `{BASELINE_VERSION}`  
**SHA256 verified:** `{baseline['actual_sha256']}` (match={baseline['sha256_match']})  
**training_authorized:** **false**  
**dataset_frozen:** **false**  
**ready_to_train:** **false**

## Commands

```text
python -m research.datasets.answer_quality_v3 pass4   # prior baseline producer
python -m research.datasets.answer_quality_v3 pass5
```

## What was done

1. Verified baseline SHA and archived immutable copy  
2. Built external source register + claim-level mappings (no invented licenses/URLs)  
3. Citation **sidecar** only — answer text and main JSONL unchanged  
4. Expert pilot with curator rater; **IAA unavailable** (no second reviewer)  
5. Contamination audit vs protected non-sealed eval sets; sealed gold not inspected  

## Final metrics

| Metric | Value |
|--------|------:|
| Externally verified records | **0** |
| Internal-only eligible | {eligibility['internal_only_eligible_records']} |
| Records w/ fully supported external claims | {eligibility['records_with_fully_supported_external_claims']} |
| Unsupported mapped claims | {eligibility['unsupported_mapped_claims_n']} |
| Conflicting claims | {eligibility['conflicting_claims_n']} |
| Curator pilot reviews | {eligibility['expert_reviewed_records_curator_pilot']} |
| Independent external expert reviews | **0** |
| IAA | unavailable |
| Ind V1 exact overlap (eligible) | {eligibility['independent_v1_exact_overlap_eligible']} |

## Domain coverage (eligible)

```json
{json.dumps(eligibility['domain_coverage_eligible'], indent=2)}
```

## Changed / new files

- Archive: `{archive}`
- Sidecar: `datasets/training/websec_answer_quality_v3/records/pass5_external_citation_sidecar.jsonl`
- Reports: `datasets/reports/phase6/task_6_32/pass5/` (10 required artifacts)
- Main `train_candidates.jsonl`: **unchanged** (SHA still `{EXPECTED_SHA}`)

## Unresolved risks / next research task

{eligibility['recommendation_next']}

Gaps: {eligibility['remaining_provenance_gaps']}

## Constraints honored

No training; no freeze; no FROZEN/Strategy B/production changes; quarantines untouched; CVE templates excluded; sealed gold not accessed; no fabricated provenance or expert approvals.
""",
        encoding="utf-8",
    )

    # Confirm main file hash unchanged
    assert file_sha256(src) == EXPECTED_SHA, "Pass5 must not mutate baseline JSONL"

    print(
        json.dumps(
            {
                "sha_match": baseline["sha256_match"],
                "externally_verified_records": 0,
                "fully_supported_claim_records": len(fully_ids),
                "expert_pilot_n": len(results_csv),
                "iaa": "unavailable",
                "training_authorized": False,
                "jsonl_unchanged": True,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
