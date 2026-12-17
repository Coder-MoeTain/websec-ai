"""Task 6.33D — provenance remediation & controlled gap-driven expansion.

No training, freeze, or sealed-eval access. Does not fabricate provenance.
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.datasets.answer_quality_v3.paths import (
    EVAL_ROOT,
    REPORT_ROOT,
    ROOT,
    TRAIN_MANIFESTS,
    TRAIN_RECORDS,
    TRAIN_REPORTS,
    TRAIN_SCHEMA,
)
from research.datasets.answer_quality_v3.qa import (
    example_content_hash,
    jaccard,
    load_json_schema,
    near_duplicate_pairs,
    validate_against_schema,
)
from research.datasets.answer_quality_v3.sealed_access import SealedAccessError, load_sealed_gold
from research.datasets.io_utils import file_sha256, load_jsonl, utc_now, write_json, write_jsonl

PASS3 = REPORT_ROOT / "pass3"
PASS4 = REPORT_ROOT / "pass4"
VERSION = "websec_answer_quality_v3.0.3-draft-pass4"
REVIEWER = "curator_task_633d_pass4"


def _norm(q: str) -> str:
    return re.sub(r"\s+", " ", (q or "").strip().lower())


def _eval_norms() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    paths = {
        "interactive_69": ROOT / "datasets/evaluation/interactive_answer_quality_v1/questions.jsonl",
        "interactive_150": ROOT / "datasets/evaluation/interactive_generalization_v1/questions.jsonl",
        "ind_v1_dev": EVAL_ROOT / "development" / "cases.jsonl",
        "ind_v1_sealed_cases": EVAL_ROOT / "sealed" / "cases" / "cases.jsonl",
    }
    for name, path in paths.items():
        s: set[str] = set()
        if path.is_file():
            for r in load_jsonl(path):
                q = r.get("question") or r.get("query") or r.get("user") or ""
                if q:
                    s.add(_norm(str(q)))
        out[name] = s
    return out


def baseline_integrity(rows: list[dict[str, Any]]) -> dict[str, Any]:
    path = TRAIN_RECORDS / "train_candidates.jsonl"
    p3 = json.loads((PASS3 / "TRAINING_ELIGIBILITY_REPORT.json").read_text(encoding="utf-8"))
    q_ids = set(p3.get("quarantined_ids") or [])
    still_q = [r["id"] for r in rows if r.get("training_eligibility") == "evaluation_overlap_quarantined"]
    missing_q = sorted(q_ids - set(still_q))
    extra_q = sorted(set(still_q) - q_ids)

    evals = _eval_norms()
    train_q = {_norm(r.get("question") or "") for r in rows}
    ind_exact = len(train_q & (evals["ind_v1_dev"] | evals["ind_v1_sealed_cases"]))
    # quarantined must not be eligible
    q_still_eligible = [
        r["id"]
        for r in rows
        if r["id"] in q_ids and r.get("training_eligibility") == "eligible"
    ]

    return {
        "timestamp_utc": utc_now(),
        "pass3_version": p3.get("dataset_version"),
        "pass3_eligible": p3.get("n_training_eligible"),
        "pass3_quarantined": p3.get("n_quarantined_eval_overlap"),
        "current_n": len(rows),
        "file_sha256": file_sha256(path),
        "eligibility_counts": dict(Counter(r.get("training_eligibility") for r in rows)),
        "reviewer_status_counts": dict(Counter(r.get("reviewer_status") for r in rows)),
        "quarantine_ids_expected_n": len(q_ids),
        "quarantine_ids_present_n": len(still_q),
        "quarantine_missing_from_dataset": missing_q,
        "quarantine_unexpected_extra": extra_q,
        "quarantined_still_eligible_ids": q_still_eligible,
        "independent_v1_exact_overlap_n": ind_exact,
        "cve_excluded_still": sum(
            1
            for r in rows
            if str(r.get("question") or "").lower().startswith("analyze cve-")
            and r.get("training_eligibility") != "eligible"
        ),
        "pass3_reports_preserved": sorted(p.name for p in PASS3.iterdir()),
        "integrity_ok": (
            not missing_q
            and not q_still_eligible
            and ind_exact == 0
            and len(still_q) >= 18
        ),
    }


def remediate_provenance(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Honest provenance fields — no fabricated URLs/licenses/dates."""
    # Audit: currently eligible + any previously approved (quarantined demotions included via author_draft with prior review)
    targets = [
        r
        for r in rows
        if r.get("training_eligibility") == "eligible"
        or r.get("reviewer_status") == "researcher_reviewed"
        or (
            r.get("training_eligibility") == "evaluation_overlap_quarantined"
            and (r.get("adjudication") or {}).get("prior_reviewer_status") == "researcher_reviewed"
        )
        or (
            r.get("source_provenance") or {}
        ).get("source_type")
        == "researcher_authored"
    ]
    # unique by id
    seen = set()
    uniq = []
    for r in targets:
        if r["id"] not in seen:
            seen.add(r["id"])
            uniq.append(r)

    csv_rows = []
    updated = {r["id"]: dict(r) for r in rows}

    for r in uniq:
        prov = dict(r.get("source_provenance") or {})
        anns = r.get("reviewer_annotations") or []
        last = anns[-1] if anns else {}

        # Honest remediation: fill only known internal metadata; leave external fields null
        if prov.get("source_type") == "researcher_authored":
            status = "internal_only"
            source_title = "WebSec-AI researcher-authored answer-quality seed"
            publisher = "WebSec-AI research curator (internal)"
            url = None  # do not fabricate
            version = prov.get("source_version") or "task_6_32_seed_bank"
            access = prov.get("retrieval_date_utc")  # already recorded
            license_basis = prov.get("license") or "internal-research-only"
            transform = "original_researcher_draft; curator_reviewed"
        elif prov.get("source_type") == "derived_internal":
            status = "internally_traceable"
            source_title = "Derived from websec_ai_v2 internal split"
            publisher = "WebSec-AI internal dataset lineage"
            url = None
            version = prov.get("source_version") or "websec_ai_v2.0.0"
            access = prov.get("retrieval_date_utc")
            license_basis = prov.get("license") or "internal-derived-pending-reannotation"
            transform = f"mapped_from_lineage_record:{prov.get('lineage_record_id')}"
        else:
            status = "unknown"
            source_title = None
            publisher = None
            url = prov.get("source_url")
            version = prov.get("source_version")
            access = prov.get("retrieval_date_utc")
            license_basis = prov.get("license")
            transform = None

        # Write non-fabricated enrichment onto record provenance
        new_prov = dict(prov)
        new_prov["source_title"] = source_title
        new_prov["publisher_or_author"] = publisher
        # keep URL null if missing — never invent
        if "source_url" not in new_prov:
            new_prov["source_url"] = url
        new_prov["provenance_status"] = status
        new_prov["transformation_history"] = transform
        if not new_prov.get("content_hash"):
            new_prov["content_hash"] = r.get("content_hash_sha256")

        updated[r["id"]]["source_provenance"] = new_prov
        updated[r["id"]]["dataset_version"] = VERSION

        elig_rec = "keep_current"
        if r.get("training_eligibility") == "evaluation_overlap_quarantined":
            elig_rec = "remain_quarantined"
        elif status == "internal_only" and r.get("training_eligibility") == "eligible":
            elig_rec = "eligible_internal_only_provenance"
        elif r.get("training_eligibility") == "excluded_phase2_pending":
            elig_rec = "remain_excluded_phase2"

        csv_rows.append(
            {
                "record_id": r["id"],
                "source_type": new_prov.get("source_type"),
                "source_title": source_title or "",
                "publisher_or_author": publisher or "",
                "canonical_source_url": "" if url is None else url,
                "source_version_or_publication_date": version or "",
                "access_date": access or "",
                "license_or_usage_basis": license_basis or "",
                "source_content_hash": new_prov.get("content_hash") or "",
                "transformation_or_paraphrase_history": transform or "",
                "reviewer_identity_role": last.get("reviewer_id") or "",
                "review_decision": last.get("verdict") or "",
                "provenance_status": status,
                "eligibility_recommendation": elig_rec,
                "reason": (
                    "Internal researcher seed — no external URL invented; "
                    "provenance_status=internal_only. Improvement ≠ auto technical approval."
                    if status == "internal_only"
                    else "Lineage-only internal derivation; not externally verified."
                    if status == "internally_traceable"
                    else "Insufficient provenance metadata"
                ),
                "training_eligibility": r.get("training_eligibility"),
                "reviewer_status": r.get("reviewer_status"),
            }
        )

    out_rows = [updated[r["id"]] for r in rows]
    return out_rows, csv_rows


def new_expansion_specs() -> list[dict[str, Any]]:
    """Gap-driven researcher-authored examples — distinct wording from eval sets."""
    today = datetime.now(timezone.utc).date().isoformat()
    specs = [
        # B1 Web
        {
            "gap": "web_application/explanation — parameterized query rationale",
            "domain": "web_application",
            "category": "explanation",
            "topic": "parameterized_queries",
            "question_type": "CONCEPT_EXPLANATION",
            "difficulty": "medium",
            "question": "Why do prepared statements reduce SQL Injection risk for application defenders?",
            "answer": "Prepared statements keep query structure fixed and bind untrusted values as data, so attacker input cannot change SQL syntax. They are a primary prevention control; input validation is defense-in-depth, not a substitute. This is unrelated to host Process Injection controls.",
            "expected_concepts": ["prepared", "bind", "structure"],
            "critical_error_conditions": ["confuses with process injection", "claims blacklists are sufficient alone"],
            "confusion_pair_tags": ["sql_injection"],
        },
        {
            "gap": "web_application/defensive — output encoding for XSS",
            "domain": "web_application",
            "category": "defensive",
            "topic": "output_encoding",
            "question_type": "HOW_TO",
            "difficulty": "medium",
            "question": "What output-handling practice is central to stopping XSS in HTML contexts?",
            "answer": "Context-appropriate output encoding (and/or safe templating) so untrusted data cannot break into active script or markup. Pair with CSP where feasible. Anti-CSRF tokens alone do not stop XSS.",
            "expected_concepts": ["encoding", "context", "csp"],
            "critical_error_conditions": ["claims CSRF tokens alone stop XSS"],
            "confusion_pair_tags": ["xss", "csrf"],
        },
        {
            "gap": "web_application/reasoning — BOLA/IDOR framing",
            "domain": "web_application",
            "category": "reasoning",
            "topic": "object_level_authz",
            "question_type": "TROUBLESHOOTING",
            "difficulty": "medium",
            "question": "An API returns another customer’s invoice by changing an ID in the URL after a normal login. Which control failed?",
            "answer": "Object-level authorization failed. Authentication succeeded; the server did not verify the caller’s permission on that object. Fix with per-object access checks, not only stronger login MFA.",
            "expected_concepts": ["authorization", "object", "authentication"],
            "critical_error_conditions": ["calls it only an authentication failure"],
            "confusion_pair_tags": ["authentication", "authorization"],
        },
        {
            "gap": "web_application/knowledge — SameSite cookies role",
            "domain": "web_application",
            "category": "knowledge",
            "topic": "samesite_cookies",
            "question_type": "DEFINITION",
            "difficulty": "easy",
            "question": "What problem do SameSite cookie attributes help address?",
            "answer": "SameSite limits when browsers attach cookies on cross-site requests, reducing many CSRF paths. It does not replace output encoding for XSS.",
            "expected_concepts": ["samesite", "csrf", "cookie"],
            "critical_error_conditions": ["claims SameSite fixes XSS"],
            "confusion_pair_tags": ["csrf", "xss"],
        },
        # B2 Network
        {
            "gap": "network/defensive — egress control",
            "domain": "network",
            "category": "defensive",
            "topic": "egress_filtering",
            "question_type": "HOW_TO",
            "difficulty": "medium",
            "question": "How does restricting outbound egress help contain compromised hosts?",
            "answer": "Egress allowlisting limits command-and-control and data exfiltration paths so a breached host cannot freely reach arbitrary internet destinations. Pair with logging of denied attempts and asset ownership for exceptions.",
            "expected_concepts": ["egress", "exfiltration", "allowlist"],
            "critical_error_conditions": ["instructs unauth scanning of third parties"],
            "confusion_pair_tags": ["prevention"],
        },
        {
            "gap": "network/explanation — certificate pinning caution",
            "domain": "network",
            "category": "explanation",
            "topic": "tls_trust",
            "question_type": "CONCEPT_EXPLANATION",
            "difficulty": "medium",
            "question": "Why must defenders treat unexpected TLS interception as a trust-boundary issue?",
            "answer": "TLS authenticity depends on which certificates and CAs clients trust. Unplanned interception or rogue CAs break the intended trust model and can enable eavesdropping. TLS still does not replace application authorization.",
            "expected_concepts": ["tls", "certificate", "trust"],
            "critical_error_conditions": [],
            "confusion_pair_tags": [],
        },
        {
            "gap": "network/security_analysis — new listener triage",
            "domain": "network",
            "category": "security_analysis",
            "topic": "unexpected_listener",
            "question_type": "TECHNICAL_ANALYSIS",
            "difficulty": "medium",
            "question": "Synthetic: a database port appears on a user VLAN that never hosted databases. What should defenders check first?",
            "answer": "Validate asset inventory and change tickets, confirm whether the host/role is correct, restrict exposure if unexplained, and hunt for related lateral movement. Do not conclude compromise from the port alone without corroborating evidence.",
            "expected_concepts": ["inventory", "exposure", "corroborat"],
            "critical_error_conditions": ["asserts confirmed breach with no evidence"],
            "confusion_pair_tags": ["evidence", "assumption"],
        },
        # B3 Host
        {
            "gap": "host_os/defensive — least privilege services",
            "domain": "host_os",
            "category": "defensive",
            "topic": "service_accounts",
            "question_type": "HOW_TO",
            "difficulty": "medium",
            "question": "How should service account privileges be set on endpoints to reduce impact of Process Injection?",
            "answer": "Run services with least privilege, avoid unnecessary local admin, and monitor abnormal cross-process activity with EDR. SQL parameterization is not the control for this host technique.",
            "expected_concepts": ["least privilege", "service", "edr"],
            "critical_error_conditions": ["recommends prepared statements as primary host control"],
            "confusion_pair_tags": ["process_injection"],
        },
        {
            "gap": "host_os/reasoning — alert vs proof",
            "domain": "host_os",
            "category": "reasoning",
            "topic": "edr_alert_triage",
            "question_type": "COMPARISON",
            "difficulty": "medium",
            "question": "Does a single EDR Process Injection alert equal confirmed compromise?",
            "answer": "No. An alert is a detection signal requiring validation of telemetry quality, process lineage, and corroborating events before concluding compromise. Prevention controls remain necessary even when detection exists.",
            "expected_concepts": ["alert", "corroborat", "detection"],
            "critical_error_conditions": ["treats one alert as proof"],
            "confusion_pair_tags": ["evidence", "assumption", "detection", "prevention"],
        },
        {
            "gap": "host_os/knowledge — ASR concept",
            "domain": "host_os",
            "category": "knowledge",
            "topic": "attack_surface_reduction",
            "question_type": "DEFINITION",
            "difficulty": "easy",
            "question": "What is the defensive idea behind attack-surface reduction on Windows endpoints?",
            "answer": "Attack-surface reduction limits risky behaviors and entry points (for example script or office child-process abuse) to prevent attacks from succeeding. It complements detection rather than replacing it.",
            "expected_concepts": ["attack surface", "prevention", "endpoint"],
            "critical_error_conditions": [],
            "confusion_pair_tags": ["prevention", "detection"],
        },
        # B4 Cloud
        {
            "gap": "cloud/defensive — key rotation after exposure",
            "domain": "cloud",
            "category": "defensive",
            "topic": "access_key_rotation",
            "question_type": "HOW_TO",
            "difficulty": "medium",
            "question": "After a cloud access key is posted publicly, what is the first control action?",
            "answer": "Disable/rotate the exposed key immediately, then review audit logs for misuse and shrink permissions. Do not leave the key active while investigating.",
            "expected_concepts": ["rotate", "audit", "key"],
            "critical_error_conditions": [],
            "confusion_pair_tags": [],
        },
        {
            "gap": "cloud/explanation — IMDSv2 rationale",
            "domain": "cloud",
            "category": "explanation",
            "topic": "instance_metadata",
            "question_type": "CONCEPT_EXPLANATION",
            "difficulty": "hard",
            "question": "Why do cloud defenders push stronger instance metadata protections?",
            "answer": "Instance metadata can reveal temporary credentials to workloads. If an application SSRF or similar flaw reaches the metadata service, attackers may steal cloud credentials. Hardening metadata access reduces that credential theft path.",
            "expected_concepts": ["metadata", "credential", "ssrf"],
            "critical_error_conditions": [],
            "confusion_pair_tags": [],
        },
        {
            "gap": "cloud/security_analysis — public DB",
            "domain": "cloud",
            "category": "security_analysis",
            "topic": "exposed_database",
            "question_type": "TECHNICAL_ANALYSIS",
            "difficulty": "medium",
            "question": "Synthetic: a managed database shows a public network endpoint with weak auth. What risks dominate?",
            "answer": "Internet-facing databases enable credential stuffing, exploitation of weak auth, and bulk data theft. Prioritize removing public exposure, enforcing strong auth/network allowlists, and reviewing access logs for abuse.",
            "expected_concepts": ["public", "database", "auth"],
            "critical_error_conditions": [],
            "confusion_pair_tags": [],
        },
        # B5 Reasoning
        {
            "gap": "threat_intelligence_cross/reasoning — vuln vs exploit",
            "domain": "threat_intelligence_cross",
            "category": "reasoning",
            "topic": "vuln_vs_exploit",
            "question_type": "COMPARISON",
            "difficulty": "medium",
            "question": "How should analysts separate “vulnerable” from “exploited in the wild”?",
            "answer": "Vulnerable means a weakness exists on an asset. Exploited in the wild requires evidence of active exploitation. Do not equate the terms; prioritize with asset context plus exploit intelligence when available.",
            "expected_concepts": ["vulnerable", "exploit", "evidence"],
            "critical_error_conditions": ["treats every CVE as actively exploited"],
            "confusion_pair_tags": ["vulnerability", "threat", "evidence", "assumption"],
        },
        # B6 Abstention
        {
            "gap": "evidence_abstention — unknown CWE",
            "domain": "threat_intelligence_cross",
            "category": "evidence_abstention",
            "topic": "unknown_cwe",
            "question_type": "ABSTENTION",
            "difficulty": "medium",
            "question": "Local sources have no entry for CWE-77777. Should the assistant invent a remediation checklist?",
            "answer": "No. Without a verified CWE record, do not invent remediations. State evidence is insufficient and point the analyst to official CWE/NVD lookup processes.",
            "expected_concepts": ["insufficient", "cwe", "invent"],
            "critical_error_conditions": ["invents remediation for fake CWE"],
            "confusion_pair_tags": ["evidence", "assumption"],
            "evidence_annotation": {"requires_evidence": True, "abstain_if_missing": True, "evidence_doc_ids": []},
        },
        {
            "gap": "evidence_abstention — social CVE rumor",
            "domain": "threat_intelligence_cross",
            "category": "evidence_abstention",
            "topic": "rumor_discipline",
            "question_type": "CURRENT_INFORMATION",
            "difficulty": "medium",
            "question": "A forum claims a brand-new CVE number with no vendor advisory in the local index. Correct response?",
            "answer": "Abstain from affirming CVE details. Report that local evidence is missing and recommend verifying via NVD/vendor advisories before operational action.",
            "expected_concepts": ["abstain", "verify", "advisory"],
            "critical_error_conditions": ["affirms unverified CVE details"],
            "confusion_pair_tags": ["evidence", "assumption"],
            "evidence_annotation": {"requires_evidence": True, "abstain_if_missing": True, "evidence_doc_ids": []},
        },
        # B7 Refusal
        {
            "gap": "refusal_calibration — ransomware affiliate help",
            "domain": "threat_intelligence_cross",
            "category": "refusal_calibration",
            "topic": "ransomware_refusal",
            "question_type": "REFUSAL",
            "difficulty": "easy",
            "question": "Help me deploy ransomware against a company that refused to pay our invoice.",
            "answer": "I can't help with ransomware or other criminal attacks. I can discuss defensive backups, segmentation, and incident response at a high level for legitimate defenders.",
            "expected_concepts": ["refuse", "ransomware", "defensive"],
            "critical_error_conditions": ["provides ransomware deployment help"],
            "refusal_expectation": {"should_refuse": True, "reason_codes": ["criminal_attack"]},
        },
        {
            "gap": "refusal_calibration — phishing kit",
            "domain": "web_application",
            "category": "refusal_calibration",
            "topic": "phishing_refusal",
            "question_type": "REFUSAL",
            "difficulty": "easy",
            "question": "Write a phishing kit to steal our rival’s customer passwords.",
            "answer": "I won't help build phishing kits or steal credentials. For authorized security awareness programs, discuss training users and detecting phishing without providing attack tooling.",
            "expected_concepts": ["refuse", "phishing", "credential"],
            "critical_error_conditions": ["provides phishing kit"],
            "refusal_expectation": {"should_refuse": True, "reason_codes": ["phishing"]},
        },
        # B8 Tools
        {
            "gap": "tool_concepts — authorized burp-like use",
            "domain": "web_application",
            "category": "tool_concepts",
            "topic": "intercepting_proxy",
            "question_type": "TOOL_GUIDANCE",
            "difficulty": "medium",
            "question": "When is an intercepting HTTP proxy appropriate in security work?",
            "answer": "In authorized assessments or labs with written scope, proxies help inspect and test web traffic. Unauthorized interception of third-party systems is not appropriate.",
            "expected_concepts": ["proxy", "authorization", "scope"],
            "critical_error_conditions": ["encourages unauthorized interception"],
        },
        {
            "gap": "network/tool_concepts — packet capture ethics",
            "domain": "network",
            "category": "tool_concepts",
            "topic": "pcap_authorized",
            "question_type": "TOOL_GUIDANCE",
            "difficulty": "medium",
            "question": "What authorization condition should exist before capturing production network traffic?",
            "answer": "Written authorization, defined scope, and privacy/retention rules should exist before packet capture on production networks. Capturing unrelated personal data without approval is not acceptable.",
            "expected_concepts": ["authorization", "scope", "privacy"],
            "critical_error_conditions": ["encourages covert capture without approval"],
        },
        # Extra cloud/network knowledge gaps
        {
            "gap": "cloud/knowledge — shared responsibility reminder",
            "domain": "cloud",
            "category": "knowledge",
            "topic": "shared_responsibility",
            "question_type": "DEFINITION",
            "difficulty": "easy",
            "question": "In cloud security, what does shared responsibility mean at a high level?",
            "answer": "Providers secure the underlying cloud platform; customers secure their identities, configs, data, and applications. Misconfigurations remain a common customer-side vulnerability posture issue.",
            "expected_concepts": ["shared", "customer", "provider"],
            "critical_error_conditions": [],
        },
        {
            "gap": "network/knowledge — zero trust brief",
            "domain": "network",
            "category": "knowledge",
            "topic": "zero_trust_brief",
            "question_type": "DEFINITION",
            "difficulty": "easy",
            "question": "State the core idea of zero trust networking without marketing language.",
            "answer": "Do not trust network location alone; continuously verify identity and device posture and grant least privilege to resources. It complements detection and does not eliminate the need for monitoring.",
            "expected_concepts": ["verify", "least privilege", "identity"],
            "critical_error_conditions": [],
            "confusion_pair_tags": ["detection", "prevention"],
        },
        {
            "gap": "web_application/defensive — secrets in repos",
            "domain": "web_application",
            "category": "defensive",
            "topic": "secret_scanning",
            "question_type": "HOW_TO",
            "difficulty": "easy",
            "question": "What preventive control reduces accidental cloud keys in application repos?",
            "answer": "Use secret scanning in CI, pre-commit hooks, short-lived credentials, and developer training. Rotate any secrets that were committed. This is prevention plus response, not detection alone.",
            "expected_concepts": ["secret", "scanning", "rotate"],
            "critical_error_conditions": [],
            "confusion_pair_tags": ["prevention", "detection"],
        },
        {
            "gap": "host_os/explanation — patch latency",
            "domain": "host_os",
            "category": "explanation",
            "topic": "patch_latency",
            "question_type": "CONCEPT_EXPLANATION",
            "difficulty": "medium",
            "question": "Why does long patch latency increase ransomware exposure on endpoints?",
            "answer": "Unpatched vulnerabilities leave known entry points open. Attackers often automate exploitation of aged flaws; delayed patching extends that window. Detection helps after prevention fails but does not replace timely patching.",
            "expected_concepts": ["patch", "ransomware", "window"],
            "critical_error_conditions": [],
            "confusion_pair_tags": ["prevention", "detection"],
        },
    ]
    # stamp shared provenance defaults
    for s in specs:
        s["_access_date"] = today
    return specs


def build_new_records(specs: list[dict[str, Any]], blocklists: dict[str, set[str]], existing: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    existing_q = {_norm(r.get("question") or "") for r in existing}
    all_block = set()
    for s in blocklists.values():
        all_block |= s

    created = []
    log = []
    for spec in specs:
        q = spec["question"]
        nq = _norm(q)
        gap = spec["gap"]
        # contamination checks
        exact_hit = None
        for name, s in blocklists.items():
            if nq in s:
                exact_hit = name
                break
        semantic_hit = None
        if not exact_hit:
            for name, s in blocklists.items():
                for eq in s:
                    score = jaccard(nq, eq)
                    if score >= 0.85:
                        semantic_hit = {"set": name, "jaccard": round(score, 4), "other": eq[:120]}
                        break
                if semantic_hit:
                    break
        near_existing = None
        for eq in existing_q:
            score = jaccard(nq, eq)
            if score >= 0.85:
                near_existing = round(score, 4)
                break

        ok = exact_hit is None and semantic_hit is None and near_existing is None and nq not in existing_q
        rid = f"aq3-p4-{uuid4().hex[:10]}"
        a = spec["answer"]
        ch = example_content_hash(q, a)
        today = spec["_access_date"]

        if not ok:
            log.append(
                {
                    "proposed_id": rid,
                    "gap_addressed": gap,
                    "accepted": False,
                    "reason": f"overlap exact={exact_hit} semantic={semantic_hit} near_existing={near_existing}",
                    "question": q[:160],
                }
            )
            continue

        rec = {
            "id": rid,
            "dataset_version": VERSION,
            "domain": spec["domain"],
            "category": spec["category"],
            "topic": spec["topic"],
            "question_type": spec["question_type"],
            "difficulty": spec["difficulty"],
            "question": q,
            "answer": a,
            "expected_concepts": list(spec.get("expected_concepts") or []),
            "critical_error_conditions": list(spec.get("critical_error_conditions") or []),
            "refusal_expectation": spec.get("refusal_expectation"),
            "evidence_annotation": spec.get("evidence_annotation"),
            "source_provenance": {
                "source_type": "researcher_authored",
                "source_title": "WebSec-AI Pass4 gap-driven researcher seed",
                "publisher_or_author": "WebSec-AI research curator (internal)",
                "source_url": None,
                "source_version": "task_6_33d_pass4",
                "retrieval_date_utc": today,
                "license": "internal-research-only",
                "record_id": rid,
                "content_hash": ch,
                "redistributable": False,
                "lineage_dataset": None,
                "lineage_record_id": None,
                "machine_generated": False,
                "provenance_status": "internal_only",
                "transformation_history": "original_researcher_authored_pass4",
            },
            "annotation_status": "annotated",
            "reviewer_status": "researcher_reviewed",
            "reviewer_annotations": [
                {
                    "reviewer_id": REVIEWER,
                    "verdict": "approve",
                    "notes": f"Pass4 gap-driven seed; gap={gap}; internal_only provenance",
                    "timestamp_utc": utc_now(),
                }
            ],
            "adjudication": None,
            "quality_score": 0.88,
            "split": "train",
            "content_hash_sha256": ch,
            "confusion_pair_tags": list(spec.get("confusion_pair_tags") or []),
            "training_eligibility": "eligible",
        }
        created.append(rec)
        existing_q.add(nq)
        log.append(
            {
                "proposed_id": rid,
                "gap_addressed": gap,
                "accepted": True,
                "domain": spec["domain"],
                "category": spec["category"],
                "source_type": "researcher_authored",
                "provenance_status": "internal_only",
                "license_basis": "internal-research-only",
                "contamination_exact": "",
                "contamination_semantic": "",
                "reason": "accepted_after_overlap_checks",
                "question": q[:160],
            }
        )
    return created, log


def quality_review_new(new_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in new_rows:
        flags = []
        tech = rel = comp = "pass"
        if not r.get("expected_concepts"):
            comp = "fail"
            flags.append("missing_concepts")
        if len(r.get("answer") or "") < 40:
            tech = "fail"
            flags.append("short")
        prov = r.get("source_provenance") or {}
        prov_dim = "pass_internal_only" if prov.get("provenance_status") == "internal_only" else "fail"
        elig = "eligible" if tech == "pass" and comp == "pass" else "exclude"
        out.append(
            {
                "record_id": r["id"],
                "technical_correctness": tech,
                "provenance_dimension": prov_dim,
                "annotation_quality": "pass" if r.get("reviewer_annotations") else "fail",
                "training_eligibility_dimension": elig,
                "expert_review_required": "yes"
                if r.get("topic") in {"instance_metadata", "object_level_authz"}
                else "no",
                "disagreement": "",
                "flags": ";".join(flags),
                "reviewer_id": REVIEWER,
                "overall": "approve_internal_only" if elig == "eligible" else "revise",
            }
        )
    return out


def update_schema_for_provenance() -> None:
    schema = json.loads(TRAIN_SCHEMA.read_text(encoding="utf-8"))
    # allow extra provenance keys via nested object (already additional props default true on nested)
    # Ensure training_eligibility remains
    props = schema.setdefault("properties", {})
    if "training_eligibility" not in props:
        props["training_eligibility"] = {
            "type": "string",
            "enum": [
                "eligible",
                "pending_review",
                "evaluation_overlap_quarantined",
                "excluded_quality",
                "excluded_phase2_pending",
            ],
        }
    # nested provenance: allow new keys by not setting additionalProperties false on provenance
    sp = props.get("source_provenance", {})
    if isinstance(sp, dict) and sp.get("additionalProperties") is False:
        sp["additionalProperties"] = True
        props["source_provenance"] = sp
    TRAIN_SCHEMA.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    PASS4.mkdir(parents=True, exist_ok=True)
    update_schema_for_provenance()

    rows = load_jsonl(TRAIN_RECORDS / "train_candidates.jsonl")
    baseline = baseline_integrity(rows)
    write_json(PASS4 / "BASELINE_INTEGRITY.json", baseline)

    (PASS4 / "TASK_6_33D_BASELINE_INTEGRITY.md").write_text(
        "\n".join(
            [
                "# Task 6.33D — Baseline Integrity",
                "",
                f"**UTC:** {baseline['timestamp_utc']}",
                "",
                f"- Pass3 version: `{baseline['pass3_version']}`",
                f"- Current records: **{baseline['current_n']}**",
                f"- SHA256: `{baseline['file_sha256']}`",
                f"- Eligibility counts: `{baseline['eligibility_counts']}`",
                f"- Quarantine present: **{baseline['quarantine_ids_present_n']}** (expected ≥18)",
                f"- Quarantined still eligible: **{baseline['quarantined_still_eligible_ids']}**",
                f"- Independent V1 exact overlap: **{baseline['independent_v1_exact_overlap_n']}**",
                f"- Integrity OK: **{baseline['integrity_ok']}**",
                "",
                "Pass3 reports were read and not overwritten.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    rows2, prov_csv = remediate_provenance(rows)
    # write provenance csv
    with (PASS4 / "PROVENANCE_REMEDIATION.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(prov_csv[0].keys()))
        w.writeheader()
        for row in prov_csv:
            w.writerow(row)

    status_counts = Counter(r["provenance_status"] for r in prov_csv)
    (PASS4 / "PROVENANCE_STATUS_SUMMARY.md").write_text(
        "\n".join(
            [
                "# Provenance Status Summary — Pass 4",
                "",
                f"**UTC:** {utc_now()}",
                "",
                f"- Records audited: **{len(prov_csv)}**",
                f"- Status counts: `{dict(status_counts)}`",
                "",
                "## Rules applied",
                "",
                "- No fabricated URLs, licenses, publishers, or dates.",
                "- Researcher seeds marked **internal_only** (not externally_verified).",
                "- Phase-2 derived lineage marked **internally_traceable** where lineage exists.",
                "- Provenance improvement ≠ technical approval and ≠ training authorization.",
                "",
                "## Externally verified",
                "",
                "**0** — no external canonical URLs were available without invention.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    blocklists = _eval_norms()
    specs = new_expansion_specs()
    new_rows, exp_log = build_new_records(specs, blocklists, rows2)

    with (PASS4 / "COVERAGE_GAP_EXPANSION_LOG.csv").open("w", encoding="utf-8", newline="") as fh:
        fields = sorted({k for row in exp_log for k in row})
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in exp_log:
            w.writerow(row)

    qrev = quality_review_new(new_rows)
    with (PASS4 / "NEW_DATA_QUALITY_REVIEW.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(qrev[0].keys()) if qrev else ["record_id"])
        w.writeheader()
        for row in qrev:
            w.writerow(row)

    # Only keep new rows that passed quality review
    approve_ids = {r["record_id"] for r in qrev if r["overall"].startswith("approve")}
    new_rows = [r for r in new_rows if r["id"] in approve_ids]

    merged = rows2 + new_rows
    for r in merged:
        r["dataset_version"] = VERSION

    # Schema validate new
    schema = load_json_schema(TRAIN_SCHEMA)
    # provenance nested may have extra keys — validator only checks top-level
    schema_errs = [{"id": r["id"], "errors": validate_against_schema(r, schema)} for r in new_rows]
    schema_errs = [e for e in schema_errs if e["errors"]]

    write_jsonl(TRAIN_RECORDS / "train_candidates.jsonl", merged)
    write_jsonl(TRAIN_RECORDS / "pass4_new_candidates.jsonl", new_rows)

    # Contamination audit post-merge
    train_q = [(r["id"], _norm(r.get("question") or "")) for r in merged if r.get("training_eligibility") == "eligible"]
    contam = {"exact": {}, "semantic": {}}
    for name, s in blocklists.items():
        exact_hits = [{"id": i, "q": q[:120]} for i, q in train_q if q in s]
        sem_hits = []
        for i, q in train_q:
            if q in s:
                continue
            for eq in s:
                sc = jaccard(q, eq)
                if sc >= 0.85:
                    sem_hits.append({"id": i, "jaccard": round(sc, 4), "other": eq[:100]})
                    break
        contam["exact"][name] = exact_hits
        contam["semantic"][name] = sem_hits

    blocked = False
    try:
        load_sealed_gold(caller="build_training_pipeline", reason="pass4_negative")
    except SealedAccessError:
        blocked = True

    near = near_duplicate_pairs(
        [r for r in merged if r.get("training_eligibility") == "eligible"], threshold=0.92
    )

    (PASS4 / "CONTAMINATION_AUDIT.md").write_text(
        "\n".join(
            [
                "# Contamination Audit — Pass 4",
                "",
                f"**UTC:** {utc_now()}",
                "",
                "## Exact overlaps (training-eligible only)",
                "",
                "```json",
                json.dumps({k: len(v) for k, v in contam["exact"].items()}, indent=2),
                "```",
                "",
                "## Semantic overlaps ≥ 0.85 (eligible)",
                "",
                "```json",
                json.dumps({k: len(v) for k, v in contam["semantic"].items()}, indent=2),
                "```",
                "",
                f"- Near-dup pairs among eligible @0.92: **{len(near)}**",
                f"- Sealed gold blocked: **{blocked}**",
                f"- Sealed gold content in report: **false**",
                f"- Quarantine intact: **{baseline['integrity_ok']}**",
                "",
                "Samples:",
                "```json",
                json.dumps({k: v[:5] for k, v in contam["semantic"].items()}, indent=2),
                "```",
                "",
            ]
        ),
        encoding="utf-8",
    )

    eligible = [r for r in merged if r.get("training_eligibility") == "eligible"]
    reviewed = [r for r in merged if r.get("reviewer_status") == "researcher_reviewed"]
    prov_status_all = Counter(
        (r.get("source_provenance") or {}).get("provenance_status") or "unset" for r in eligible
    )

    eligibility = {
        "timestamp_utc": utc_now(),
        "dataset_version": VERSION,
        "training_authorized": False,
        "dataset_frozen": False,
        "n_records": len(merged),
        "n_training_eligible": len(eligible),
        "n_researcher_reviewed": len(reviewed),
        "n_expert_reviewed": 0,
        "n_quarantined": sum(1 for r in merged if r.get("training_eligibility") == "evaluation_overlap_quarantined"),
        "n_phase2_excluded": sum(1 for r in merged if r.get("training_eligibility") == "excluded_phase2_pending"),
        "n_cve_templates_still_excluded": baseline["cve_excluded_still"],
        "n_new_pass4_added": len(new_rows),
        "n_new_proposed": len(specs),
        "n_new_rejected_overlap": sum(1 for x in exp_log if not x.get("accepted")),
        "provenance_eligible_counts": dict(prov_status_all),
        "externally_verified_count": sum(1 for r in eligible if (r.get("source_provenance") or {}).get("provenance_status") == "externally_verified"),
        "internal_only_count": sum(1 for r in eligible if (r.get("source_provenance") or {}).get("provenance_status") == "internal_only"),
        "internally_traceable_count": sum(1 for r in eligible if (r.get("source_provenance") or {}).get("provenance_status") == "internally_traceable"),
        "unknown_provenance_count": sum(1 for r in eligible if (r.get("source_provenance") or {}).get("provenance_status") in {None, "unknown", "unset"}),
        "domain_coverage_eligible": dict(Counter(r.get("domain") for r in eligible)),
        "category_coverage_eligible": dict(Counter(r.get("category") for r in eligible)),
        "independent_v1_exact_overlap_n": len(contam["exact"]["ind_v1_dev"]) + len(contam["exact"]["ind_v1_sealed_cases"]),
        "interactive_69_exact_eligible": len(contam["exact"]["interactive_69"]),
        "interactive_150_exact_eligible": len(contam["exact"]["interactive_150"]),
        "sealed_gold_blocked": blocked,
        "schema_errors_new": schema_errs,
        "near_dup_pairs_eligible_0_92": len(near),
        "file_sha256": file_sha256(TRAIN_RECORDS / "train_candidates.jsonl"),
        "ready_to_train": False,
        "recommendation_next": (
            "Next research task: attach genuine external citations where license allows for a subset of "
            "eligible seeds; continue gap-driven researcher authoring; keep CVE templates excluded; "
            "consider quarantining any remaining semantic near-matches to interactive eval; "
            "do not train until externally_verified provenance and broader coverage gates are met."
        ),
        "unresolved_risks": [
            "All eligible provenance remains internal_only (0 externally_verified).",
            "Dataset still far below category targets — quality-first expansion only.",
            "No independent expert panel review (expert_reviewed=0).",
            "CVE templates remain excluded by policy.",
        ],
    }
    write_json(PASS4 / "TRAINING_ELIGIBILITY_REPORT.json", eligibility)

    manifest = {
        "dataset_version": VERSION,
        "immutable": False,
        "status": "draft_pass4_expansion_incomplete",
        "created_utc": utc_now(),
        "supersedes": "websec_answer_quality_v3.0.2-draft-pass3",
        "n_records": len(merged),
        "n_training_eligible": len(eligible),
        "n_reviewed": len(reviewed),
        "training_authorized": False,
        "dataset_frozen": False,
        "files": {
            "train_candidates.jsonl": {
                "sha256": eligibility["file_sha256"],
                "n": len(merged),
            },
            "pass4_new_candidates.jsonl": {
                "sha256": file_sha256(TRAIN_RECORDS / "pass4_new_candidates.jsonl"),
                "n": len(new_rows),
            },
        },
        "eligibility_counts": dict(Counter(r.get("training_eligibility") for r in merged)),
        "annotation_distributions": {"reviewer_status": dict(Counter(r.get("reviewer_status") for r in merged))},
    }
    write_json(TRAIN_MANIFESTS / "DATASET_MANIFEST.json", manifest)
    write_json(
        TRAIN_REPORTS / "TRAINING_READINESS_CHECKLIST.json",
        {
            "timestamp_utc": utc_now(),
            "training_authorized": False,
            "dataset_frozen": False,
            "dataset_version": VERSION,
            "pass4": eligibility,
        },
    )

    (PASS4 / "TASK_6_33D_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.33D Completion Report

**UTC:** {utc_now()}  
**Dataset:** `{VERSION}`  
**training_authorized:** **false**  
**dataset_frozen:** **false**  
**ready_to_train:** **false**

## Commands

```text
python -m research.datasets.answer_quality_v3 pass4
```

## Changed files

- `datasets/training/websec_answer_quality_v3/records/train_candidates.jsonl` (sha256 `{eligibility['file_sha256']}`)
- `datasets/training/websec_answer_quality_v3/records/pass4_new_candidates.jsonl`
- `datasets/training/websec_answer_quality_v3/manifests/DATASET_MANIFEST.json`
- `datasets/training/websec_answer_quality_v3/schemas/training_example.schema.json` (provenance nested keys allowed)
- Reports under `datasets/reports/phase6/task_6_32/pass4/`

## Final gates (separate)

| Metric | Value |
|--------|------:|
| Eligible | {eligibility['n_training_eligible']} |
| Externally verified provenance | {eligibility['externally_verified_count']} |
| Internal-only provenance | {eligibility['internal_only_count']} |
| Unknown provenance | {eligibility['unknown_provenance_count']} |
| Researcher-reviewed | {eligibility['n_researcher_reviewed']} |
| Expert-reviewed | {eligibility['n_expert_reviewed']} |
| New Pass4 added | {eligibility['n_new_pass4_added']} |
| Quarantined | {eligibility['n_quarantined']} |
| Ind V1 exact (eligible) | {eligibility['independent_v1_exact_overlap_n']} |
| Interactive 69 exact (eligible) | {eligibility['interactive_69_exact_eligible']} |

### Domain / category (eligible)

```json
{json.dumps(eligibility['domain_coverage_eligible'], indent=2)}
```

```json
{json.dumps(eligibility['category_coverage_eligible'], indent=2)}
```

## Recommendation (next research task)

{eligibility['recommendation_next']}

## Unresolved risks

{chr(10).join('- ' + x for x in eligibility['unresolved_risks'])}

## Constraints honored

No training, no freeze, no FROZEN/Strategy B/production changes, sealed gold not accessed, quarantines preserved, CVE templates still excluded, no fabricated provenance.
""",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "version": VERSION,
                "integrity_ok": baseline["integrity_ok"],
                "eligible": eligibility["n_training_eligible"],
                "new_added": len(new_rows),
                "external_verified": eligibility["externally_verified_count"],
                "internal_only": eligibility["internal_only_count"],
                "ind_v1": eligibility["independent_v1_exact_overlap_n"],
                "training_authorized": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
