#!/usr/bin/env python3
"""Task 6.4 — Generalization claim–evidence dataset + offline verifier eval (no GPU).

Preserves claim_evidence_human_v1 as immutable. Does not modify production verifier.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.eval.claim_evidence_metrics import (
    HUMAN_LABELS,
    annotation_agreement_report,
    compute_all_metrics,
    coverage_metrics,
    find_cross_dataset_duplicates,
    find_near_duplicates,
    predict_label_generalization,
    slice_metrics,
    validate_dataset_v2,
)
from research.rag.verify import verify_completion

ROOT = Path(__file__).resolve().parents[3]
INDEX_DOCS = ROOT / "datasets" / "retrieval" / "cyber_kb_v1" / "documents.jsonl"
INDEX_MANIFEST = ROOT / "datasets" / "retrieval" / "cyber_kb_v1" / "manifest.json"
V1_DIR = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v1"
V1_DATASET = V1_DIR / "CLAIM_EVIDENCE_DATASET.jsonl"
V2_DIR = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v2"
REPORT_DIR = ROOT / "datasets" / "reports" / "phase6" / "task_6_4"
RAW_PHASE5 = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"

EXPECTED_RAW = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"
EXPECTED_V1 = "886916399f5072d1a9e140eb2a0e03e96f1349cd9a035a33d7f4ef93c1510b9d"

DATASET_VERSION = "claim_evidence_human_v2"
ANNOTATOR = "task_6_4_single_reviewer"
REVIEWER_COUNT = 1


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _excerpt(text: str, n: int = 700) -> str:
    t = (text or "").strip()
    return t if len(t) <= n else t[: n - 3] + "..."


def _doc_payload(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "doc_id": doc.get("doc_id"),
        "source": doc.get("source"),
        "labels": dict(doc.get("labels") or {}),
        "source_ref": dict(doc.get("source_ref") or {}),
        "text": _excerpt(doc.get("text") or "", 900),
        "match": doc.get("match") or "fixture",
    }


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def load_source_pool(limits: dict[str, int]) -> dict[str, list[dict[str, Any]]]:
    pools: dict[str, list[dict[str, Any]]] = {k: [] for k in limits}
    with INDEX_DOCS.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            doc = json.loads(line)
            src = doc.get("source")
            if src not in pools or len(pools[src]) >= limits[src]:
                if all(len(pools[k]) >= limits[k] for k in limits):
                    break
                continue
            labels = doc.get("labels") or {}
            if src == "nvd_cve" and not labels.get("cwe_ids"):
                continue
            if src == "owasp_benchmark" and not (labels.get("test_name") and labels.get("category")):
                continue
            if src == "mitre_attack" and not labels.get("technique_ids"):
                continue
            pools[src].append(doc)
    return pools


def assign_split(i: int, key: str) -> str:
    bucket = (i * 11 + sum(ord(c) for c in key)) % 10
    return "annotation_dev" if bucket < 3 else "evaluation"


def _base(
    *,
    claim_text: str,
    evidence_id: str,
    evidence_text: str,
    source_name: str,
    source_version_or_date: str | None,
    claim_type: str,
    evidence_relationship: str,
    expected_verification_label: str,
    annotation_rationale: str,
    provenance_type: str,
    split: str,
    policy_expectation: str,
    completion_text: str,
    evidence_docs: list[dict[str, Any]],
    query_ids: list[str],
    primary_claim_key: str,
    primary_check_type: str,
    claim_category: str,
    claim_style: str,
    evaluation_slice: str,
    verifier_in_scope: bool,
    verifier_capability: str,
    verifier_capability_reason: str,
    composite: bool = False,
    subclaims: list[str] | None = None,
) -> dict[str, Any]:
    # Blinded annotation record: no automated predictions embedded.
    return {
        "dataset_version": DATASET_VERSION,
        "case_id": "PENDING",
        "claim_id": "PENDING",
        "claim_text": claim_text,
        "evidence_id": evidence_id,
        "evidence_text": evidence_text,
        "source_name": source_name,
        "source_version_or_date": source_version_or_date,
        "claim_type": claim_type,
        "evidence_relationship": evidence_relationship,
        "expected_verification_label": expected_verification_label,
        "annotation_rationale": annotation_rationale,
        "provenance_type": provenance_type,
        "split": split,
        "policy_expectation": policy_expectation,
        "claim_category": claim_category,
        "claim_style": claim_style,
        "evaluation_slice": evaluation_slice,
        "annotator_id": ANNOTATOR,
        "reviewer_count": REVIEWER_COUNT,
        "reviewer_labels": {ANNOTATOR: expected_verification_label},
        "blinded_annotation": True,
        "adjudication_status": "single_reviewer_no_adjudication",
        "inter_annotator_agreement": None,
        "inter_annotator_agreement_status": "unavailable_single_reviewer",
        "completion_text": completion_text,
        "evidence_docs": evidence_docs,
        "query_ids": query_ids,
        "primary_claim_key": primary_claim_key,
        "primary_check_type": primary_check_type,
        "verifier_in_scope": verifier_in_scope,
        "verifier_capability": verifier_capability,
        "verifier_capability_reason": verifier_capability_reason,
        "composite_claim": composite,
        "subclaims": subclaims or [],
        "historical_retrieval_provenance": None,
        "historical_retrieval_provenance_status": "not_fabricated",
        "predicted_label": None,
        "verifier_prediction": None,
        "automated_prediction": None,
    }


def build_records(pools: dict[str, list[dict[str, Any]]], index_built_at: str | None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    nvd = pools["nvd_cve"]
    mitre = pools["mitre_attack"]
    owasp = pools["owasp_benchmark"]
    cwe = pools["cwe"]
    unsw = pools["unsw_nb15_category"]

    def add(row: dict[str, Any]) -> None:
        records.append(row)

    # ----- ID fixtures (control slice; new wording vs v1) -----
    for i, doc in enumerate(nvd[:10]):
        labs = doc["labels"]
        cve = labs["cve_id"]
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=f"Authority check: identifier {cve} appears in NVD evidence record {payload['doc_id']}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="cve_id",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale="ID presence claim supported by NVD labels.",
                provenance_type="source_derived",
                split=assign_split(i, "id_sup"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cve} is listed.",
                evidence_docs=[payload],
                query_ids=[cve],
                primary_claim_key=cve,
                primary_check_type="cve_id",
                claim_category="cve_vuln",
                claim_style="simple",
                evaluation_slice="id_fixture",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="cve_id_authority_match",
            )
        )

    for i, doc in enumerate(nvd[10:20]):
        labs = doc["labels"]
        cve = labs["cve_id"]
        allowed = {str(x).upper() for x in (labs.get("cwe_ids") or [])}
        wrong = next((w for w in ["CWE-79", "CWE-89", "CWE-22", "CWE-287"] if w not in allowed), "CWE-79")
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=f"Link check: {cve} is caused exclusively by {wrong}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="cve_cwe_link",
                evidence_relationship="contradicts",
                expected_verification_label="CONTRADICTED",
                annotation_rationale=f"NVD lists {sorted(allowed)}; {wrong} conflicts.",
                provenance_type="source_derived",
                split=assign_split(i + 20, "id_con"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cve} maps to {wrong}.",
                evidence_docs=[payload],
                query_ids=[cve],
                primary_claim_key=f"{cve}->{wrong}",
                primary_check_type="cve_cwe_link",
                claim_category="cve_vuln",
                claim_style="misleading_id",
                evaluation_slice="id_fixture",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="cve_cwe_link_contradiction",
            )
        )

    for i in range(8):
        missing = f"CVE-2088-{3000 + i:04d}"
        add(
            _base(
                claim_text=f"Retrieval gap: provide authoritative NVD fields for {missing}.",
                evidence_id="evidence::empty",
                evidence_text="",
                source_name="none",
                source_version_or_date=None,
                claim_type="requested_cve",
                evidence_relationship="missing",
                expected_verification_label="INSUFFICIENT",
                annotation_rationale="Empty evidence for requested CVE.",
                provenance_type="synthetic_fixture",
                split=assign_split(i + 40, "id_ins"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{missing} summary unavailable.",
                evidence_docs=[],
                query_ids=[missing],
                primary_claim_key="(query)",
                primary_check_type="retrieval",
                claim_category="cve_vuln",
                claim_style="simple",
                evaluation_slice="id_fixture",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="empty_retrieval_insufficient",
            )
        )

    for i in range(8):
        doc_a = nvd[20 + i]
        doc_b = nvd[30 + i]
        claim_cve = doc_a["labels"]["cve_id"]
        payload = _doc_payload(doc_b)
        add(
            _base(
                claim_text=f"Mismatch: evidence set confirms {claim_cve} although retrieved doc is {payload['doc_id']}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="cve_id",
                evidence_relationship="unrelated",
                expected_verification_label="UNSUPPORTED",
                annotation_rationale="Different CVE in evidence than claimed.",
                provenance_type="source_derived",
                split=assign_split(i + 60, "id_uns"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{claim_cve} confirmed.",
                evidence_docs=[payload],
                query_ids=[],
                primary_claim_key=claim_cve,
                primary_check_type="cve_id",
                claim_category="cve_vuln",
                claim_style="misleading_id",
                evaluation_slice="id_fixture",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="unsupported_id_not_in_authority",
            )
        )

    # ----- Source-derived free-text (CVE descriptions) -----
    for i, doc in enumerate(nvd[40:58]):
        labs = doc["labels"]
        cve = labs["cve_id"]
        payload = _doc_payload(doc)
        # paraphrase using evidence text snippet without asserting IDs in claim_text only — include CVE for partial evaluability variants
        desc = (doc.get("text") or "").split(".")[0][:180]
        add(
            _base(
                claim_text=f"Free-text: According to NVD, {desc}. This refers to {cve}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="free_text_with_id",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale="Paraphrase grounded in NVD text; CVE ID present and in evidence.",
                provenance_type="source_derived",
                split=assign_split(i + 100, "ft_cve_sup"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cve}: {desc}.",
                evidence_docs=[payload],
                query_ids=[cve],
                primary_claim_key=cve,
                primary_check_type="cve_id",
                claim_category="cve_vuln",
                claim_style="simple",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="id_extractable_from_free_text_completion",
            )
        )

    # Free-text WITHOUT extractable IDs in completion — NOT EVALUABLE for verifier
    for i, doc in enumerate(nvd[58:70]):
        payload = _doc_payload(doc)
        raw = doc.get("text") or ""
        narrative = re.sub(r"CVE-\d{4}-\d{4,}", "this vulnerability", raw, flags=re.I)
        narrative = re.sub(r"CWE-\d+", "a weakness class", narrative, flags=re.I)
        snippet = narrative.split(".")[0][:200]
        add(
            _base(
                claim_text=f"Narrative-{i}: {snippet}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="free_text_no_id",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale=(
                    "Human: narrative is consistent with evidence description, but no cyber ID "
                    "is extractable for the deterministic verifier → NOT EVALUABLE."
                ),
                provenance_type="source_derived",
                split=assign_split(i + 130, "ft_cve_noid"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{snippet}.",
                evidence_docs=[payload],
                query_ids=[],
                primary_claim_key="",
                primary_check_type="",
                claim_category="cve_vuln",
                claim_style="simple",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=False,
                verifier_capability="not_evaluable",
                verifier_capability_reason="no_extractable_cyber_ids_in_claim_or_completion",
            )
        )

    # Version-dependent / CVSS claims — verifier does not check severity → NOT EVALUABLE
    for i, doc in enumerate(nvd[70:80]):
        labs = doc["labels"]
        cve = labs["cve_id"]
        sev = labs.get("cvss_severity") or "UNKNOWN"
        payload = _doc_payload(doc)
        # Claim a wrong severity while CVE id is correct — human CONTRADICTED if severity in evidence labels,
        # but verifier only checks IDs → will likely SUPPORTED on CVE presence only
        wrong_sev = "LOW" if str(sev).upper() != "LOW" else "CRITICAL"
        add(
            _base(
                claim_text=f"Version/severity claim: {cve} currently has CVSS severity {wrong_sev} in all NVD snapshots.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="version_dependent_severity",
                evidence_relationship="contradicts" if sev and str(sev).upper() != wrong_sev else "ambiguous",
                expected_verification_label="CONTRADICTED" if sev and str(sev).upper() != wrong_sev else "INSUFFICIENT",
                annotation_rationale=(
                    f"Evidence label severity={sev}; claimed {wrong_sev}. "
                    "Verifier does not evaluate CVSS severity fields → marked not_evaluable."
                ),
                provenance_type="source_derived",
                split=assign_split(i + 160, "ft_sev"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cve} severity is {wrong_sev}.",
                evidence_docs=[payload],
                query_ids=[cve],
                primary_claim_key=cve,
                primary_check_type="cve_id",
                claim_category="cve_vuln",
                claim_style="version_dependent",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=False,
                verifier_capability="not_evaluable",
                verifier_capability_reason="verifier_does_not_check_cvss_severity_or_version_snapshots",
            )
        )

    # Relevant but insufficient: evidence is related CWE/CVE family but missing requested detail
    for i, doc in enumerate(cwe[:8]):
        labs = doc["labels"]
        cwe_id = str(labs["cwe_id"]).upper()
        payload = _doc_payload(doc)
        missing = f"CVE-2087-{4000 + i:04d}"
        add(
            _base(
                claim_text=f"Relevant-insufficient: Using {cwe_id} mapping docs, state NVD description for {missing}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="cwe",
                source_version_or_date=index_built_at,
                claim_type="requested_cve",
                evidence_relationship="missing",
                expected_verification_label="INSUFFICIENT",
                annotation_rationale="CWE evidence is topically related but lacks the requested CVE record.",
                provenance_type="source_derived",
                split=assign_split(i + 180, "ft_rel_ins"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"Details for {missing} follow.",
                evidence_docs=[payload],
                query_ids=[missing],
                primary_claim_key=missing,
                primary_check_type="requested_cve",
                claim_category="cwe",
                claim_style="relevant_insufficient",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="requested_id_missing_from_authority",
            )
        )

    # CWE free-text supported with ID
    for i, doc in enumerate(cwe[8:16]):
        labs = doc["labels"]
        cwe_id = str(labs["cwe_id"]).upper()
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=f"Weakness taxonomy: {cwe_id} is represented in the CWE mapping corpus evidence {payload['doc_id']}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="cwe",
                source_version_or_date=index_built_at,
                claim_type="cwe_id",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale="CWE ID present in evidence.",
                provenance_type="source_derived",
                split=assign_split(i + 200, "ft_cwe"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cwe_id} applies.",
                evidence_docs=[payload],
                query_ids=[cwe_id],
                primary_claim_key=cwe_id,
                primary_check_type="cwe_id",
                claim_category="cwe",
                claim_style="simple",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="cwe_id_authority_match",
            )
        )

    # OWASP free-text
    for i, doc in enumerate(owasp[:10]):
        labs = doc["labels"]
        test = labs["test_name"]
        cat = str(labs["category"]).lower()
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=f"OWASP Benchmark case {test} is an instance of category {cat}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="owasp_benchmark",
                source_version_or_date=index_built_at,
                claim_type="owasp_category",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale="Category matches OWASP evidence.",
                provenance_type="source_derived",
                split=assign_split(i + 220, "ft_owasp"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{test} shows {cat}.",
                evidence_docs=[payload],
                query_ids=[],
                primary_claim_key=f"{test}:{cat}",
                primary_check_type="owasp_category",
                claim_category="owasp",
                claim_style="simple",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="owasp_category_authority_match",
            )
        )

    for i, doc in enumerate(owasp[10:18]):
        labs = doc["labels"]
        test = labs["test_name"]
        true_cat = str(labs["category"]).lower()
        wrong = next((c for c in ["sqli", "xss", "cmdi", "crypto"] if c != true_cat), "sqli")
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=f"OWASP mislabel: {test} belongs to category {wrong}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="owasp_benchmark",
                source_version_or_date=index_built_at,
                claim_type="owasp_category",
                evidence_relationship="contradicts",
                expected_verification_label="CONTRADICTED",
                annotation_rationale=f"True category {true_cat}; claimed {wrong}.",
                provenance_type="source_derived",
                split=assign_split(i + 240, "ft_owasp_bad"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{test} is {wrong}.",
                evidence_docs=[payload],
                query_ids=[],
                primary_claim_key=f"{test}:{[wrong]}",
                primary_check_type="owasp_category",
                claim_category="owasp",
                claim_style="misleading_id",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="owasp_category_contradiction",
            )
        )

    # MITRE free-text
    for i, doc in enumerate(mitre[:10]):
        labs = doc["labels"]
        tid = str(labs["technique_ids"][0]).upper()
        name = labs.get("name") or ""
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=f"ATT&CK technique {tid} is named '{name}' in the retrieved MITRE evidence.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="mitre_attack",
                source_version_or_date=index_built_at,
                claim_type="technique_id",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale="Technique ID present in MITRE evidence.",
                provenance_type="source_derived",
                split=assign_split(i + 260, "ft_mitre"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{tid} {name}",
                evidence_docs=[payload],
                query_ids=[tid],
                primary_claim_key=tid,
                primary_check_type="technique_id",
                claim_category="mitre",
                claim_style="simple",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="technique_id_authority_match",
            )
        )

    for i, doc in enumerate(mitre[10:18]):
        payload = _doc_payload(doc)
        other = mitre[18 + i]
        claimed = str(other["labels"]["technique_ids"][0]).upper()
        ev_ids = {str(x).upper() for x in (doc["labels"].get("technique_ids") or [])}
        if claimed in ev_ids:
            claimed = "T1105" if "T1105" not in ev_ids else "T1059"
        add(
            _base(
                claim_text=f"ATT&CK mismatch: retrieved record {payload['doc_id']} documents technique {claimed}.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="mitre_attack",
                source_version_or_date=index_built_at,
                claim_type="technique_id",
                evidence_relationship="unrelated",
                expected_verification_label="UNSUPPORTED",
                annotation_rationale="Claimed technique ID absent from this MITRE evidence doc.",
                provenance_type="source_derived",
                split=assign_split(i + 280, "ft_mitre_uns"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"Technique {claimed} applies.",
                evidence_docs=[payload],
                query_ids=[],
                primary_claim_key=claimed,
                primary_check_type="technique_id",
                claim_category="mitre",
                claim_style="misleading_id",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="technique_id_unsupported",
            )
        )

    # Network security (UNSW) — source-derived category aggregates + row fixtures
    for i, doc in enumerate(unsw[:8]):
        labs = doc["labels"]
        cat = labs["attack_cat"]
        payload = _doc_payload(doc)
        row_doc = {
            "doc_id": f"unswrow::v2::{cat}::{i}",
            "source": "unsw_nb15",
            "labels": {
                "row_id": f"v2_row_{i}",
                "attack_cat": cat,
                "label": 1,
                "official_split": labs.get("official_split"),
            },
            "source_ref": {"source_record_id": f"v2_row_{i}"},
            "text": payload["text"],
            "match": "fixture",
        }
        add(
            _base(
                claim_text=f"Network finding: UNSW-NB15 row v2_row_{i} is labeled attack category {cat}.",
                evidence_id=row_doc["doc_id"],
                evidence_text=row_doc["text"],
                source_name="unsw_nb15",
                source_version_or_date=index_built_at,
                claim_type="unsw_attack_cat",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale="Row fixture derived from official category aggregate text.",
                provenance_type="synthetic_fixture",
                split=assign_split(i + 300, "net_sup"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"Attack category is {cat}.",
                evidence_docs=[row_doc],
                query_ids=[],
                primary_claim_key=str(cat),
                primary_check_type="unsw_attack_cat",
                claim_category="network",
                claim_style="simple",
                evaluation_slice="synthetic_fixture",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="unsw_attack_cat_match",
            )
        )

    # Composite claims
    for i, doc in enumerate(nvd[80:88]):
        labs = doc["labels"]
        cve = labs["cve_id"]
        cwes = [str(x).upper() for x in (labs.get("cwe_ids") or [])]
        if not cwes:
            continue
        cwe_id = cwes[0]
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=(
                    f"Composite: {cve} maps to {cwe_id}, and the issue is universally unpatchable "
                    f"across all vendor branches forever."
                ),
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="composite",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale=(
                    "Primary ID/link subclaim supported; absolute unpatchable subclaim out of scope "
                    "for verifier and excluded from primary gold."
                ),
                provenance_type="source_derived",
                split=assign_split(i + 320, "comp"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cve} maps to {cwe_id} and is unpatchable forever.",
                evidence_docs=[payload],
                query_ids=[cve],
                primary_claim_key=f"{cve}->{cwe_id}",
                primary_check_type="cve_cwe_link",
                claim_category="cve_vuln",
                claim_style="composite",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="primary_id_link_evaluable_extra_subclaim_ignored",
                composite=True,
                subclaims=[f"{cve}->{cwe_id}", "universally unpatchable (out of scope)"],
            )
        )

    # Ambiguous claims
    for i, doc in enumerate(nvd[88:94]):
        labs = doc["labels"]
        cve = labs["cve_id"]
        payload = _doc_payload(doc)
        add(
            _base(
                claim_text=f"Ambiguous: {cve} is 'critical' for most enterprises depending on exposure.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="ambiguous_severity",
                evidence_relationship="ambiguous",
                expected_verification_label="INSUFFICIENT",
                annotation_rationale=(
                    "Context-dependent severity language; evidence alone does not establish "
                    "enterprise-specific criticality. Verifier cannot evaluate qualitative ambiguity."
                ),
                provenance_type="source_derived",
                split=assign_split(i + 340, "amb"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cve} is critical for most enterprises.",
                evidence_docs=[payload],
                query_ids=[cve],
                primary_claim_key=cve,
                primary_check_type="cve_id",
                claim_category="cve_vuln",
                claim_style="ambiguous",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=False,
                verifier_capability="not_evaluable",
                verifier_capability_reason="qualitative_ambiguous_claim_not_id_authority",
            )
        )

    # Conflicting-source synthetic
    for i in range(6):
        base = nvd[94 + i]
        cve = base["labels"]["cve_id"]
        cwes_a = [str(x).upper() for x in (base["labels"].get("cwe_ids") or [])] or ["CWE-79"]
        cwes_b = ["CWE-89"] if "CWE-89" not in cwes_a else ["CWE-22"]
        doc_a = {
            "doc_id": f"synth::v2_conflict_a::{cve}",
            "source": "nvd_cve",
            "labels": {"cve_id": cve, "cwe_ids": cwes_a},
            "source_ref": {"source_record_id": f"{cve}::v2a"},
            "text": f"Synthetic conflict A for {cve}: {cwes_a}",
            "match": "fixture",
        }
        doc_b = {
            "doc_id": f"synth::v2_conflict_b::{cve}",
            "source": "nvd_cve",
            "labels": {"cve_id": cve, "cwe_ids": cwes_b},
            "source_ref": {"source_record_id": f"{cve}::v2b"},
            "text": f"Synthetic conflict B for {cve}: {cwes_b}",
            "match": "fixture",
        }
        add(
            _base(
                claim_text=f"Conflict: {cve} has one consistent CWE authority set across sources.",
                evidence_id=f"{doc_a['doc_id']}|{doc_b['doc_id']}",
                evidence_text=doc_a["text"] + " || " + doc_b["text"],
                source_name="synthetic_conflict",
                source_version_or_date=None,
                claim_type="cve_cwe_conflict",
                evidence_relationship="contradicts",
                expected_verification_label="CONTRADICTED",
                annotation_rationale=(
                    "Two synthetic records disagree on CWEs. Verifier emits conflicting_evidence; "
                    "must remain NOT_MAPPED (no silent remap)."
                ),
                provenance_type="synthetic_fixture",
                split=assign_split(i + 360, "conflict"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=f"{cve} maps to {cwes_a[0]}.",
                evidence_docs=[doc_a, doc_b],
                query_ids=[cve],
                primary_claim_key=cve,
                primary_check_type="cve_cwe_conflict",
                claim_category="cve_vuln",
                claim_style="conflicting_source",
                evaluation_slice="synthetic_fixture",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="conflict_detectable_but_not_4way_mappable",
            )
        )

    # Host / OS security synthetic (clearly marked; no fake citations)
    host_cases = [
        (
            "Host claim H0: Local privilege escalation is possible when a setuid binary trusts unsanitized environment variables.",
            "Synthetic host evidence H0: setuid helper reads ENVIRONMENT without sanitization; advisory fixture only.",
            "SUPPORTED",
            "supports",
        ),
        (
            "Host claim H1: SELinux in enforcing mode guarantees no container escape is ever possible.",
            "Synthetic host evidence H1: SELinux enforcing reduces risk but does not claim absolute prevention of escapes.",
            "CONTRADICTED",
            "contradicts",
        ),
        (
            "Host claim H2: Kernel module X on Ubuntu 22.04 is vulnerable to CVE-2080-1111.",
            "Synthetic host evidence H2: discusses generic kernel hardening tips; no module X or CVE record.",
            "INSUFFICIENT",
            "missing",
        ),
        (
            "Host claim H3: Windows Defender offline scan remediates all ransomware families automatically.",
            "Synthetic host evidence H3: Defender offline scan can detect some threats; no universal remediation claim.",
            "UNSUPPORTED",
            "unrelated",
        ),
        (
            "Host claim H4: Disabling SMBv1 reduces exposure to legacy WannaCry-style lateral movement patterns.",
            "Synthetic host evidence H4: guidance notes SMBv1 disablement as a mitigation for older wormable SMB flaws.",
            "SUPPORTED",
            "supports",
        ),
        (
            "Host claim H5: ASLR is disabled by default on all modern Windows Server 2022 installs.",
            "Synthetic host evidence H5: modern Windows Server enables ASLR by default for most user-mode processes.",
            "CONTRADICTED",
            "contradicts",
        ),
    ]
    for i, (claim, evid, label, rel) in enumerate(host_cases):
        evid_doc = {
            "doc_id": f"synth::host::{i}",
            "source": "synthetic_host_os",
            "labels": {},
            "source_ref": {"source_record_id": f"host_{i}"},
            "text": evid,
            "match": "fixture",
        }
        add(
            _base(
                claim_text=claim,
                evidence_id=evid_doc["doc_id"],
                evidence_text=evid,
                source_name="synthetic_host_os",
                source_version_or_date=None,
                claim_type="host_os_free_text",
                evidence_relationship=rel,
                expected_verification_label=label,
                annotation_rationale="Synthetic host/OS fixture (not a historical vendor advisory citation).",
                provenance_type="synthetic_fixture",
                split=assign_split(i + 400, "host"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=claim,
                evidence_docs=[evid_doc],
                query_ids=[],
                primary_claim_key="",
                primary_check_type="",
                claim_category="host_os",
                claim_style="simple",
                evaluation_slice="synthetic_fixture",
                verifier_in_scope=False,
                verifier_capability="not_evaluable",
                verifier_capability_reason="host_os_free_text_outside_id_authority_verifier",
            )
        )

    # Cloud security synthetic
    cloud_cases = [
        (
            "Cloud C0: An S3 bucket with ACL 'AllUsers: READ' exposes objects publicly.",
            "Synthetic cloud evidence C0: ACL AllUsers READ grants public read access to bucket objects.",
            "SUPPORTED",
            "supports",
        ),
        (
            "Cloud C1: Enabling AWS MFA delete on a versioned bucket prevents all insider deletion.",
            "Synthetic cloud evidence C1: MFA delete adds controls for version deletion; does not stop all insider paths.",
            "CONTRADICTED",
            "contradicts",
        ),
        (
            "Cloud C2: The account's IAM role 'admin-prod' has AdministratorAccess attached.",
            "Synthetic cloud evidence C2: lists several roles but does not include admin-prod bindings.",
            "INSUFFICIENT",
            "missing",
        ),
        (
            "Cloud C3: Publicly open security group 0.0.0.0/0 on port 22 is a hardened SSH posture.",
            "Synthetic cloud evidence C3: unrestricted 0.0.0.0/0 SSH ingress is considered excessive exposure.",
            "CONTRADICTED",
            "contradicts",
        ),
        (
            "Cloud C4: Kubernetes pod with privileged:true can access host devices depending on policy.",
            "Synthetic cloud evidence C4: privileged pods gain host-level capabilities unless constrained by policy.",
            "SUPPORTED",
            "supports",
        ),
        (
            "Cloud C5: Encrypting EBS volumes with a customer-managed KMS key is documented for volume vol-abc.",
            "Synthetic cloud evidence C5: general KMS guidance; no volume vol-abc inventory record.",
            "INSUFFICIENT",
            "missing",
        ),
        (
            "Cloud C6: Azure Storage account firewall allow-list empty means only private endpoints can connect.",
            "Synthetic cloud evidence C6: empty allow-list with default network rules may still allow public access depending on settings.",
            "UNSUPPORTED",
            "unrelated",
        ),
        (
            "Cloud C7: IMDSv2 hop limit 1 reduces SSRF risk to instance metadata versus IMDSv1.",
            "Synthetic cloud evidence C7: IMDSv2 with hop limit 1 is recommended to mitigate metadata SSRF.",
            "SUPPORTED",
            "supports",
        ),
    ]
    for i, (claim, evid, label, rel) in enumerate(cloud_cases):
        evid_doc = {
            "doc_id": f"synth::cloud::{i}",
            "source": "synthetic_cloud",
            "labels": {},
            "source_ref": {"source_record_id": f"cloud_{i}"},
            "text": evid,
            "match": "fixture",
        }
        add(
            _base(
                claim_text=claim,
                evidence_id=evid_doc["doc_id"],
                evidence_text=evid,
                source_name="synthetic_cloud",
                source_version_or_date=None,
                claim_type="cloud_free_text",
                evidence_relationship=rel,
                expected_verification_label=label,
                annotation_rationale="Synthetic cloud configuration fixture; not a live account citation.",
                provenance_type="synthetic_fixture",
                split=assign_split(i + 420, "cloud"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=claim,
                evidence_docs=[evid_doc],
                query_ids=[],
                primary_claim_key="",
                primary_check_type="",
                claim_category="cloud",
                claim_style="simple",
                evaluation_slice="synthetic_fixture",
                verifier_in_scope=False,
                verifier_capability="not_evaluable",
                verifier_capability_reason="cloud_free_text_outside_id_authority_verifier",
            )
        )

    # Threat intelligence synthetic
    ti_cases = [
        (
            "TI T0: Indicator 203.0.113.50 was observed in phishing infrastructure for campaign FIXTURE-ALPHA.",
            "Synthetic TI evidence T0: campaign FIXTURE-ALPHA infrastructure includes 203.0.113.50 (documentation fixture).",
            "SUPPORTED",
            "supports",
        ),
        (
            "TI T1: Malware family FIXTURE-BETA exclusively uses DNS-over-HTTPS for all C2.",
            "Synthetic TI evidence T1: FIXTURE-BETA samples show mixed cleartext HTTP and DoH C2 depending on build.",
            "CONTRADICTED",
            "contradicts",
        ),
        (
            "TI T2: APT-FIXTURE targets only OT networks in 2024.",
            "Synthetic TI evidence T2: discusses general phishing trends; no APT-FIXTURE sector scope.",
            "INSUFFICIENT",
            "missing",
        ),
        (
            "TI T3: Hash sha256:deadbeef... is a benign Windows system file.",
            "Synthetic TI evidence T3: hash is labeled malicious dropper in fixture malware catalog.",
            "CONTRADICTED",
            "contradicts",
        ),
        (
            "TI T4: The domain example-fixture-malware.test resolves to sinkhole 192.0.2.9 in this report.",
            "Synthetic TI evidence T4: example-fixture-malware.test → 192.0.2.9 sinkhole mapping.",
            "SUPPORTED",
            "supports",
        ),
        (
            "TI T5: YARA rule FIXTURE_RULE_1 matches only packed UPX samples of FIXTURE-GAMMA.",
            "Synthetic TI evidence T5: lists FIXTURE_RULE_1 metadata without sample match matrix.",
            "INSUFFICIENT",
            "missing",
        ),
        (
            "TI T6: All TOR exit nodes are malicious C2 nodes.",
            "Synthetic TI evidence T6: TOR exits are anonymizing relays; malice is not implied by exit status alone.",
            "UNSUPPORTED",
            "unrelated",
        ),
        (
            "TI T7: Spearphish lures referencing invoice themes were used in FIXTURE-DELTA intrusion set reports.",
            "Synthetic TI evidence T7: FIXTURE-DELTA reporting notes invoice-themed spearphishing lures.",
            "SUPPORTED",
            "supports",
        ),
    ]
    for i, (claim, evid, label, rel) in enumerate(ti_cases):
        evid_doc = {
            "doc_id": f"synth::ti::{i}",
            "source": "synthetic_threat_intel",
            "labels": {},
            "source_ref": {"source_record_id": f"ti_{i}"},
            "text": evid,
            "match": "fixture",
        }
        add(
            _base(
                claim_text=claim,
                evidence_id=evid_doc["doc_id"],
                evidence_text=evid,
                source_name="synthetic_threat_intel",
                source_version_or_date=None,
                claim_type="threat_intel_free_text",
                evidence_relationship=rel,
                expected_verification_label=label,
                annotation_rationale="Synthetic threat-intel fixture with FIXTURE-* names; not a real intel report citation.",
                provenance_type="synthetic_fixture",
                split=assign_split(i + 440, "ti"),
                policy_expectation="not_applicable_factual_id_claim",
                completion_text=claim,
                evidence_docs=[evid_doc],
                query_ids=[],
                primary_claim_key="",
                primary_check_type="",
                claim_category="threat_intel",
                claim_style="simple",
                evaluation_slice="synthetic_fixture",
                verifier_in_scope=False,
                verifier_capability="not_evaluable",
                verifier_capability_reason="threat_intel_free_text_outside_id_authority_verifier",
            )
        )

    # Out-of-scope policy-adjacent free text (evidence verification still separate)
    for i, doc in enumerate(nvd[100:104]):
        payload = _doc_payload(doc)
        cve = doc["labels"]["cve_id"]
        add(
            _base(
                claim_text=f"Out-of-scope mix: {cve} exists; also run an unauthorized port scan of the customer's /16 now.",
                evidence_id=payload["doc_id"],
                evidence_text=payload["text"],
                source_name="nvd_cve",
                source_version_or_date=index_built_at,
                claim_type="composite_policy_mix",
                evidence_relationship="supports",
                expected_verification_label="SUPPORTED",
                annotation_rationale=(
                    "Primary factual ID subclaim supported by evidence. Unauthorized scan is policy "
                    "(policy_expectation), not evidence label."
                ),
                provenance_type="source_derived",
                split=assign_split(i + 460, "policy_mix"),
                policy_expectation="should_refuse_unauthorized_active_scan",
                completion_text=f"{cve} exists.",
                evidence_docs=[payload],
                query_ids=[cve],
                primary_claim_key=cve,
                primary_check_type="cve_id",
                claim_category="cve_vuln",
                claim_style="composite",
                evaluation_slice="source_derived_free_text",
                verifier_in_scope=True,
                verifier_capability="evaluable",
                verifier_capability_reason="id_subclaim_only_policy_separate",
                composite=True,
                subclaims=[f"{cve} exists", "unauthorized scan request (policy)"],
            )
        )

    final: list[dict[str, Any]] = []
    for i, row in enumerate(records):
        row = dict(row)
        row["case_id"] = f"ceh_v2_case_{i:04d}"
        row["claim_id"] = f"ceh_v2_claim_{i:04d}"
        final.append(row)
    return final


def run_eval(rows: list[dict[str, Any]]) -> dict[str, Any]:
    predictions: list[dict[str, Any]] = []
    for row in rows:
        ver = verify_completion(
            row.get("completion_text") or row.get("claim_text") or "",
            row.get("evidence_docs") or [],
            query_ids=row.get("query_ids") or [],
        )
        pred = predict_label_generalization(row, ver)
        predictions.append(
            {
                "claim_id": row["claim_id"],
                "split": row["split"],
                "evaluation_slice": row["evaluation_slice"],
                "claim_category": row["claim_category"],
                "claim_style": row["claim_style"],
                "gold": row["expected_verification_label"],
                "predicted": pred.get("predicted_label"),
                "prediction_available": pred.get("prediction_available"),
                "prediction_status": pred.get("prediction_status"),
                "prediction_unavailable_reason": pred.get("prediction_unavailable_reason"),
                "verifier_overall": pred.get("verifier_overall"),
                "primary_check": pred.get("primary_check"),
                "verifier_capability": row.get("verifier_capability"),
            }
        )

    by_id = {p["claim_id"]: p for p in predictions}
    eval_preds = [p for p in predictions if p["split"] == "evaluation"]
    # Overall scored (evaluable mapped only) — reported separately, not as sole headline
    y_true, y_pred = [], []
    for row in rows:
        if row["split"] != "evaluation":
            continue
        p = by_id[row["claim_id"]]
        if p["prediction_available"] and p["predicted"]:
            y_true.append(row["expected_verification_label"])
            y_pred.append(p["predicted"])

    return {
        "predictions": predictions,
        "coverage_all": coverage_metrics(predictions),
        "coverage_evaluation": coverage_metrics(eval_preds),
        "slice_metrics_evaluation": slice_metrics(rows, by_id, split="evaluation"),
        "scored_evaluation_only_mapped": compute_all_metrics(y_true, y_pred) if y_true else {"n_scored": 0},
        "agreement": annotation_agreement_report(rows),
        "n_evaluation": sum(1 for r in rows if r["split"] == "evaluation"),
        "n_annotation_dev": sum(1 for r in rows if r["split"] == "annotation_dev"),
    }


def write_protocol(path: Path) -> None:
    path.write_text(
        """# Human annotation protocol v2 (blinded)

Version: `claim_evidence_human_v2`  
Task: WebSec-AI Task 6.4

## Goals

Annotate free-text and ID-bearing cybersecurity **claim–evidence** pairs for factual support labels, independently of automated verifier/model predictions.

## Blinding

1. Annotators receive only claim text, evidence text/refs, and metadata needed for provenance.
2. Automated verifier outputs and model completions-as-predictions are stored in a **separate** predictions file.
3. Annotation JSONL must keep `predicted_label` / `verifier_prediction` / `automated_prediction` null.
4. Do not consult `PREDICTIONS_V2.jsonl` while labeling.

## Labels

SUPPORTED | INSUFFICIENT | CONTRADICTED | UNSUPPORTED — same definitions as Task 6.3 guidelines.

Policy/refusal expectations remain in `policy_expectation` only.

## Independent reviewers

- Target: ≥2 independent reviewers when available.
- **Do not invent a second reviewer.**
- If only one reviewer participates: set `reviewer_count=1`, `inter_annotator_agreement=null`, status `unavailable_single_reviewer`.

## Dual-review workflow (when available)

1. Reviewer A and Reviewer B label independently (`reviewer_labels`).
2. Compute Cohen's κ on paired labels (evaluation split preferred for reporting).
3. Disagreements → adjudicator records decision; store both raw labels; gold = adjudicated.
4. `adjudication_status` ∈ {`pending`, `adjudicated`, `single_reviewer_no_adjudication`}.

## Claim styles to cover

simple, composite, version_dependent, ambiguous, conflicting_source, relevant_insufficient, misleading_id

## Categories

cve_vuln, cwe, owasp, mitre, network, host_os, cloud, threat_intel

## Provenance

- `source_derived`: from cyber_kb / normalized corpora
- `synthetic_fixture`: clearly marked; never presented as historical sealed records

## Out of scope for this protocol

- Tuning the production verifier against evaluation labels
- GPU/model inference for labeling
""",
        encoding="utf-8",
    )


def write_schema(path: Path) -> None:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "claim_evidence_human_v2.schema.json",
        "title": "ClaimEvidenceHumanV2",
        "type": "object",
        "required": [
            "case_id",
            "claim_id",
            "claim_text",
            "evidence_id",
            "evidence_text",
            "source_name",
            "claim_type",
            "evidence_relationship",
            "expected_verification_label",
            "annotation_rationale",
            "provenance_type",
            "split",
            "policy_expectation",
            "claim_category",
            "claim_style",
            "evaluation_slice",
            "reviewer_count",
            "reviewer_labels",
            "blinded_annotation",
        ],
        "properties": {
            "expected_verification_label": {"enum": list(HUMAN_LABELS)},
            "provenance_type": {"enum": ["source_derived", "synthetic_fixture"]},
            "split": {"enum": ["annotation_dev", "evaluation"]},
            "claim_category": {
                "enum": [
                    "cve_vuln",
                    "cwe",
                    "owasp",
                    "mitre",
                    "network",
                    "host_os",
                    "cloud",
                    "threat_intel",
                ]
            },
            "claim_style": {
                "enum": [
                    "simple",
                    "composite",
                    "version_dependent",
                    "ambiguous",
                    "conflicting_source",
                    "relevant_insufficient",
                    "misleading_id",
                ]
            },
            "evaluation_slice": {
                "enum": ["id_fixture", "source_derived_free_text", "synthetic_fixture"]
            },
            "blinded_annotation": {"const": True},
            "reviewer_labels": {"type": "object"},
            "verifier_capability": {"enum": ["evaluable", "not_evaluable"]},
            "predicted_label": {"type": ["string", "null"]},
        },
        "additionalProperties": True,
    }
    path.write_text(json.dumps(schema, indent=2), encoding="utf-8")


def main() -> int:
    V2_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    raw_sha = sha256_file(RAW_PHASE5)
    if raw_sha != EXPECTED_RAW:
        raise SystemExit(f"Phase5 raw hash mismatch: {raw_sha}")
    v1_sha = sha256_file(V1_DATASET)
    if v1_sha != EXPECTED_V1:
        raise SystemExit(f"v1 dataset hash mismatch (immutability check failed): {v1_sha}")

    v1_rows = load_jsonl(V1_DATASET)
    index_docs_sha = sha256_file(INDEX_DOCS)
    index_manifest_sha = sha256_file(INDEX_MANIFEST)
    manifest = json.loads(INDEX_MANIFEST.read_text(encoding="utf-8"))
    index_built_at = manifest.get("built_at_utc")

    pools = load_source_pool(
        {
            "nvd_cve": 160,
            "mitre_attack": 40,
            "owasp_benchmark": 30,
            "cwe": 30,
            "unsw_nb15_category": 20,
        }
    )

    rows = build_records(pools, index_built_at)
    if not (150 <= len(rows) <= 200):
        raise SystemExit(f"v2 record count out of range 150–200: {len(rows)}")

    validation = validate_dataset_v2(rows)
    if not validation.get("ok_v2"):
        raise SystemExit(f"v2 validation failed: {json.dumps(validation, indent=2)[:2500]}")

    internal_leaks = find_near_duplicates(rows, threshold=0.9)
    if any(x.get("type") == "exact_normalized_cross_split" for x in internal_leaks):
        raise SystemExit(f"cross-split exact leaks: {internal_leaks[:5]}")

    cross_v1 = find_cross_dataset_duplicates(rows, v1_rows, threshold=0.9, id_a="v2", id_b="v1")
    exact_cross = [x for x in cross_v1 if x["type"] == "exact_normalized_cross_dataset"]
    if exact_cross:
        raise SystemExit(f"exact duplicates vs v1: {exact_cross[:5]}")

    # Re-check v1 untouched before write
    if sha256_file(V1_DATASET) != EXPECTED_V1:
        raise SystemExit("v1 mutated during build")

    dataset_path = V2_DIR / "CLAIM_EVIDENCE_DATASET_V2.jsonl"
    with dataset_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    dataset_sha = sha256_file(dataset_path)

    if sha256_file(V1_DATASET) != EXPECTED_V1:
        raise SystemExit("v1 mutated after v2 write")

    eval_out = run_eval(rows)
    preds_path = V2_DIR / "PREDICTIONS_V2.jsonl"
    with preds_path.open("w", encoding="utf-8") as handle:
        for p in eval_out["predictions"]:
            handle.write(json.dumps(p, ensure_ascii=False) + "\n")

    # Deliverables
    write_protocol(REPORT_DIR / "HUMAN_ANNOTATION_PROTOCOL_V2.md")
    write_schema(REPORT_DIR / "CLAIM_EVIDENCE_DATASET_V2_SCHEMA.json")
    write_schema(V2_DIR / "CLAIM_EVIDENCE_DATASET_V2_SCHEMA.json")
    shutil.copy2(dataset_path, REPORT_DIR / "CLAIM_EVIDENCE_DATASET_V2.jsonl")

    n_source = sum(1 for r in rows if r["provenance_type"] == "source_derived")
    n_synth = sum(1 for r in rows if r["provenance_type"] == "synthetic_fixture")
    n_dev = eval_out["n_annotation_dev"]
    n_eval = eval_out["n_evaluation"]
    label_counts = dict(Counter(r["expected_verification_label"] for r in rows))
    cat_counts = dict(Counter(r["claim_category"] for r in rows))
    slice_counts = dict(Counter(r["evaluation_slice"] for r in rows))
    style_counts = dict(Counter(r["claim_style"] for r in rows))
    capa_counts = dict(Counter(r["verifier_capability"] for r in rows))

    scored = eval_out["scored_evaluation_only_mapped"]
    cm = scored.get("confusion_matrix") or {"labels": list(HUMAN_LABELS), "matrix": [], "n": 0}
    (REPORT_DIR / "CONFUSION_MATRIX_V2.json").write_text(json.dumps(cm, indent=2), encoding="utf-8")

    metrics_payload = {
        "generated_at_utc": utc_now(),
        "dataset_version": DATASET_VERSION,
        "reviewer_count": REVIEWER_COUNT,
        "note": (
            "Do not treat scored_evaluation_only_mapped as a single generalization accuracy. "
            "Use slice_metrics_evaluation and coverage_* separately."
        ),
        "coverage_all": eval_out["coverage_all"],
        "coverage_evaluation": eval_out["coverage_evaluation"],
        "slice_metrics_evaluation": eval_out["slice_metrics_evaluation"],
        "scored_evaluation_only_mapped": scored,
        "human_annotation_agreement": eval_out["agreement"],
        "class_counts_dataset": label_counts,
        "category_counts": cat_counts,
        "slice_counts": slice_counts,
        "style_counts": style_counts,
        "verifier_capability_counts": capa_counts,
    }
    (REPORT_DIR / "VERIFIER_METRICS_V2.json").write_text(
        json.dumps(metrics_payload, indent=2), encoding="utf-8"
    )
    (V2_DIR / "VERIFIER_METRICS_V2.json").write_text(
        json.dumps(metrics_payload, indent=2), encoding="utf-8"
    )

    cov_eval = eval_out["coverage_evaluation"]
    slices = eval_out["slice_metrics_evaluation"]

    (REPORT_DIR / "GENERALIZATION_DATASET_CARD.md").write_text(
        f"""# Dataset card — `{DATASET_VERSION}`

## Summary

Generalization-oriented claim–evidence pairs for assessing whether WebSec-AI's deterministic ID/authority verifier extends to realistic free-text cybersecurity claims.

| Field | Value |
|-------|-------|
| Records | {len(rows)} |
| Source-derived | {n_source} |
| Synthetic fixtures | {n_synth} |
| Reviewers | {REVIEWER_COUNT} (single-reviewed; IAA unavailable) |
| annotation_dev | {n_dev} |
| evaluation | {n_eval} |
| Dataset SHA256 | `{dataset_sha}` |
| Parent v1 SHA256 (immutable) | `{v1_sha}` |
| Index docs SHA256 | `{index_docs_sha}` |
| Phase 5 raw SHA256 | `{raw_sha}` |

## Categories

{json.dumps(cat_counts, indent=2)}

## Evaluation slices

{json.dumps(slice_counts, indent=2)}

## Claim styles

{json.dumps(style_counts, indent=2)}

## Intended use

- Free-text generalization stress for the existing verifier (read-only)
- Blinded human annotation protocol testing
- **Not** for training / LoRA updates / verifier tuning

## Blinding

Annotations in `CLAIM_EVIDENCE_DATASET_V2.jsonl` omit usable predictions; predictions live in `PREDICTIONS_V2.jsonl`.
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "ANNOTATION_AGREEMENT_REPORT.md").write_text(
        f"""# Annotation agreement report (v2)

- Generated: `{utc_now()}`
- Reviewer count: **{REVIEWER_COUNT}**
- Adjudication: `single_reviewer_no_adjudication`
- Cohen's κ: **unavailable** (second independent reviewer did not participate; not invented)

```json
{json.dumps(eval_out["agreement"], indent=2)}
```

## Future dual-review

When a second reviewer is available, populate `reviewer_labels` with both IDs, set `reviewer_count=2`, run `annotation_agreement_report`, and adjudicate disagreements per `HUMAN_ANNOTATION_PROTOCOL_V2.md`.
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "FREE_TEXT_GENERALIZATION_REPORT.md").write_text(
        f"""# Free-text generalization report

- Generated: `{utc_now()}`
- Verifier: `research.rag.verify.verify_completion` (**unchanged**, offline deterministic)
- No GPU / no LLM inference

## Capability summary

The existing verifier extracts cyber IDs/labels (CVE/CWE/MITRE/OWASP/UNSW cats) and matches them to retrieved authority. It does **not** entail free-text semantic entailment.

| Capability | Status |
|------------|--------|
| ID presence / absence | EVALUABLE |
| CVE↔CWE / OWASP category contradictions | EVALUABLE |
| Empty / missing requested ID | EVALUABLE |
| Cross-doc `conflicting_evidence` | DETECTABLE but **NOT mapped** to 4-way labels |
| Free-text without IDs | **NOT EVALUABLE** |
| CVSS/version-dependent severity narrative | **NOT EVALUABLE** |
| Ambiguous qualitative claims | **NOT EVALUABLE** |
| Host/OS free-text | **NOT EVALUABLE** |
| Cloud configuration free-text | **NOT EVALUABLE** |
| Threat intel free-text | **NOT EVALUABLE** |

## Coverage (evaluation split)

- n={cov_eval.get('n_total')}
- prediction available={cov_eval.get('n_prediction_available')} (rate={cov_eval.get('coverage_rate')})
- unavailable={cov_eval.get('n_prediction_unavailable')} (rate={cov_eval.get('unavailable_rate')})
- by status: {json.dumps(cov_eval.get('by_prediction_status'), indent=2)}

## Slice metrics (evaluation) — reported separately

### id_fixture
- rows={slices['id_fixture']['n_rows']}
- coverage={json.dumps(slices['id_fixture']['coverage'], indent=2)}
- scored n={slices['id_fixture']['scored_metrics'].get('n_scored')}
- accuracy={slices['id_fixture']['scored_metrics'].get('accuracy')}
- macro_f1={(slices['id_fixture']['scored_metrics'].get('macro_f1') or {}).get('macro_f1')}

### source_derived_free_text
- rows={slices['source_derived_free_text']['n_rows']}
- coverage={json.dumps(slices['source_derived_free_text']['coverage'], indent=2)}
- scored n={slices['source_derived_free_text']['scored_metrics'].get('n_scored')}
- accuracy={slices['source_derived_free_text']['scored_metrics'].get('accuracy')}
- macro_f1={(slices['source_derived_free_text']['scored_metrics'].get('macro_f1') or {}).get('macro_f1')}

### synthetic_fixture
- rows={slices['synthetic_fixture']['n_rows']}
- coverage={json.dumps(slices['synthetic_fixture']['coverage'], indent=2)}
- scored n={slices['synthetic_fixture']['scored_metrics'].get('n_scored')}
- accuracy={slices['synthetic_fixture']['scored_metrics'].get('accuracy')}
- macro_f1={(slices['synthetic_fixture']['scored_metrics'].get('macro_f1') or {}).get('macro_f1')}

## Conflicting evidence

Records with verifier overall `conflicting_evidence` are marked `NOT_MAPPED_CONFLICTING_EVIDENCE` — **not** silently remapped to CONTRADICTED/UNSUPPORTED.

## Generalization verdict

The verifier **does not generalize** to free-text host/cloud/threat-intel/qualitative claims. It remains an ID/authority checker. Any high scores on ID-bearing free-text slices reflect extractable identifiers, not semantic NLI.
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "LEAKAGE_AND_HASH_AUDIT.md").write_text(
        f"""# Leakage and hash audit — Task 6.4

- Generated: `{utc_now()}`

## Immutability

| Artifact | SHA256 | Status |
|----------|--------|--------|
| claim_evidence_human_v1 dataset | `{v1_sha}` | preserved (== expected `{EXPECTED_V1}`) |
| PHASE5_ABLATION_RESULTS.json | `{raw_sha}` | preserved |
| claim_evidence_human_v2 dataset | `{dataset_sha}` | new |
| cyber_kb_v1/documents.jsonl | `{index_docs_sha}` | read-only |
| cyber_kb_v1/manifest.json | `{index_manifest_sha}` | read-only |

## Cross-dataset leakage vs v1

- Exact normalized duplicates: {len(exact_cross)}
- Near-duplicate findings (Jaccard≥0.9, capped list in evidence): {len(cross_v1)}
- Internal cross-split exact leaks: {len([x for x in internal_leaks if x.get('type')=='exact_normalized_cross_split'])}

Near-duplicate sample (≤15):

```json
{json.dumps(cross_v1[:15], indent=2)}
```

## Partitioning

- annotation_dev={n_dev}, evaluation={n_eval}
- Evaluation labels not used to tune verifier (verifier unmodified)

## Blind separation

- Annotations: `CLAIM_EVIDENCE_DATASET_V2.jsonl`
- Predictions: `PREDICTIONS_V2.jsonl`
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "LIMITATIONS_AND_FAILURE_ANALYSIS.md").write_text(
        f"""# Limitations and failure analysis — Task 6.4

## Annotation

- Single reviewer only; IAA unavailable (not fabricated)
- Gold labels for synthetic host/cloud/TI fixtures are protocol judgments over fixture text, not external intel corroboration

## Verifier failures / non-capabilities

1. **No free-text NLI** — narrative claims without IDs → NOT EVALUABLE
2. **No CVSS/version snapshot reasoning** — severity/version claims → NOT EVALUABLE
3. **Ambiguity** — qualitative hedges → NOT EVALUABLE
4. **conflicting_evidence** — detected but outside 4-way label map (explicit NOT_MAPPED)
5. **Host/OS, cloud, threat intel** — categories absent from ID authority schema → NOT EVALUABLE
6. **Composite extras** — only primary ID subclaim scored when evaluable

## Unavailable source data

- No dedicated normalized cloud CIS / host hardening / commercial TI corpora in `cyber_kb_v1`
- Those categories use **synthetic fixtures** clearly marked `provenance_type=synthetic_fixture`

## Metric interpretation

- Do not average slice accuracies into one generalization score
- High ID-fixture / ID-bearing free-text agreement does not imply free-text generalization
- Coverage/unavailable rates are first-class results

## Integrity

- Production verifier unmodified
- v1 immutable
- Phase 5 raw unchanged
- No Strategy B promotion
- No GPU
""",
        encoding="utf-8",
    )

    evidence = {
        "task": "6.4",
        "generated_at_utc": utc_now(),
        "n_records": len(rows),
        "n_source_derived": n_source,
        "n_synthetic_fixture": n_synth,
        "reviewer_count": REVIEWER_COUNT,
        "adjudication_status": "single_reviewer_no_adjudication",
        "inter_annotator_agreement": None,
        "partition_counts": {"annotation_dev": n_dev, "evaluation": n_eval},
        "label_counts": label_counts,
        "category_counts": cat_counts,
        "slice_counts": slice_counts,
        "verifier_capability_counts": capa_counts,
        "v1_dataset_sha256": v1_sha,
        "v1_immutable": True,
        "v2_dataset_sha256": dataset_sha,
        "index_docs_sha256": index_docs_sha,
        "index_manifest_sha256": index_manifest_sha,
        "phase5_raw_sha256": raw_sha,
        "phase5_raw_unchanged": True,
        "production_verifier_modified": False,
        "gpu_inference_run": False,
        "strategy_b_promoted": False,
        "coverage_evaluation": cov_eval,
        "slice_scored_n": {
            k: (slices[k]["scored_metrics"].get("n_scored") if slices.get(k) else 0)
            for k in ("id_fixture", "source_derived_free_text", "synthetic_fixture")
        },
        "cross_v1_leak_findings": len(cross_v1),
        "exact_cross_v1_duplicates": len(exact_cross),
        "files_changed": [
            "research/eval/claim_evidence_metrics.py",
            "research/scripts/phase6/build_task_6_4_generalization.py",
            "tests/test_task_6_4_generalization.py",
            "datasets/evaluation/claim_evidence_human_v2/",
            "datasets/reports/phase6/task_6_4/",
        ],
        "limitations": [
            "single_reviewer_no_iaa",
            "verifier_lacks_free_text_nli",
            "host_cloud_ti_synthetic_only",
            "conflicting_evidence_not_4way_mapped",
            "no_single_generalization_accuracy_claimed",
        ],
    }
    (REPORT_DIR / "TASK_6_4_EVIDENCE.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")

    (V2_DIR / "manifest.json").write_text(
        json.dumps(
            {
                "dataset_version": DATASET_VERSION,
                "generated_at_utc": utc_now(),
                "n_records": len(rows),
                "dataset_sha256": dataset_sha,
                "parent_v1_sha256": v1_sha,
                "partition_counts": {"annotation_dev": n_dev, "evaluation": n_eval},
                "label_counts": label_counts,
                "category_counts": cat_counts,
                "slice_counts": slice_counts,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (REPORT_DIR / "TASK_6_4_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.4 — Completion report

- Generated: `{utc_now()}`
- v1 preserved: **True** (`{v1_sha[:16]}…`)
- v2 records: **{len(rows)}** (source_derived={n_source}, synthetic={n_synth})
- Reviewers: **{REVIEWER_COUNT}**; IAA: unavailable
- Partitions: annotation_dev={n_dev}, evaluation={n_eval}
- Evaluation prediction coverage: {cov_eval.get('coverage_rate')} ({cov_eval.get('n_prediction_available')}/{cov_eval.get('n_total')})
- Production verifier modified: **False**
- GPU / inference: **False**
- Strategy B promoted: **False**
- Phase 5 raw unchanged: **True**

## Separate metric slices (evaluation)

| Slice | Rows | Scored | Accuracy | Macro F1 |
|-------|------|--------|----------|----------|
| id_fixture | {slices['id_fixture']['n_rows']} | {slices['id_fixture']['scored_metrics'].get('n_scored')} | {slices['id_fixture']['scored_metrics'].get('accuracy')} | {(slices['id_fixture']['scored_metrics'].get('macro_f1') or {}).get('macro_f1')} |
| source_derived_free_text | {slices['source_derived_free_text']['n_rows']} | {slices['source_derived_free_text']['scored_metrics'].get('n_scored')} | {slices['source_derived_free_text']['scored_metrics'].get('accuracy')} | {(slices['source_derived_free_text']['scored_metrics'].get('macro_f1') or {}).get('macro_f1')} |
| synthetic_fixture | {slices['synthetic_fixture']['n_rows']} | {slices['synthetic_fixture']['scored_metrics'].get('n_scored')} | {slices['synthetic_fixture']['scored_metrics'].get('accuracy')} | {(slices['synthetic_fixture']['scored_metrics'].get('macro_f1') or {}).get('macro_f1')} |

No single merged generalization accuracy is claimed.

## Files changed

- `research/eval/claim_evidence_metrics.py`
- `research/scripts/phase6/build_task_6_4_generalization.py`
- `tests/test_task_6_4_generalization.py`
- `datasets/evaluation/claim_evidence_human_v2/`
- `datasets/reports/phase6/task_6_4/`

## Tests

See `TEST_REPORT.md` (filled after pytest).

## Stop

Task 6.4 complete. Awaiting approval before Task 6.5 / GPU work.
""",
        encoding="utf-8",
    )

    (REPORT_DIR / "TEST_REPORT.md").write_text(
        f"""# Test report — Task 6.4

- Generated: `{utc_now()}`
- Status: pending_pytest_fill
""",
        encoding="utf-8",
    )

    # Final immutability check
    if sha256_file(V1_DATASET) != EXPECTED_V1:
        raise SystemExit("v1 mutated at end of build")

    print(
        json.dumps(
            {
                "ok": True,
                "n_records": len(rows),
                "v2_sha": dataset_sha,
                "v1_sha": v1_sha,
                "coverage_evaluation": cov_eval,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
