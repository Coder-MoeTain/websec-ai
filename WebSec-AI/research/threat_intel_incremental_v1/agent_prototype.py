"""Experimental agent path: FROZEN model unchanged; TI RAG optional and off by default.

Does not modify research.agent.tools or default agent loop.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.threat_intel_incremental_v1.schemas import AnswerClass
from research.threat_intel_incremental_v1.store import load_current, retrieve

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
CVE_LIKE_RE = re.compile(r"\bCVE-[A-Za-z0-9_-]+\b", re.I)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def classify_query(query: str) -> dict[str, Any]:
    cves = [m.group(0).upper() for m in CVE_RE.finditer(query)]
    cve_like = [m.group(0).upper() for m in CVE_LIKE_RE.finditer(query)]
    malformed = [x for x in cve_like if x not in cves]
    q = query.lower()
    concerns_vuln = bool(cves) or bool(malformed) or any(
        t in q for t in ("cve", "vulnerability", "kev", "exploited", "affected version", "patch")
    )
    return {
        "concerns_vulnerability": concerns_vuln,
        "cve_ids": cves,
        "malformed_cve_ids": malformed,
        "mentions_product": any(t in q for t in ("product", "version", "cpe", "vendor")),
        "mentions_concept": any(t in q for t in ("cwe", "attack", "mitigation", "xss", "injection")),
    }


def assess(
    query: str,
    *,
    product: str | None = None,
    version: str | None = None,
    base: Path | None = None,
    use_llm: bool = False,
) -> dict[str, Any]:
    """Evidence-grounded assessment without claiming exploitability from CVE existence alone."""
    meta = classify_query(query)
    if use_llm:
        # Explicitly refuse silent LLM wiring in research default path
        llm_note = (
            "use_llm=True requested but prototype does not invoke FROZEN weights here; "
            "requires separate WEBSEC_RAG_LLM + explicit approval. Returning retrieval-only assessment."
        )
    else:
        llm_note = "llm_not_invoked"

    if not meta["concerns_vulnerability"] and not product:
        return {
            "answer_class": "INSUFFICIENT_EVIDENCE",
            "query_meta": meta,
            "citations": [],
            "freshness": {},
            "abstain_reason": "Query does not clearly concern a vulnerability/product/version in TI scope.",
            "llm_note": llm_note,
            "experimental": True,
            "production_agent_unchanged": True,
            "frozen_weights_modified": False,
        }

    if meta.get("malformed_cve_ids"):
        return {
            "answer_class": "INSUFFICIENT_EVIDENCE",
            "query_meta": meta,
            "citations": [],
            "freshness": {},
            "abstain_reason": f"Malformed vulnerability identifier(s): {', '.join(meta['malformed_cve_ids'])}",
            "llm_note": llm_note,
            "experimental": True,
            "production_agent_unchanged": True,
            "frozen_weights_modified": False,
        }

    retrieval = retrieve(
        query,
        top_k=5,
        include_non_validated=True,
        cve_id=meta["cve_ids"][0] if meta["cve_ids"] else None,
        product=product,
        base=base,
    )
    hits = retrieval["hits"]

    # Unknown / malformed CVE
    if meta["cve_ids"]:
        for cid in meta["cve_ids"]:
            if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cid, re.I):
                return {
                    "answer_class": "INSUFFICIENT_EVIDENCE",
                    "query_meta": meta,
                    "citations": [],
                    "freshness": {},
                    "abstain_reason": f"Malformed vulnerability identifier: {cid}",
                    "llm_note": llm_note,
                    "experimental": True,
                    "production_agent_unchanged": True,
                }

    if not hits:
        return {
            "answer_class": "NOT_MATCHED_IN_AVAILABLE_SOURCES",
            "query_meta": meta,
            "citations": [],
            "freshness": {},
            "abstain_reason": (
                "No matching records in the research TI index. "
                "Absence from this database does not prove a product is not vulnerable."
            ),
            "caveats": [
                "Do not treat non-match as proof of safety.",
                "CVE presence alone does not prove exploitability.",
            ],
            "llm_note": llm_note,
            "experimental": True,
            "production_agent_unchanged": True,
            "retrieval": retrieval,
        }

    conflicting = [h for h in hits if h["evidence_role"] == "conflicting_not_validated" or h["validation_status"] == "conflicting"]
    if conflicting and not any(h["validation_status"] == "validated" for h in hits):
        return {
            "answer_class": "CONFLICTING_EVIDENCE",
            "query_meta": meta,
            "citations": _citations(hits),
            "freshness": _freshness(hits),
            "abstain_reason": "Conflicting source evidence; not presenting as validated.",
            "llm_note": llm_note,
            "experimental": True,
            "production_agent_unchanged": True,
            "retrieval": retrieval,
        }

    # Version matching — only when CPE/version range evidence exists
    version_note = None
    answer: AnswerClass = "CONFIRMED_IN_SOURCE"
    if product or version:
        matched = False
        insufficient_version = False
        for h in hits:
            rec = load_current(h["canonical_id"], base=base)
            if rec is None:
                continue
            if not rec.affected_products:
                insufficient_version = True
                continue
            for p in rec.affected_products:
                prod_ok = True
                if product:
                    prod_ok = product.lower() in ((p.product or "") + " " + (p.vendor or "") + " " + (p.cpe or "")).lower()
                ver_ok = True
                if version and prod_ok:
                    # Only claim match if explicit version equality or inclusive range fields present
                    if p.version and p.version == version:
                        ver_ok = True
                    elif p.version_end_including or p.version_end_excluding or p.version_start_including:
                        version_note = "Version range fields present; exact applicability requires CPE/version parsing — not auto-confirmed."
                        ver_ok = False
                        insufficient_version = True
                    elif p.cpe and version in (p.cpe or ""):
                        ver_ok = True
                    else:
                        ver_ok = False
                        insufficient_version = True
                if prod_ok and ver_ok and version:
                    matched = True
                elif prod_ok and not version:
                    matched = True
        if version and not matched:
            if insufficient_version:
                answer = "INSUFFICIENT_EVIDENCE"
            else:
                answer = "NOT_MATCHED_IN_AVAILABLE_SOURCES"
        elif matched and version:
            answer = "POTENTIALLY_AFFECTED" if version_note else "POTENTIALLY_AFFECTED"
        elif matched:
            answer = "CONFIRMED_IN_SOURCE"

    # Pending-only evidence → insufficient for strong claims
    if all(h["validation_status"] == "pending_validation" for h in hits) and answer == "CONFIRMED_IN_SOURCE":
        answer = "POTENTIALLY_AFFECTED"

    return {
        "answer_class": answer,
        "query_meta": meta,
        "citations": _citations(hits),
        "freshness": _freshness(hits),
        "version_note": version_note,
        "caveats": [
            "External feed entry is not automatically verified truth.",
            "CVE listing does not imply exploitability.",
            "Absence from index does not prove non-vulnerability.",
            "Newly ingested ≠ newly disclosed; inspect publication vs ingestion timestamps.",
        ],
        "llm_note": llm_note,
        "experimental": True,
        "production_agent_unchanged": True,
        "frozen_weights_modified": False,
        "assessed_at_utc": _utc_now(),
        "retrieval": retrieval,
    }


def _citations(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "canonical_id": h["canonical_id"],
            "rank": h["rank"],
            "score": h["score"],
            "record_version": h["record_version"],
            "source_ids": h["source_ids"],
            "evidence_role": h["evidence_role"],
            "validation_status": h["validation_status"],
            "source_publication_timestamp": h["source_publication_timestamp"],
            "source_modification_timestamp": h["source_modification_timestamp"],
            "ingestion_timestamp": h["ingestion_timestamp"],
        }
        for h in hits
    ]


def _freshness(hits: list[dict[str, Any]]) -> dict[str, Any]:
    if not hits:
        return {}
    return {
        "newest_publication": max((h.get("source_publication_timestamp") or "" for h in hits), default=""),
        "newest_modification": max((h.get("source_modification_timestamp") or "" for h in hits), default=""),
        "newest_ingestion": max((h.get("ingestion_timestamp") or "" for h in hits), default=""),
        "distinction": "Compare publication/modification timestamps to ingestion_timestamp to separate newly disclosed vs newly ingested.",
    }
