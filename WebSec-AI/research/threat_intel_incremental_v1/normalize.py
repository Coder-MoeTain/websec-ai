"""Normalize raw connector payloads into VulnRecord (no fabricated fields)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from research.threat_intel_incremental_v1.paths import SCHEMA_VERSION
from research.threat_intel_incremental_v1.schemas import (
    AffectedProduct,
    CvssData,
    ReferenceLink,
    TransformationStep,
    VulnRecord,
)


def _stable_hash(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _missing(fields: dict[str, Any]) -> list[str]:
    out = []
    for k, v in fields.items():
        if v is None or v == "" or v == []:
            out.append(k)
    return out


def normalize_nvd_item(raw_wrap: dict[str, Any]) -> VulnRecord | None:
    raw = raw_wrap.get("_raw") or {}
    cve = raw.get("cve") or {}
    cve_id = str(cve.get("id") or "").upper()
    if not cve_id.startswith("CVE-"):
        return None
    # Basic CVE format check (digits only after year)
    import re

    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
        return None
    ingestion_ts = str(raw_wrap.get("_retrieval_ts") or "")
    batch_id = raw_wrap.get("_ingestion_batch_id")
    live = bool(raw_wrap.get("_live_network"))
    descs = cve.get("descriptions") or []
    description = None
    for d in descs:
        if str(d.get("lang") or "").lower() == "en" and d.get("value"):
            description = str(d["value"])
            break
    if description is None and descs:
        description = str(descs[0].get("value") or "") or None

    cwe_ids: list[str] = []
    for w in cve.get("weaknesses") or []:
        for desc in w.get("description") or []:
            val = str(desc.get("value") or "").upper()
            if val.startswith("CWE-") and val not in cwe_ids:
                cwe_ids.append(val)

    cvss: list[CvssData] = []
    metrics = cve.get("metrics") or {}
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for m in metrics.get(key) or []:
            data = m.get("cvssData") or {}
            cvss.append(
                CvssData(
                    version=str(data.get("version") or version),
                    vector=data.get("vectorString"),
                    base_score=data.get("baseScore"),
                    base_severity=data.get("baseSeverity") or m.get("baseSeverity"),
                    source=m.get("source"),
                )
            )

    products: list[AffectedProduct] = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria") or match.get("cpe23Uri")
                products.append(
                    AffectedProduct(
                        cpe=criteria,
                        version_start_including=match.get("versionStartIncluding"),
                        version_start_excluding=match.get("versionStartExcluding"),
                        version_end_including=match.get("versionEndIncluding"),
                        version_end_excluding=match.get("versionEndExcluding"),
                    )
                )

    refs = [
        ReferenceLink(url=str(r.get("url")), tags=list(r.get("tags") or []), source=r.get("source"))
        for r in (cve.get("references") or [])
        if r.get("url")
    ]

    source_hash = _stable_hash(raw)
    published = cve.get("published")
    modified = cve.get("lastModified")
    missing = _missing(
        {
            "description": description,
            "cwe_ids": cwe_ids,
            "cvss": cvss,
            "affected_products": products,
            "source_publication_timestamp": published,
            "source_modification_timestamp": modified,
        }
    )

    rec = VulnRecord(
        schema_version=SCHEMA_VERSION,
        canonical_id=cve_id,
        source_identifier=f"nvd::{cve_id}",
        source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        source_publisher="NIST NVD",
        source_publication_timestamp=published,
        source_modification_timestamp=modified,
        ingestion_timestamp=ingestion_ts,
        ingestion_batch_id=str(batch_id) if batch_id else None,
        description=description,
        cwe_ids=cwe_ids,
        cvss=cvss,
        affected_products=products,
        references=refs,
        kev_status=None,  # filled by merge with KEV; never invent True
        source_record_hash=source_hash,
        normalized_record_hash="",  # set below
        validation_status="pending_validation",
        provenance_class="externally_sourced" if live else "source_derived_normalized",
        missing_fields=missing,
        transformation_history=[
            TransformationStep(
                step="normalize_nvd_cve_api_2.0",
                timestamp_utc=ingestion_ts,
                detail="Mapped NVD CVE API 2.0 vulnerability item; no fabricated fields",
            )
        ],
        raw_source_keys=["nvd"],
    )
    rec.normalized_record_hash = _stable_hash(rec.model_dump(exclude={"normalized_record_hash", "record_version", "supersedes", "superseded_by", "is_current", "transformation_history"}))
    return rec


def normalize_kev_item(raw_wrap: dict[str, Any]) -> VulnRecord | None:
    raw = raw_wrap.get("_raw") or {}
    cve_id = str(raw.get("cveID") or "").upper()
    if not cve_id.startswith("CVE-"):
        return None
    import re

    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
        return None
    ingestion_ts = str(raw_wrap.get("_retrieval_ts") or "")
    batch_id = raw_wrap.get("_ingestion_batch_id")
    live = bool(raw_wrap.get("_live_network"))
    source_hash = _stable_hash(raw)
    vendor = raw.get("vendorProject")
    product = raw.get("product")
    description = raw.get("shortDescription")
    date_added = raw.get("dateAdded")
    required_action = raw.get("requiredAction")
    missing = _missing(
        {
            "description": description,
            "affected_products": [vendor, product],
            "kev_date_added": date_added,
        }
    )
    products = []
    if vendor or product:
        products.append(AffectedProduct(vendor=vendor, product=product))

    refs = []
    if raw.get("notes"):
        # notes may contain URLs; do not invent structured refs beyond what is present
        pass

    rec = VulnRecord(
        schema_version=SCHEMA_VERSION,
        canonical_id=cve_id,
        source_identifier=f"cisa_kev::{cve_id}",
        source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        source_publisher="CISA",
        source_publication_timestamp=date_added,
        source_modification_timestamp=raw_wrap.get("_date_released"),
        ingestion_timestamp=ingestion_ts,
        ingestion_batch_id=str(batch_id) if batch_id else None,
        description=description,
        cwe_ids=[],  # KEV feed does not always include CWE; do not invent
        cvss=[],
        affected_products=products,
        references=refs,
        kev_status=True,
        kev_date_added=date_added,
        kev_required_action=required_action,
        source_record_hash=source_hash,
        normalized_record_hash="",
        validation_status="pending_validation",
        provenance_class="externally_sourced" if live else "source_derived_normalized",
        missing_fields=missing,
        transformation_history=[
            TransformationStep(
                step="normalize_cisa_kev",
                timestamp_utc=ingestion_ts,
                detail=f"catalogVersion={raw_wrap.get('_catalog_version')}",
            )
        ],
        raw_source_keys=["cisa_kev"],
        researcher_annotations={
            "kev_known_ransomware_campaign_use": raw.get("knownRansomwareCampaignUse"),
        },
    )
    rec.normalized_record_hash = _stable_hash(
        rec.model_dump(
            exclude={
                "normalized_record_hash",
                "record_version",
                "supersedes",
                "superseded_by",
                "is_current",
                "transformation_history",
            }
        )
    )
    return rec


def normalize_connector_record(raw_wrap: dict[str, Any]) -> VulnRecord | None:
    src = raw_wrap.get("_connector")
    if src == "nvd":
        return normalize_nvd_item(raw_wrap)
    if src == "cisa_kev":
        return normalize_kev_item(raw_wrap)
    return None
