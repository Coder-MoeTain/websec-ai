"""Versioned record store + incremental research index (separate from cyber_kb_v1)."""

from __future__ import annotations

import json
import re
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.threat_intel_incremental_v1.paths import (
    AUDIT_DIR,
    INDEX_SCHEMA_VERSION,
    MANIFESTS_DIR,
    RECORDS_DIR,
    RESEARCH_INDEX,
    VERSIONS_DIR,
)
from research.threat_intel_incremental_v1.schemas import TransformationStep, VulnRecord

_lock = threading.RLock()
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.I)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_dirs(root: Path | None = None) -> Path:
    base = root or RESEARCH_INDEX
    for p in (
        base,
        base / "records",
        base / "versions",
        base / "manifests",
        base / "audit",
        base / "raw_cache",
        base / "index",
    ):
        p.mkdir(parents=True, exist_ok=True)
    return base


def _current_path(base: Path, canonical_id: str) -> Path:
    return base / "records" / f"{canonical_id.upper()}.json"


def _version_path(base: Path, canonical_id: str, version: int) -> Path:
    return base / "versions" / f"{canonical_id.upper()}.v{version}.json"


def load_current(canonical_id: str, *, base: Path | None = None) -> VulnRecord | None:
    path = _current_path(base or RESEARCH_INDEX, canonical_id)
    if not path.exists():
        return None
    return VulnRecord.model_validate_json(path.read_text(encoding="utf-8"))


def list_current_records(*, base: Path | None = None) -> list[VulnRecord]:
    root = (base or RESEARCH_INDEX) / "records"
    if not root.exists():
        return []
    out = []
    for path in sorted(root.glob("CVE-*.json")):
        out.append(VulnRecord.model_validate_json(path.read_text(encoding="utf-8")))
    return out


def append_audit(event: dict[str, Any], *, base: Path | None = None) -> None:
    root = (base or RESEARCH_INDEX) / "audit"
    root.mkdir(parents=True, exist_ok=True)
    path = root / "events.jsonl"
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")


def upsert_record(
    incoming: VulnRecord,
    *,
    base: Path | None = None,
    force_status: str | None = None,
) -> dict[str, Any]:
    """Idempotent upsert with version history. Never silently overwrite prior versions."""
    ensure_dirs(base)
    root = base or RESEARCH_INDEX
    cid = incoming.canonical_id.upper()
    with _lock:
        existing = load_current(cid, base=root)
        action = "insert"
        if existing is None:
            incoming.record_version = 1
            incoming.is_current = True
            if force_status:
                incoming.validation_status = force_status  # type: ignore[assignment]
            _write_version(root, incoming)
            _write_current(root, incoming)
            existing = incoming
        elif existing.source_record_hash == incoming.source_record_hash and existing.source_identifier == incoming.source_identifier:
            # Exact duplicate from same source identity — idempotent no-op
            action = "duplicate_noop"
            append_audit(
                {
                    "event": "duplicate_noop",
                    "canonical_id": cid,
                    "source_identifier": incoming.source_identifier,
                    "timestamp_utc": _utc_now(),
                },
                base=root,
            )
            return {"action": action, "record": existing.model_dump(), "canonical_id": cid}
        elif existing.normalized_record_hash == incoming.normalized_record_hash:
            action = "normalized_duplicate_noop"
            append_audit(
                {
                    "event": "normalized_duplicate_noop",
                    "canonical_id": cid,
                    "timestamp_utc": _utc_now(),
                },
                base=root,
            )
            return {"action": action, "record": existing.model_dump(), "canonical_id": cid}
        else:
            # Source update or conflict across sources
            action = "version_update"
            if existing.source_identifier != incoming.source_identifier and existing.source_record_hash != incoming.source_record_hash:
                # Different sources — merge carefully
                merged = _merge_sources(existing, incoming)
                action = "merge_or_conflict"
            else:
                merged = incoming.model_copy(deep=True)
                merged.record_version = existing.record_version + 1
                merged.supersedes = f"{cid}.v{existing.record_version}"
                merged.transformation_history = list(existing.transformation_history) + list(incoming.transformation_history)
                merged.transformation_history.append(
                    TransformationStep(
                        step="supersede_prior_version",
                        timestamp_utc=_utc_now(),
                        detail=f"prior_hash={existing.source_record_hash[:16]}",
                    )
                )
                if force_status:
                    merged.validation_status = force_status  # type: ignore[assignment]

            # Mark old version superseded
            existing.is_current = False
            existing.superseded_by = f"{cid}.v{merged.record_version}"
            _write_version(root, existing)
            _write_version(root, merged)
            _write_current(root, merged)
            existing = merged

        append_audit(
            {
                "event": action,
                "canonical_id": cid,
                "record_version": existing.record_version,
                "validation_status": existing.validation_status,
                "timestamp_utc": _utc_now(),
            },
            base=root,
        )
        return {"action": action, "record": existing.model_dump(), "canonical_id": cid}


def _merge_sources(existing: VulnRecord, incoming: VulnRecord) -> VulnRecord:
    """Merge NVD + KEV (etc.). Flag conflicts; never auto-validate."""
    merged = existing.model_copy(deep=True)
    merged.record_version = existing.record_version + 1
    merged.supersedes = f"{existing.canonical_id}.v{existing.record_version}"
    conflicts: list[str] = list(existing.conflict_notes)

    if incoming.kev_status is True:
        merged.kev_status = True
        merged.kev_date_added = incoming.kev_date_added or merged.kev_date_added
        merged.kev_required_action = incoming.kev_required_action or merged.kev_required_action

    notes: list[str] = []
    if incoming.description and not merged.description:
        merged.description = incoming.description
    elif incoming.description and merged.description and incoming.description != merged.description:
        if "cisa_kev" in incoming.raw_source_keys and "nvd" in merged.raw_source_keys:
            # Expected: KEV shortDescription ≠ NVD description — keep NVD text; informational only
            notes.append("kev_short_description_differs_from_nvd_kept_nvd")
        else:
            conflicts.append("description_differs_across_sources")

    for cwe in incoming.cwe_ids:
        if cwe not in merged.cwe_ids:
            merged.cwe_ids.append(cwe)
    if incoming.cvss and not merged.cvss:
        merged.cvss = incoming.cvss
    if incoming.affected_products and not merged.affected_products:
        merged.affected_products = incoming.affected_products
    elif incoming.affected_products:
        # append unique CPEs/products
        seen = {(p.cpe, p.product, p.vendor) for p in merged.affected_products}
        for p in incoming.affected_products:
            key = (p.cpe, p.product, p.vendor)
            if key not in seen:
                merged.affected_products.append(p)
                seen.add(key)

    for key in incoming.raw_source_keys:
        if key not in merged.raw_source_keys:
            merged.raw_source_keys.append(key)
    merged.source_record_hash = incoming.source_record_hash  # last applied source hash marker
    merged.ingestion_timestamp = incoming.ingestion_timestamp
    merged.conflict_notes = conflicts + notes
    if conflicts:
        merged.validation_status = "conflicting"
    else:
        merged.validation_status = "pending_validation"
    merged.transformation_history = list(existing.transformation_history) + list(incoming.transformation_history)
    detail = "+".join(merged.raw_source_keys)
    if notes:
        detail += "; " + ",".join(notes)
    merged.transformation_history.append(
        TransformationStep(step="merge_sources", timestamp_utc=_utc_now(), detail=detail)
    )
    merged.is_current = True
    return merged


def retract_record(canonical_id: str, *, reason: str, base: Path | None = None) -> dict[str, Any]:
    root = base or RESEARCH_INDEX
    ensure_dirs(root)
    with _lock:
        existing = load_current(canonical_id, base=root)
        if existing is None:
            return {"action": "missing", "canonical_id": canonical_id}
        updated = existing.model_copy(deep=True)
        updated.record_version = existing.record_version + 1
        updated.supersedes = f"{canonical_id}.v{existing.record_version}"
        updated.retracted = True
        updated.is_current = True
        updated.validation_status = "retracted"
        updated.transformation_history.append(
            TransformationStep(step="retract", timestamp_utc=_utc_now(), detail=reason)
        )
        existing.is_current = False
        existing.superseded_by = f"{canonical_id}.v{updated.record_version}"
        _write_version(root, existing)
        _write_version(root, updated)
        _write_current(root, updated)
        append_audit(
            {"event": "retract", "canonical_id": canonical_id, "reason": reason, "timestamp_utc": _utc_now()},
            base=root,
        )
        return {"action": "retract", "record": updated.model_dump()}


def quarantine_record(canonical_id: str, *, reason: str, base: Path | None = None) -> dict[str, Any]:
    root = base or RESEARCH_INDEX
    rec = load_current(canonical_id, base=root)
    if rec is None:
        return {"action": "missing"}
    rec.validation_status = "quarantined"
    rec.transformation_history.append(
        TransformationStep(step="quarantine", timestamp_utc=_utc_now(), detail=reason)
    )
    _write_current(root, rec)
    _write_version(root, rec)
    append_audit(
        {"event": "quarantine", "canonical_id": canonical_id, "reason": reason, "timestamp_utc": _utc_now()},
        base=root,
    )
    return {"action": "quarantine", "record": rec.model_dump()}


def _write_current(root: Path, rec: VulnRecord) -> None:
    path = _current_path(root, rec.canonical_id)
    path.write_text(rec.model_dump_json(indent=2) + "\n", encoding="utf-8")


def _write_version(root: Path, rec: VulnRecord) -> None:
    path = _version_path(root, rec.canonical_id, rec.record_version)
    path.write_text(rec.model_dump_json(indent=2) + "\n", encoding="utf-8")


def rebuild_index_sidecars(*, base: Path | None = None) -> dict[str, Any]:
    """Incremental-friendly sidecar indexes (ID, product, CWE, terms) without touching cyber_kb_v1."""
    root = base or RESEARCH_INDEX
    ensure_dirs(root)
    records = list_current_records(base=root)
    id_index: dict[str, list[str]] = defaultdict(list)
    product_index: dict[str, list[str]] = defaultdict(list)
    cwe_index: dict[str, list[str]] = defaultdict(list)
    docs: list[dict[str, Any]] = []

    for rec in records:
        if rec.retracted or rec.validation_status in {"retracted"}:
            continue
        cid = rec.canonical_id.upper()
        id_index[cid].append(cid)
        for cwe in rec.cwe_ids:
            cwe_index[cwe.upper()].append(cid)
        for p in rec.affected_products:
            for term in filter(None, [p.vendor, p.product]):
                product_index[str(term).lower()].append(cid)
        docs.append(
            {
                "doc_id": f"ti::{cid}",
                "canonical_id": cid,
                "text": rec.retrieval_text(),
                "validation_status": rec.validation_status,
                "record_version": rec.record_version,
                "source_modification_timestamp": rec.source_modification_timestamp,
                "ingestion_timestamp": rec.ingestion_timestamp,
                "kev_status": rec.kev_status,
                "is_current": rec.is_current,
                "retracted": rec.retracted,
                "source_ids": rec.raw_source_keys,
            }
        )

    index_dir = root / "index"
    (index_dir / "documents.jsonl").write_text(
        "".join(json.dumps(d, ensure_ascii=False) + "\n" for d in docs),
        encoding="utf-8",
    )
    (index_dir / "id_index.json").write_text(json.dumps(dict(id_index), indent=2) + "\n", encoding="utf-8")
    (index_dir / "product_index.json").write_text(json.dumps(dict(product_index), indent=2) + "\n", encoding="utf-8")
    (index_dir / "cwe_index.json").write_text(json.dumps(dict(cwe_index), indent=2) + "\n", encoding="utf-8")

    manifest = {
        "schema_version": INDEX_SCHEMA_VERSION,
        "built_at_utc": _utc_now(),
        "n_documents": len(docs),
        "n_current_records": len(records),
        "research_only": True,
        "production_rag_v1_untouched": True,
        "production_rag_v1_path": str(Path("datasets/retrieval/cyber_kb_v1")),
    }
    man_path = root / "manifests" / "ingestion_manifest.json"
    # Immutable append history
    hist = root / "manifests" / "ingestion_manifest_history.jsonl"
    with hist.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(manifest, ensure_ascii=False) + "\n")
    man_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def retrieve(
    query: str,
    *,
    top_k: int = 5,
    include_non_validated: bool = False,
    cve_id: str | None = None,
    product: str | None = None,
    cwe_id: str | None = None,
    base: Path | None = None,
) -> dict[str, Any]:
    """Research retrieval — quarantined/conflicting/retracted not presented as validated evidence."""
    root = base or RESEARCH_INDEX
    records = {r.canonical_id.upper(): r for r in list_current_records(base=root)}
    candidates: list[VulnRecord] = []

    if cve_id:
        rec = records.get(cve_id.upper())
        if rec:
            candidates = [rec]
    else:
        ids = set(CVE_RE.findall(query))
        cwes = set(x.upper() for x in CWE_RE.findall(query))
        if cwe_id:
            cwes.add(cwe_id.upper())
        q = query.lower()
        for rec in records.values():
            score_bits = 0
            if rec.canonical_id.upper() in {i.upper() for i in ids}:
                score_bits += 10
            if any(c in rec.cwe_ids for c in cwes):
                score_bits += 5
            if product and any(
                (product.lower() in (p.product or "").lower()) or (product.lower() in (p.vendor or "").lower())
                for p in rec.affected_products
            ):
                score_bits += 4
            text = rec.retrieval_text().lower()
            # simple term overlap
            terms = [t for t in re.findall(r"[a-z0-9\-]{3,}", q) if t not in {"the", "and", "for", "with"}]
            overlap = sum(1 for t in terms if t in text)
            score_bits += min(overlap, 6)
            if score_bits > 0:
                candidates.append(rec)

        # rank by score_bits recomputed
        def rank_key(r: VulnRecord) -> tuple:
            bits = 0
            if r.canonical_id.upper() in {i.upper() for i in ids}:
                bits += 10
            text = r.retrieval_text().lower()
            bits += sum(1 for t in re.findall(r"[a-z0-9\-]{3,}", q) if t in text)
            return (-bits, r.canonical_id)

        uniq = {r.canonical_id: r for r in candidates}
        candidates = sorted(uniq.values(), key=rank_key)

    hits = []
    for rank, rec in enumerate(candidates[: top_k * 3], start=1):
        status = rec.validation_status
        as_validated = status == "validated" and not rec.retracted
        if rec.retracted or status in {"retracted", "quarantined"}:
            evidence_role = "excluded_retracted_or_quarantined"
            if not include_non_validated:
                continue
        elif status == "conflicting":
            evidence_role = "conflicting_not_validated"
            if not include_non_validated:
                # still return but clearly labeled — do not present as validated
                pass
        elif status == "insufficient_evidence":
            evidence_role = "insufficient_evidence"
        elif status == "pending_validation":
            evidence_role = "pending_validation_not_authoritative"
        elif as_validated:
            evidence_role = "validated_evidence"
        else:
            evidence_role = status

        hits.append(
            {
                "rank": len(hits) + 1,
                "canonical_id": rec.canonical_id,
                "score": max(0.05, 1.0 - 0.05 * (len(hits))),
                "record_version": rec.record_version,
                "validation_status": rec.validation_status,
                "evidence_role": evidence_role,
                "source_ids": rec.raw_source_keys,
                "source_publication_timestamp": rec.source_publication_timestamp,
                "source_modification_timestamp": rec.source_modification_timestamp,
                "ingestion_timestamp": rec.ingestion_timestamp,
                "kev_status": rec.kev_status,
                "description_preview": (rec.description or "")[:240],
                "cwe_ids": rec.cwe_ids,
                "is_current": rec.is_current,
                "retracted": rec.retracted,
            }
        )
        if len(hits) >= top_k:
            break

    return {
        "query": query,
        "top_k": top_k,
        "n_hits": len(hits),
        "hits": hits,
        "index_schema_version": INDEX_SCHEMA_VERSION,
        "note": "Quarantined/conflicting/retracted records are never labeled validated_evidence.",
    }
