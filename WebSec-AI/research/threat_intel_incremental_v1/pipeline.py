"""Ingestion pipeline: connectors → normalize → upsert → index sidecars."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.threat_intel_incremental_v1.connectors import CONNECTORS
from research.threat_intel_incremental_v1.normalize import normalize_connector_record
from research.threat_intel_incremental_v1.store import (
    append_audit,
    ensure_dirs,
    rebuild_index_sidecars,
    upsert_record,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_ingest(
    *,
    sources: list[str] | None = None,
    cve_ids: list[str] | None = None,
    since_modified: str | None = None,
    max_results: int = 50,
    max_results_by_source: dict[str, int] | None = None,
    use_live_network: bool = False,
    fixtures: dict[str, Any] | None = None,
    dry_run: bool = False,
    base: Path | None = None,
    ingestion_batch_id: str | None = None,
    scope_guards: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ensure_dirs(base)
    sources = sources or ["nvd", "cisa_kev"]
    started = _utc_now()
    connector_results = []
    actions: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    normalized_n = 0
    scope_guards = scope_guards or {}
    stopped_for_scope = False
    stop_reason: str | None = None

    raw_cache = (base or Path(".")) / "raw_cache"
    if base is not None:
        raw_cache.mkdir(parents=True, exist_ok=True)

    for name in sources:
        cls = CONNECTORS.get(name)
        if cls is None:
            failures.append({"source": name, "error": "unknown_connector"})
            continue
        src_max = (max_results_by_source or {}).get(name, max_results)
        result = cls().fetch(
            cve_ids=cve_ids,
            since_modified=since_modified,
            max_results=src_max,
            use_live_network=use_live_network,
            fixtures=fixtures,
        )

        # Scope guards for approved live pulls
        max_req = scope_guards.get(f"max_requests_{name}")
        if max_req is not None and result.request_count > int(max_req):
            stopped_for_scope = True
            stop_reason = f"{name}_request_count_{result.request_count}_exceeds_max_{max_req}"
            connector_results.append(
                {
                    "source": result.source,
                    "ok": False,
                    "n_records": 0,
                    "n_errors": 1,
                    "live_network_used": result.live_network_used,
                    "request_count": result.request_count,
                    "notes": stop_reason,
                    "errors": [{"error": stop_reason}],
                }
            )
            append_audit(
                {"event": "scope_stop", "source": name, "reason": stop_reason, "timestamp_utc": _utc_now()},
                base=base,
            )
            break

        max_store = scope_guards.get(f"max_store_{name}")
        records = list(result.records)
        if max_store is not None and len(records) > int(max_store):
            records = records[: int(max_store)]

        # Persist raw cache (no secrets; api key is header-only)
        if base is not None and result.live_network_used:
            meta = {
                "source": name,
                "retrieval_timestamp_utc": result.retrieval_timestamp_utc,
                "request_count": result.request_count,
                "n_records_returned": len(result.records),
                "n_records_stored_cap": len(records),
                "notes": result.notes,
                "errors": result.errors,
                "ingestion_batch_id": ingestion_batch_id,
                "api_key_used": False,  # presence not echoed with value; NVD key is optional
            }
            (raw_cache / f"{name}_request_metadata.json").write_text(
                json.dumps(meta, indent=2) + "\n", encoding="utf-8"
            )
            # Store capped raw items only
            slim = []
            for raw in records:
                slim.append(
                    {
                        "_connector": raw.get("_connector"),
                        "_retrieval_ts": raw.get("_retrieval_ts"),
                        "_catalog_version": raw.get("_catalog_version"),
                        "_date_released": raw.get("_date_released"),
                        "_nvd_total_results": raw.get("_nvd_total_results"),
                        "_raw": raw.get("_raw"),
                    }
                )
            (raw_cache / f"{name}_raw_capped.json").write_text(
                json.dumps(slim, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            # Per-source provenance snapshot (separate even for same CVE)
            by_id = {}
            for raw in records:
                rec = normalize_connector_record(
                    {
                        **raw,
                        "_ingestion_batch_id": ingestion_batch_id,
                        "_live_network": result.live_network_used,
                    }
                )
                if rec is None:
                    continue
                by_id[rec.canonical_id] = {
                    "canonical_id": rec.canonical_id,
                    "source_identifier": rec.source_identifier,
                    "source_url": rec.source_url,
                    "source_publisher": rec.source_publisher,
                    "source_publication_timestamp": rec.source_publication_timestamp,
                    "source_modification_timestamp": rec.source_modification_timestamp,
                    "ingestion_timestamp": rec.ingestion_timestamp,
                    "ingestion_batch_id": rec.ingestion_batch_id,
                    "source_record_hash": rec.source_record_hash,
                    "normalized_record_hash": rec.normalized_record_hash,
                    "schema_version": rec.schema_version,
                    "validation_status": rec.validation_status,
                }
            (raw_cache / f"{name}_source_provenance_snapshot.json").write_text(
                json.dumps(by_id, indent=2) + "\n", encoding="utf-8"
            )

        connector_results.append(
            {
                "source": result.source,
                "ok": result.ok,
                "n_records": len(records),
                "n_errors": len(result.errors),
                "live_network_used": result.live_network_used,
                "request_count": result.request_count,
                "notes": result.notes,
                "errors": result.errors,
            }
        )
        for err in result.errors:
            failures.append({"source": name, **err})
            append_audit({"event": "connector_error", "source": name, **err}, base=base)

        if not result.ok and not records:
            continue

        for raw in records:
            tagged = {
                **raw,
                "_ingestion_batch_id": ingestion_batch_id,
                "_live_network": result.live_network_used,
            }
            rec = normalize_connector_record(tagged)
            if rec is None:
                failures.append({"source": name, "error": "normalize_failed"})
                continue
            # Hard rule: live records stay pending_validation
            if result.live_network_used:
                rec.validation_status = "pending_validation"
            normalized_n += 1
            if dry_run:
                actions.append({"action": "dry_run", "canonical_id": rec.canonical_id, "source": name})
                continue
            out = upsert_record(rec, base=base)
            actions.append({"action": out["action"], "canonical_id": out["canonical_id"], "source": name})

    manifest = None
    if not dry_run and not stopped_for_scope:
        manifest = rebuild_index_sidecars(base=base)

    summary = {
        "started_utc": started,
        "finished_utc": _utc_now(),
        "sources": sources,
        "use_live_network": use_live_network,
        "live_ingestion_tested": bool(use_live_network),
        "dry_run": dry_run,
        "ingestion_batch_id": ingestion_batch_id,
        "connector_results": connector_results,
        "n_normalized": normalized_n,
        "actions": actions,
        "action_counts": _count_actions(actions),
        "n_failures_recorded": len(failures),
        "failures": failures[:50],
        "manifest": manifest,
        "stopped_for_scope": stopped_for_scope,
        "stop_reason": stop_reason,
        "production_rag_v1_untouched": True,
    }
    append_audit(
        {
            "event": "ingest_complete",
            "started_utc": summary["started_utc"],
            "finished_utc": summary["finished_utc"],
            "action_counts": summary["action_counts"],
            "use_live_network": use_live_network,
            "ingestion_batch_id": ingestion_batch_id,
            "stopped_for_scope": stopped_for_scope,
        },
        base=base,
    )
    return summary


def _count_actions(actions: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for a in actions:
        counts[a["action"]] = counts.get(a["action"], 0) + 1
    return counts
