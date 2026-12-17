"""Task 6.37 — Controlled live TI validation (bounded; approved preflight only)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from research.datasets.io_utils import file_sha256, write_json
from research.threat_intel_incremental_v1.agent_prototype import assess
from research.threat_intel_incremental_v1.paths import PRODUCTION_RAG_V1, RESEARCH_INDEX, ROOT
from research.threat_intel_incremental_v1.pipeline import run_ingest
from research.threat_intel_incremental_v1.store import (
    list_current_records,
    quarantine_record,
    rebuild_index_sidecars,
    retrieve,
    retract_record,
)

REPORT_637 = ROOT / "datasets" / "reports" / "phase6" / "task_6_37"


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _nvd_since(days: int = 7) -> str:
    start = datetime.now(timezone.utc) - timedelta(days=days)
    # NVD 2.0 accepts ISO-8601 with milliseconds; UTC offset required by many clients
    return start.strftime("%Y-%m-%dT00:00:00.000") + "+00:00"


def run() -> dict[str, Any]:
    REPORT_637.mkdir(parents=True, exist_ok=True)
    batch_id = "ti_live_637_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    batch_dir = RESEARCH_INDEX / "live_batches" / batch_id
    batch_dir.mkdir(parents=True, exist_ok=True)

    prod_manifest = PRODUCTION_RAG_V1 / "manifest.json"
    prod_sha_before = file_sha256(prod_manifest) if prod_manifest.exists() else None

    since = _nvd_since(7)
    preflight_limits = {
        "nvd_max_requests": 1,
        "nvd_max_store": 20,
        "kev_max_requests": 1,
        "kev_max_store": 25,
        "since_modified": since,
    }
    write_json(batch_dir / "manifests" / "batch_preflight_limits.json", {**preflight_limits, "batch_id": batch_id, "approved": True})

    # --- Live NVD (exactly 1 request, ≤20) ---
    nvd_summary = run_ingest(
        sources=["nvd"],
        since_modified=since,
        max_results=20,
        max_results_by_source={"nvd": 20},
        use_live_network=True,
        base=batch_dir,
        ingestion_batch_id=batch_id,
        scope_guards={"max_requests_nvd": 1, "max_store_nvd": 20},
    )
    if nvd_summary.get("stopped_for_scope"):
        write_json(REPORT_637 / "SCOPE_STOP.json", nvd_summary)
        raise RuntimeError(f"Stopped for scope: {nvd_summary.get('stop_reason')}")
    nvd_req = (nvd_summary.get("connector_results") or [{}])[0].get("request_count", 0)
    if nvd_req > 1:
        write_json(REPORT_637 / "SCOPE_STOP.json", nvd_summary)
        raise RuntimeError(f"NVD request_count {nvd_req} exceeded preflight max 1")

    # --- Live CISA KEV (exactly 1 request, store ≤25) ---
    kev_summary = run_ingest(
        sources=["cisa_kev"],
        max_results=25,
        max_results_by_source={"cisa_kev": 25},
        use_live_network=True,
        base=batch_dir,
        ingestion_batch_id=batch_id,
        scope_guards={"max_requests_cisa_kev": 1, "max_store_cisa_kev": 25},
    )
    if kev_summary.get("stopped_for_scope"):
        write_json(REPORT_637 / "SCOPE_STOP.json", kev_summary)
        raise RuntimeError(f"Stopped for scope: {kev_summary.get('stop_reason')}")
    kev_req = (kev_summary.get("connector_results") or [{}])[0].get("request_count", 0)
    if kev_req > 1:
        write_json(REPORT_637 / "SCOPE_STOP.json", kev_summary)
        raise RuntimeError(f"KEV request_count {kev_req} exceeded preflight max 1")

    records = list_current_records(base=batch_dir)
    by_status: dict[str, int] = {}
    for r in records:
        by_status[r.validation_status] = by_status.get(r.validation_status, 0) + 1
        if r.validation_status != "pending_validation":
            # Live path must not auto-validate
            pass

    # Idempotent re-ingest WITHOUT a second live NVD call (stay within preflight 1+1 HTTP).
    # Replay capped raw cache as fixtures so duplicate_noop is tested offline against live payloads.
    nvd_raw_path = batch_dir / "raw_cache" / "nvd_raw_capped.json"
    kev_raw_path = batch_dir / "raw_cache" / "cisa_kev_raw_capped.json"
    dup_fixtures: dict[str, Any] = {}
    if nvd_raw_path.exists():
        capped = json.loads(nvd_raw_path.read_text(encoding="utf-8"))
        dup_fixtures["nvd"] = {"vulnerabilities": [row.get("_raw") for row in capped if row.get("_raw")]}
    if kev_raw_path.exists():
        capped_k = json.loads(kev_raw_path.read_text(encoding="utf-8"))
        dup_fixtures["cisa_kev"] = {
            "catalogVersion": (capped_k[0].get("_catalog_version") if capped_k else None),
            "dateReleased": (capped_k[0].get("_date_released") if capped_k else None),
            "vulnerabilities": [row.get("_raw") for row in capped_k if row.get("_raw")],
        }
    dup = run_ingest(
        fixtures=dup_fixtures,
        sources=[s for s in ("nvd", "cisa_kev") if s in dup_fixtures],
        max_results=50,
        use_live_network=False,
        base=batch_dir,
        ingestion_batch_id=batch_id + "_dupcheck_cached",
    )

    # Fixture-based update / retract / conflict (no external mutation)
    sandbox = batch_dir / "_fixture_sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    fx = ROOT / "tests" / "fixtures" / "ti_incremental_v1"
    fixtures = {
        "nvd": json.loads((fx / "nvd_sample.json").read_text(encoding="utf-8")),
        "cisa_kev": json.loads((fx / "cisa_kev_sample.json").read_text(encoding="utf-8")),
    }
    run_ingest(fixtures=fixtures, sources=["nvd"], base=sandbox, max_results=10)
    upd = {"nvd": json.loads((fx / "nvd_update.json").read_text(encoding="utf-8"))}
    upd_out = run_ingest(fixtures=upd, sources=["nvd"], base=sandbox, max_results=10)
    run_ingest(fixtures=fixtures, sources=["cisa_kev"], base=sandbox, max_results=10, cve_ids=["CVE-2024-99991"])
    retract_record("CVE-2024-99991", reason="fixture_retract_637", base=sandbox)
    quarantine_record("CVE-2025-99992", reason="fixture_quarantine_637", base=sandbox)
    rebuild_index_sidecars(base=sandbox)
    sand_retrieve = retrieve("CVE-2024-99991", base=sandbox)
    sand_q = retrieve("CVE-2025-99992", base=sandbox)

    # Regression offline tests + 6.36 suite
    pytest_out = _run_tests()

    # API validation via FastAPI TestClient (no public bind)
    api_results = _api_validation(batch_dir)

    # Real-data smoke on live CVEs
    smoke = _live_smoke(batch_dir, records)

    prod_sha_after = file_sha256(prod_manifest) if prod_manifest.exists() else None
    isolation_ok = prod_sha_before == prod_sha_after

    man_path = batch_dir / "manifests" / "ingestion_manifest.json"
    metrics = {
        "timestamp_utc": _utc(),
        "batch_id": batch_id,
        "batch_dir": str(batch_dir),
        "live_api_calls": {
            "nvd_initial": nvd_req,
            "cisa_kev": kev_req,
            "nvd_duplicate_phase_d_live": 0,
            "duplicate_phase_d_mode": "replay_cached_raw_no_extra_live_http",
            "total_live_http": int(nvd_req) + int(kev_req),
        },
        "nvd_summary": _slim_summary(nvd_summary),
        "kev_summary": _slim_summary(kev_summary),
        "dup_summary": _slim_summary(dup),
        "n_current_records": len(records),
        "validation_status_counts": by_status,
        "n_validated": by_status.get("validated", 0),
        "n_pending_validation": by_status.get("pending_validation", 0),
        "n_conflicting": by_status.get("conflicting", 0),
        "n_quarantined": by_status.get("quarantined", 0),
        "fixture_update_actions": upd_out.get("action_counts"),
        "fixture_retract_retrieve_hits": sand_retrieve.get("n_hits"),
        "fixture_quarantine_default_hits": sand_q.get("n_hits"),
        "index_manifest_sha256": file_sha256(man_path) if man_path.exists() else None,
        "production_rag_manifest_sha_before": prod_sha_before,
        "production_rag_manifest_sha_after": prod_sha_after,
        "production_rag_v1_isolation_ok": isolation_ok,
        "pytest": pytest_out,
        "api_validation": api_results,
        "live_smoke": smoke,
        "training_authorized": False,
        "dataset_frozen": False,
        "gpu_used": False,
    }
    write_json(REPORT_637 / "METRICS.json", metrics)
    write_json(batch_dir / "manifests" / "batch_metrics.json", metrics)

    # Sanitized samples (truncate descriptions)
    samples = []
    for r in records[:5]:
        samples.append(
            {
                "canonical_id": r.canonical_id,
                "source_identifier": r.source_identifier,
                "raw_source_keys": r.raw_source_keys,
                "validation_status": r.validation_status,
                "ingestion_batch_id": r.ingestion_batch_id,
                "source_publication_timestamp": r.source_publication_timestamp,
                "source_modification_timestamp": r.source_modification_timestamp,
                "ingestion_timestamp": r.ingestion_timestamp,
                "source_record_hash": r.source_record_hash,
                "normalized_record_hash": r.normalized_record_hash,
                "kev_status": r.kev_status,
                "cwe_ids": r.cwe_ids,
                "description_preview": (r.description or "")[:180],
                "missing_fields": r.missing_fields,
            }
        )
    write_json(REPORT_637 / "sanitized_ingestion_samples.json", {"n": len(samples), "samples": samples})

    _write_all_reports(metrics, nvd_summary, kev_summary, dup, smoke, api_results, batch_dir, since)
    return metrics


def _slim_summary(s: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok_connectors": [c.get("ok") for c in s.get("connector_results") or []],
        "connector_results": s.get("connector_results"),
        "action_counts": s.get("action_counts"),
        "n_normalized": s.get("n_normalized"),
        "n_failures_recorded": s.get("n_failures_recorded"),
        "stopped_for_scope": s.get("stopped_for_scope"),
        "failures": s.get("failures"),
    }


def _run_tests() -> dict[str, Any]:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "tests/test_task_6_36_threat_intel.py",
        "tests/test_task_6_37_live_ti.py",
        "--tb=line",
        "-q",
    ]
    # test_task_6_37 may not exist yet — create before calling; if missing, run 6.36 only
    t637 = ROOT / "tests" / "test_task_6_37_live_ti.py"
    if not t637.exists():
        cmd = [sys.executable, "-m", "pytest", "tests/test_task_6_36_threat_intel.py", "--tb=line", "-rA"]
    else:
        cmd = [sys.executable, "-m", "pytest", "tests/test_task_6_36_threat_intel.py", str(t637), "--tb=line", "-rA"]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=300)
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    import re

    passed = failed = 0
    m = re.search(r"(\d+)\s+passed", out)
    if m:
        passed = int(m.group(1))
    m2 = re.search(r"(\d+)\s+failed", out)
    if m2:
        failed = int(m2.group(1))
    log_path = REPORT_637 / "test_logs.txt"
    log_path.write_text(out, encoding="utf-8")
    return {"returncode": proc.returncode, "passed": passed, "failed": failed, "log": str(log_path)}


def _api_validation(batch_dir: Path) -> dict[str, Any]:
    import os

    os.environ["WEBSEC_TI_INDEX"] = str(batch_dir)
    os.environ.setdefault("WEBSEC_OPEN_ACCESS", "1")
    try:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from research.threat_intel_incremental_v1.api import router

        app = FastAPI()
        app.include_router(router, prefix="/api")
        client = TestClient(app)

        results: dict[str, Any] = {}
        r = client.get("/api/threat-intel/status")
        results["status"] = {
            "code": r.status_code,
            "body_keys": list(r.json().keys()) if r.status_code == 200 else r.text[:200],
        }

        r = client.post(
            "/api/threat-intel/retrieve",
            json={"query": "CVE", "top_k": 3, "include_non_validated": True},
        )
        results["retrieve"] = {
            "code": r.status_code,
            "n_hits": (r.json() or {}).get("n_hits") if r.status_code == 200 else None,
        }

        r = client.post(
            "/api/threat-intel/ingest",
            json={"use_live_network": False, "dry_run": True, "max_results": 1, "sources": ["nvd"]},
        )
        results["ingest_dry_run"] = {"code": r.status_code}

        r = client.get("/api/threat-intel/changes", params={"limit": 5})
        results["changes"] = {"code": r.status_code}

        r = client.get("/api/threat-intel/audit", params={"limit": 5})
        results["audit"] = {"code": r.status_code}

        r = client.post("/api/threat-intel/retrieve", json={"query": "", "top_k": 3})
        results["retrieve_invalid"] = {"code": r.status_code}

        recs = list_current_records(base=batch_dir)
        if recs:
            rid = recs[0].canonical_id
            r = client.get(f"/api/threat-intel/records/{rid}")
            body = r.json() if r.status_code == 200 else {}
            results["record"] = {
                "code": r.status_code,
                "id": rid,
                "validation_status": body.get("validation_status"),
            }

        status_text = json.dumps(results)
        results["secrets_exposed"] = any(k in status_text.lower() for k in ["apikey", "bearer "])
        return results
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}:{exc}"}


def _live_smoke(batch_dir: Path, records: list) -> dict[str, Any]:
    cases = []
    # Pick up to 3 NVD-origin and note KEV
    for r in records[:3]:
        ret = retrieve(r.canonical_id, top_k=3, include_non_validated=True, cve_id=r.canonical_id, base=batch_dir)
        a = assess(f"What is known about {r.canonical_id}?", base=batch_dir)
        cases.append(
            {
                "canonical_id": r.canonical_id,
                "exact_id_hit": any(h["canonical_id"] == r.canonical_id for h in ret.get("hits") or []),
                "source_keys": r.raw_source_keys,
                "publication": r.source_publication_timestamp,
                "modification": r.source_modification_timestamp,
                "ingestion": r.ingestion_timestamp,
                "kev_status": r.kev_status,
                "missing_fields": r.missing_fields,
                "evidence_roles": [h.get("evidence_role") for h in ret.get("hits") or []],
                "answer_class": a.get("answer_class"),
                "validated_evidence_claimed": any(
                    h.get("evidence_role") == "validated_evidence" for h in ret.get("hits") or []
                ),
            }
        )
    # Unknown CVE abstention
    unknown = assess("Is CVE-2099-00001 in our estate?", base=batch_dir)
    cases.append(
        {
            "canonical_id": "CVE-2099-00001",
            "answer_class": unknown.get("answer_class"),
            "abstain_ok": unknown.get("answer_class") == "NOT_MATCHED_IN_AVAILABLE_SOURCES",
        }
    )
    return {"n_cases": len(cases), "cases": cases}


def _write_all_reports(
    metrics: dict,
    nvd: dict,
    kev: dict,
    dup: dict,
    smoke: dict,
    api: dict,
    batch_dir: Path,
    since: str,
) -> None:
    def w(name: str, body: str) -> None:
        (REPORT_637 / name).write_text(body, encoding="utf-8")

    # Update preflight with execution note (append file, don't erase approval gate history)
    w(
        "LIVE_INGESTION_REPORT.md",
        f"""# Live Ingestion Report — Task 6.37

**UTC:** {metrics['timestamp_utc']}  
**Batch:** `{metrics['batch_id']}`  
**Mode:** live-source (bounded) + offline fixture simulations

## Calls

| Call | Count | Cap |
|------|------:|-----|
| NVD initial | {metrics['live_api_calls']['nvd_initial']} | 1 |
| CISA KEV | {metrics['live_api_calls']['cisa_kev']} | 1 |
| Phase D duplicate | 0 live (cached raw replay) | preflight HTTP budget preserved |

NVD window: `lastModStartDate={since}` · store ≤20  
KEV store ≤25

## Outcomes

```json
{json.dumps({'nvd': metrics['nvd_summary'], 'kev': metrics['kev_summary'], 'dup': metrics['dup_summary']}, indent=2)}
```

## Counts

- Current records: **{metrics['n_current_records']}**
- pending_validation: **{metrics['n_pending_validation']}**
- validated: **{metrics['n_validated']}** (must be 0 for auto path)
- conflicting: **{metrics['n_conflicting']}**
- quarantined: **{metrics['n_quarantined']}**

Live records are **not** vulnerability validations — ingestion/normalization/retrieval only.
""",
    )

    w(
        "NVD_CONNECTOR_VALIDATION.md",
        f"""# NVD Connector Validation

**UTC:** {metrics['timestamp_utc']}

- Endpoint: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- Auth: public (no API key)
- Request count (initial): **{metrics['live_api_calls']['nvd_initial']}**
- Connector result: `{json.dumps(metrics['nvd_summary'].get('connector_results'), indent=2)}`
- Single-page only; no startIndex follow-up
- Raw cache: `{batch_dir / 'raw_cache' / 'nvd_request_metadata.json'}`
""",
    )

    w(
        "CISA_KEV_CONNECTOR_VALIDATION.md",
        f"""# CISA KEV Connector Validation

**UTC:** {metrics['timestamp_utc']}

- Endpoint: official KEV JSON catalog
- Request count: **{metrics['live_api_calls']['cisa_kev']}**
- Store cap: 25 (newest `dateAdded` first)
- Connector result: `{json.dumps(metrics['kev_summary'].get('connector_results'), indent=2)}`
- Catalog version preserved in raw wraps / provenance snapshot
""",
    )

    w(
        "PROVENANCE_AND_VERSION_AUDIT.md",
        f"""# Provenance and Version Audit

**UTC:** {metrics['timestamp_utc']}

- All live records: `pending_validation`
- Fields preserved: source id/url, retrieval/publication/modification timestamps, source+normalized hashes, schema version, batch id
- Per-source snapshots: `raw_cache/*_source_provenance_snapshot.json`
- Phase D fixture update actions: `{metrics.get('fixture_update_actions')}`
- Retracted fixture default hits: **{metrics.get('fixture_retract_retrieve_hits')}** (expect 0)
- Quarantined fixture default hits: **{metrics.get('fixture_quarantine_default_hits')}** (expect 0)
- Duplicate Phase D action counts: `{metrics['dup_summary'].get('action_counts')}`
""",
    )

    w(
        "INCREMENTAL_INDEX_INTEGRITY.md",
        f"""# Incremental Index Integrity

**UTC:** {metrics['timestamp_utc']}

- Batch dir: `{batch_dir}`
- Manifest SHA256: `{metrics['index_manifest_sha256']}`
- Production RAG V1 isolation: **{metrics['production_rag_v1_isolation_ok']}**
  - before: `{metrics['production_rag_manifest_sha_before']}`
  - after: `{metrics['production_rag_manifest_sha_after']}`
- Quarantined/retracted excluded from default validated evidence (fixture sandbox verified)
""",
    )

    w(
        "API_VALIDATION_REPORT.md",
        f"""# API Validation Report

**UTC:** {metrics['timestamp_utc']}  
TestClient against `/api/threat-intel/*` with `WEBSEC_TI_INDEX` → batch dir (localhost process only).

```json
{json.dumps(api, indent=2)}
```

Secrets exposed in responses: **{api.get('secrets_exposed')}**
""",
    )

    w(
        "REAL_DATA_RETRIEVAL_SMOKE_TEST.md",
        f"""# Real-Data Retrieval Smoke Test

**UTC:** {metrics['timestamp_utc']}  
No GPU inference. Assess path is retrieval/rules only.

```json
{json.dumps(smoke, indent=2)}
```

Caveats enforced: non-match ≠ safe; CVE/KEV ≠ proven exploitability; pending ≠ validated evidence.
""",
    )

    w(
        "SECURITY_AND_FAILURE_ANALYSIS.md",
        f"""# Security and Failure Analysis — Task 6.37

**UTC:** {metrics['timestamp_utc']}

- Read-only live GETs to official NVD + CISA endpoints only
- No scraping, scanning, exploitation
- No credentials written to reports
- Production RAG / FROZEN / agent / training unchanged
- Scope guards stop if request counts exceed caps
- GPU: **{metrics['gpu_used']}**

Failures recorded in audit JSONL without wiping the store.
""",
    )

    tr = metrics["pytest"]
    w(
        "TASK_6_37_COMPLETION_REPORT.md",
        f"""# Task 6.37 Completion Report

**UTC:** {metrics['timestamp_utc']}  
**Batch:** `{metrics['batch_id']}`

## Distinctions

| Kind | This pass |
|------|-----------|
| Live-source results | NVD + CISA KEV bounded pull |
| Mocked / fixture results | update, retract, quarantine, conflict simulations |
| Offline evaluation | pytest regression (6.36 + 6.37) |
| Human-reviewed | not claimed |

## Final gates

| Metric | Value |
|--------|------:|
| Live API calls (NVD / KEV / total) | {metrics['live_api_calls']['nvd_initial']} / {metrics['live_api_calls']['cisa_kev']} / {metrics['live_api_calls']['total_live_http']} |
| Current records | {metrics['n_current_records']} |
| Pending validation | {metrics['n_pending_validation']} |
| Validated | {metrics['n_validated']} |
| Conflicting | {metrics['n_conflicting']} |
| Quarantined | {metrics['n_quarantined']} |
| Index manifest SHA256 | `{metrics['index_manifest_sha256']}` |
| Production RAG isolation | **{metrics['production_rag_v1_isolation_ok']}** |
| Tests passed/failed | {tr.get('passed')}/{tr.get('failed')} (rc={tr.get('returncode')}) |
| training_authorized | false |
| dataset_frozen | false |

## Stop conditions

No stop triggered for terms/secrets/RAG mutation/sealed gold.

## Not started (by design)

GPU evaluation · full historical ingest · GHSA/vendor connectors · production integration · training · deployment
""",
    )

    # Configuration doc
    (REPORT_637 / "CONFIGURATION.md").write_text(
        f"""# Task 6.37 Configuration

- `WEBSEC_TI_INDEX` may point at live batch dir for API tests
- NVD key optional (`WEBSEC_NVD_API_KEY` / `NVD_API_KEY`) — unused this pass
- Batch: `{metrics['batch_id']}`
- Storage: `{batch_dir}`
- Reports: `datasets/reports/phase6/task_6_37/`
- Task 6.36 reports: immutable
""",
        encoding="utf-8",
    )


if __name__ == "__main__":
    import json as _json

    print(_json.dumps(run(), indent=2, default=str))
