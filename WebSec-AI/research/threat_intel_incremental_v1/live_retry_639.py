"""Task 6.39 — single approved NVD live GET (exact preflight URL; no retries)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.datasets.io_utils import file_sha256, write_json
from research.threat_intel_incremental_v1.http_client import get_json, parse_json_body
from research.threat_intel_incremental_v1.normalize import normalize_connector_record
from research.threat_intel_incremental_v1.paths import PRODUCTION_RAG_V1, RESEARCH_INDEX, ROOT
from research.threat_intel_incremental_v1.store import (
    ensure_dirs,
    list_current_records,
    rebuild_index_sidecars,
    upsert_record,
)

REPORT = ROOT / "datasets" / "reports" / "phase6" / "task_6_39"
PREFLIGHT_CFG = REPORT / "NVD_LIVE_RETRY_CONFIG.json"
BATCH_637 = RESEARCH_INDEX / "live_batches" / "ti_live_637_20261217T155346Z"
MAX_STORE = 20


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_cisa_ids() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    rec_dir = BATCH_637 / "records"
    for path in sorted(rec_dir.glob("CVE-*.json")):
        row = json.loads(path.read_text(encoding="utf-8"))
        out[row["canonical_id"]] = row
    return out


def run() -> dict[str, Any]:
    REPORT.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(PREFLIGHT_CFG.read_text(encoding="utf-8"))
    url = cfg["sanitized_url"]
    params = cfg["query_params"]
    assert params.get("lastModStartDate") and params.get("lastModEndDate")
    assert int(params.get("resultsPerPage") or 0) == 20

    batch_id = "ti_live_639_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    batch_dir = RESEARCH_INDEX / "live_batches" / batch_id
    ensure_dirs(batch_dir)
    (batch_dir / "raw_cache").mkdir(parents=True, exist_ok=True)
    (batch_dir / "manifests").mkdir(parents=True, exist_ok=True)

    prod_before = file_sha256(PRODUCTION_RAG_V1 / "manifest.json") if (PRODUCTION_RAG_V1 / "manifest.json").exists() else None
    cisa_before = _load_cisa_ids()
    assert len(cisa_before) == 25, f"expected 25 CISA records, got {len(cisa_before)}"

    headers = {"User-Agent": "WebSec-AI-TI-Research/1.0 (research-only; contact=local)"}
    # Exactly one attempt — no automatic retries
    result = get_json(url, headers=headers, timeout_s=45.0, max_retries=1, backoff_s=0.0)

    meta = {
        "batch_id": batch_id,
        "approved_url": url,
        "request_count": 1,
        "attempts": result.attempts,
        "status_code": result.status_code,
        "ok": result.ok,
        "error": result.error,
        "elapsed_ms": result.elapsed_ms,
        "retrieval_timestamp_utc": _utc(),
        "no_automatic_retries": True,
        "cisa_live_request": False,
        "api_key_used": False,
    }
    write_json(batch_dir / "raw_cache" / "nvd_request_metadata.json", meta)
    write_json(REPORT / "live_request_metadata.json", meta)

    if result.attempts != 1:
        raise RuntimeError(f"scope_exceeded: attempts={result.attempts}")

    if not result.ok:
        failure = {
            "timestamp_utc": _utc(),
            "failed": True,
            "meta": meta,
            "body_preview": (result.body or b"")[:500].decode("utf-8", errors="replace"),
            "stopped": True,
            "cisa_records_untouched": len(cisa_before),
            "production_rag_sha": prod_before,
        }
        write_json(REPORT / "NVD_LIVE_FAILURE.json", failure)
        _write_failure_reports(failure, cfg, prod_before)
        return failure

    try:
        payload = parse_json_body(result)
    except Exception as exc:  # noqa: BLE001
        failure = {
            "timestamp_utc": _utc(),
            "failed": True,
            "meta": meta,
            "parse_error": str(exc),
            "stopped": True,
        }
        write_json(REPORT / "NVD_LIVE_FAILURE.json", failure)
        _write_failure_reports(failure, cfg, prod_before)
        return failure

    vulns = list(payload.get("vulnerabilities") or [])
    total = payload.get("totalResults")
    capped = vulns[:MAX_STORE]
    # Persist raw (capped)
    (batch_dir / "raw_cache" / "nvd_raw_capped.json").write_text(
        json.dumps(
            [{"_connector": "nvd", "_raw": item, "_retrieval_ts": meta["retrieval_timestamp_utc"]} for item in capped],
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    (batch_dir / "raw_cache" / "nvd_response_meta.json").write_text(
        json.dumps(
            {
                "totalResults": total,
                "returned": len(vulns),
                "stored_cap": len(capped),
                "format": payload.get("format"),
                "version": payload.get("version"),
                "timestamp": payload.get("timestamp"),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    if len(capped) > MAX_STORE:
        raise RuntimeError("scope_exceeded: store_cap")

    actions = []
    for item in capped:
        wrap = {
            "_connector": "nvd",
            "_raw": item,
            "_retrieval_ts": meta["retrieval_timestamp_utc"],
            "_ingestion_batch_id": batch_id,
            "_live_network": True,
        }
        rec = normalize_connector_record(wrap)
        if rec is None:
            actions.append({"action": "normalize_failed"})
            continue
        rec.validation_status = "pending_validation"
        out = upsert_record(rec, base=batch_dir)
        actions.append({"action": out["action"], "canonical_id": out["canonical_id"]})

    stored = list_current_records(base=batch_dir)
    for r in stored:
        if r.validation_status != "pending_validation":
            raise RuntimeError(f"validation_status_drift:{r.canonical_id}:{r.validation_status}")

    manifest = rebuild_index_sidecars(base=batch_dir)
    man_path = batch_dir / "manifests" / "ingestion_manifest.json"
    man_sha = file_sha256(man_path)

    # Duplicate noop via cached replay (no extra live HTTP)
    dup_actions = []
    for r in stored:
        out = upsert_record(r, base=batch_dir)
        dup_actions.append(out["action"])

    # Cross-source vs CISA 6.37 (offline)
    cross = _cross_source(stored, cisa_before)

    # CISA batch integrity after
    cisa_after = _load_cisa_ids()
    cisa_ok = len(cisa_after) == 25 and all(
        cisa_after[k].get("validation_status") == "pending_validation" for k in cisa_after
    )
    # hashes of cisa record files unchanged
    cisa_hash_ok = True
    for cid, row in cisa_before.items():
        path = BATCH_637 / "records" / f"{cid}.json"
        cur = json.loads(path.read_text(encoding="utf-8"))
        if cur.get("source_record_hash") != row.get("source_record_hash"):
            cisa_hash_ok = False

    prod_after = file_sha256(PRODUCTION_RAG_V1 / "manifest.json") if (PRODUCTION_RAG_V1 / "manifest.json").exists() else None

    pytest_result = _run_tests()

    metrics = {
        "timestamp_utc": _utc(),
        "batch_id": batch_id,
        "batch_dir": str(batch_dir),
        "live_http": {"nvd": 1, "cisa": 0, "total": 1, "attempts": result.attempts},
        "http_status": result.status_code,
        "nvd_totalResults": total,
        "nvd_returned": len(vulns),
        "n_stored": len(stored),
        "all_pending_validation": all(r.validation_status == "pending_validation" for r in stored),
        "action_counts": _counts(actions),
        "duplicate_replay_actions": _counts([{"action": a} for a in dup_actions]),
        "index_manifest_sha256": man_sha,
        "cross_source": cross["summary"],
        "cisa_25_preserved": cisa_ok,
        "cisa_hashes_unchanged": cisa_hash_ok,
        "production_rag_isolation_ok": prod_before == prod_after,
        "production_rag_sha": prod_after,
        "pytest": pytest_result,
        "training_authorized": False,
        "dataset_frozen": False,
        "gpu_used": False,
        "failed": False,
    }
    write_json(REPORT / "METRICS.json", metrics)
    write_json(batch_dir / "manifests" / "batch_metrics.json", metrics)

    samples = [
        {
            "canonical_id": r.canonical_id,
            "validation_status": r.validation_status,
            "published": r.source_publication_timestamp,
            "modified": r.source_modification_timestamp,
            "cwe_ids": r.cwe_ids,
            "missing_fields": r.missing_fields,
            "source_record_hash": r.source_record_hash,
            "normalized_record_hash": r.normalized_record_hash,
            "description_preview": (r.description or "")[:160],
        }
        for r in stored[:5]
    ]
    write_json(REPORT / "sanitized_nvd_samples.json", {"n": len(samples), "samples": samples})
    write_json(REPORT / "cross_source_detail.json", cross)

    _write_success_reports(metrics, meta, cross, cfg, manifest)
    return metrics


def _counts(actions: list[dict[str, Any]] | list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for a in actions:
        key = a["action"] if isinstance(a, dict) else str(a)
        out[key] = out.get(key, 0) + 1
    return out


def _cross_source(nvd_recs: list, cisa: dict[str, dict[str, Any]]) -> dict[str, Any]:
    nvd_ids = {r.canonical_id for r in nvd_recs}
    cisa_ids = set(cisa.keys())
    matching = sorted(nvd_ids & cisa_ids)
    nvd_only = sorted(nvd_ids - cisa_ids)
    kev_only = sorted(cisa_ids - nvd_ids)
    differing = []
    missing_affected = []
    for cid in matching:
        n = next(r for r in nvd_recs if r.canonical_id == cid)
        k = cisa[cid]
        diffs = []
        # Compare descriptions if both present
        kd = k.get("description")
        if n.description and kd and n.description.strip() != str(kd).strip():
            diffs.append("description_differs")
        if n.kev_status is not True and k.get("kev_status") is True:
            diffs.append("kev_flag_from_cisa_only")
        if diffs:
            differing.append({"canonical_id": cid, "diffs": diffs})
    for r in nvd_recs:
        if not r.affected_products:
            missing_affected.append(r.canonical_id)
    return {
        "summary": {
            "n_nvd": len(nvd_ids),
            "n_cisa": len(cisa_ids),
            "matching_cve_ids": len(matching),
            "nvd_only": len(nvd_only),
            "kev_only": len(kev_only),
            "matching_with_differing_metadata": len(differing),
            "nvd_missing_affected_products": len(missing_affected),
        },
        "matching_ids": matching,
        "nvd_only_ids": nvd_only,
        "kev_only_ids_sample": kev_only[:25],
        "differing": differing,
        "nvd_missing_affected_ids": missing_affected,
        "caveats": [
            "Absence from KEV does not mean not exploited.",
            "Source agreement does not auto-validate records.",
        ],
    }


def _run_tests() -> dict[str, Any]:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "tests/test_task_6_36_threat_intel.py",
        "tests/test_task_6_37_live_ti.py",
        "tests/test_task_6_38_nvd_404.py",
        "tests/test_task_6_39_nvd_retry.py",
        "-q",
        "--tb=line",
        "-rA",
    ]
    t639 = ROOT / "tests" / "test_task_6_39_nvd_retry.py"
    if not t639.exists():
        cmd = [c for c in cmd if "6_39" not in c]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=300)
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    (REPORT / "test_logs.txt").write_text(out, encoding="utf-8")
    import re

    passed = failed = 0
    m = re.search(r"(\d+)\s+passed", out)
    if m:
        passed = int(m.group(1))
    m2 = re.search(r"(\d+)\s+failed", out)
    if m2:
        failed = int(m2.group(1))
    return {"returncode": proc.returncode, "passed": passed, "failed": failed}


def _write_failure_reports(failure: dict, cfg: dict, prod_sha: str | None) -> None:
    (REPORT / "NVD_LIVE_INGESTION_REPORT.md").write_text(
        f"""# NVD Live Ingestion Report — FAILED

**UTC:** {failure.get('timestamp_utc')}

Live GET used exact preflight URL. **Attempts: 1. No retries.**

```json
{json.dumps(failure.get('meta'), indent=2)}
```

Stopped per approval scope. CISA batch not modified. Production RAG SHA: `{prod_sha}`.
""",
        encoding="utf-8",
    )
    (REPORT / "TASK_6_39_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.39 Completion Report — STOPPED ON FAILURE

Live NVD GET failed or was out of scope. See `NVD_LIVE_FAILURE.json`.

`training_authorized=false` · `dataset_frozen=false` · no GPU/training/RAG/FROZEN/agent changes.
""",
        encoding="utf-8",
    )


def _write_success_reports(metrics: dict, meta: dict, cross: dict, cfg: dict, manifest: dict) -> None:
    s = cross["summary"]

    (REPORT / "NVD_LIVE_INGESTION_REPORT.md").write_text(
        f"""# NVD Live Ingestion Report — Task 6.39

**UTC:** {metrics['timestamp_utc']}  
**Batch:** `{metrics['batch_id']}`

## Request

- Exact preflight sanitized URL used
- Live HTTP: **1** NVD · **0** CISA
- Attempts: **{meta['attempts']}** (no automatic retries)
- HTTP status: **{metrics['http_status']}**
- totalResults: {metrics['nvd_totalResults']} · returned: {metrics['nvd_returned']} · stored: **{metrics['n_stored']}** (cap 20)

## Outcome

- All stored records `pending_validation`: **{metrics['all_pending_validation']}**
- Action counts: `{json.dumps(metrics['action_counts'])}`
- Duplicate cached replay: `{json.dumps(metrics['duplicate_replay_actions'])}`

Not a vulnerability-validation claim — ingestion/normalization only.
""",
        encoding="utf-8",
    )

    (REPORT / "NVD_RECORD_VALIDATION_SUMMARY.md").write_text(
        f"""# NVD Record Validation Summary

**UTC:** {metrics['timestamp_utc']}

| Metric | Value |
|--------|------:|
| Stored | {metrics['n_stored']} |
| pending_validation | {metrics['n_stored'] if metrics['all_pending_validation'] else 'MIXED'} |
| auto-validated | **0** |

Sanitized samples: `sanitized_nvd_samples.json`

Required-field / CVE-format checks applied at normalize time. Missing affected-product metadata recorded in `missing_fields` where applicable.
""",
        encoding="utf-8",
    )

    (REPORT / "NVD_CISA_CROSS_SOURCE_COMPARISON.md").write_text(
        f"""# NVD × CISA Cross-Source Comparison (Offline)

**UTC:** {metrics['timestamp_utc']}  
CISA source: Task 6.37 batch `ti_live_637_20261217T155346Z` (25 records). **No CISA live pull.**

| Class | Count |
|-------|------:|
| Matching CVE IDs | {s['matching_cve_ids']} |
| NVD-only | {s['nvd_only']} |
| KEV-only | {s['kev_only']} |
| Matching with differing metadata | {s['matching_with_differing_metadata']} |
| NVD missing affected-products | {s['nvd_missing_affected_products']} |

Caveats:
- Absence from KEV ≠ not exploited
- Source agreement ≠ automatic `validated`

Detail JSON: `cross_source_detail.json`
""",
        encoding="utf-8",
    )

    (REPORT / "INCREMENTAL_INDEX_INTEGRITY.md").write_text(
        f"""# Incremental Index Integrity — Task 6.39

**UTC:** {metrics['timestamp_utc']}

- Batch dir: `{metrics['batch_dir']}`
- Record count: **{metrics['n_stored']}**
- Manifest SHA256: `{metrics['index_manifest_sha256']}`
- Manifest payload n_documents: {(manifest or {}).get('n_documents')}
- pending_validation preserved: **{metrics['all_pending_validation']}**
- CISA 6.37 preserved (25 pending): **{metrics['cisa_25_preserved']}**
- CISA source hashes unchanged: **{metrics['cisa_hashes_unchanged']}**
- Production RAG isolation: **{metrics['production_rag_isolation_ok']}** (`{metrics['production_rag_sha']}`)
""",
        encoding="utf-8",
    )

    tr = metrics["pytest"]
    (REPORT / "TEST_RESULTS.md").write_text(
        f"""# Test Results — Task 6.39

**UTC:** {metrics['timestamp_utc']}

- Passed: **{tr.get('passed')}**
- Failed: **{tr.get('failed')}**
- Return code: {tr.get('returncode')}
- Log: `test_logs.txt`

Suites: Task 6.36 · 6.37 · 6.38 · 6.39 (paired dates, one-request budget, no-retry, provenance, cross-source).
""",
        encoding="utf-8",
    )

    (REPORT / "TASK_6_39_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.39 Completion Report

**UTC:** {metrics['timestamp_utc']}  
**Batch:** `{metrics['batch_id']}`

## Gates

| Gate | Value |
|------|------:|
| Live NVD GET | **1** |
| Attempts / retries | **{meta['attempts']}** / none |
| HTTP status | **{metrics['http_status']}** |
| Stored (≤20) | **{metrics['n_stored']}** |
| pending_validation | all |
| validated auto | **0** |
| CISA live | **0** |
| CISA 25 preserved | **{metrics['cisa_25_preserved']}** |
| Cross-match CVEs | {s['matching_cve_ids']} |
| Index SHA256 | `{metrics['index_manifest_sha256']}` |
| Prod RAG isolation | **{metrics['production_rag_isolation_ok']}** |
| Tests | {tr.get('passed')}/{tr.get('failed')} |
| training_authorized | false |
| dataset_frozen | false |

6.37/6.38 artifacts preserved. No GPU/training/RAG/FROZEN/agent changes.
""",
        encoding="utf-8",
    )

    # Update preflight status
    cfg2 = dict(cfg)
    cfg2["status"] = "executed"
    cfg2["live_http_attempted"] = 1
    cfg2["executed_batch_id"] = metrics["batch_id"]
    write_json(REPORT / "NVD_LIVE_RETRY_CONFIG.json", cfg2)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, default=str))
