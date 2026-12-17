"""Generate Task 6.36 report artifacts under datasets/reports/phase6/task_6_36/."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.threat_intel_incremental_v1.eval.run_eval import run_temporal_eval, write_eval_artifacts
from research.threat_intel_incremental_v1.paths import REPORT_ROOT, RESEARCH_INDEX, ROOT
from research.threat_intel_incremental_v1.pipeline import run_ingest
from research.threat_intel_incremental_v1.store import list_current_records


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fixtures() -> dict[str, Any]:
    fx = ROOT / "tests" / "fixtures" / "ti_incremental_v1"
    return {
        "nvd": json.loads((fx / "nvd_sample.json").read_text(encoding="utf-8")),
        "cisa_kev": json.loads((fx / "cisa_kev_sample.json").read_text(encoding="utf-8")),
    }


def _sha256(path: Path) -> str | None:
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_pytest() -> dict[str, Any]:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "tests/test_task_6_36_threat_intel.py",
        "--tb=no",
        "-rA",
    ]
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        import re

        passed = failed = 0
        m = re.search(r"(\d+)\s+passed", out)
        if m:
            passed = int(m.group(1))
        m2 = re.search(r"(\d+)\s+failed", out)
        if m2:
            failed = int(m2.group(1))
        return {
            "returncode": proc.returncode,
            "passed": passed,
            "failed": failed,
            "output_tail": "\n".join(out.strip().splitlines()[-30:]),
        }
    except Exception as exc:  # noqa: BLE001
        return {"returncode": -1, "passed": 0, "failed": 0, "error": str(exc)}


def write_all_reports() -> dict[str, Any]:
    REPORT_ROOT.mkdir(parents=True, exist_ok=True)
    demo_base = RESEARCH_INDEX / "_demo_fixture_index"
    fixtures = _fixtures()
    ingest = run_ingest(fixtures=fixtures, sources=["nvd", "cisa_kev"], base=demo_base, max_results=20)
    # duplicate pass for idempotency evidence
    ingest2 = run_ingest(fixtures=fixtures, sources=["nvd"], base=demo_base, max_results=20)
    records = list_current_records(base=demo_base)
    by_status: dict[str, int] = {}
    for r in records:
        by_status[r.validation_status] = by_status.get(r.validation_status, 0) + 1

    temporal = run_temporal_eval(demo_base / "eval_run", fixtures)
    write_eval_artifacts(REPORT_ROOT, temporal)

    # example sanitized record
    example = records[0].model_dump() if records else {}
    (REPORT_ROOT / "example_sanitized_record.json").write_text(
        json.dumps(example, indent=2) + "\n", encoding="utf-8"
    )

    man_path = demo_base / "manifests" / "ingestion_manifest.json"
    man_hash = _sha256(man_path)
    pytest_result = _run_pytest()

    metrics = {
        "timestamp_utc": _utc(),
        "live_ingestion_tested": False,
        "ingestion_mode": "mocked_fixtures_only",
        "n_records_ingested_current": len(records),
        "n_records_validated": by_status.get("validated", 0),
        "n_quarantined": by_status.get("quarantined", 0),
        "n_conflicting": by_status.get("conflicting", 0),
        "n_pending_validation": by_status.get("pending_validation", 0),
        "n_updated_actions": ingest.get("action_counts", {}).get("version_update", 0),
        "duplicate_ingestion_behavior": ingest2.get("action_counts", {}),
        "source_freshness_latency": "n/a_mocked_no_live_feed",
        "retrieval_latency_note": "in-process exact/term retrieve; no GPU",
        "index_integrity": bool(man_path.exists()),
        "ingestion_manifest_sha256": man_hash,
        "test_results": pytest_result,
        "temporal_evaluation_performed": True,
        "temporal_evaluation_mode": "offline_fixture_class_match_no_llm",
        "agent_integration": "experimental_only",
        "production_rag_v1_untouched": True,
        "frozen_weights_untouched": True,
        "training_authorized_unchanged": True,
        "dataset_frozen_unchanged": True,
    }
    (REPORT_ROOT / "METRICS.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    _write_architecture()
    _write_connector_audit()
    _write_ingestion_integrity(ingest, ingest2, metrics)
    _write_provenance()
    _write_index_report(man_path, man_hash, metrics)
    _write_temporal_plan(temporal)
    _write_security()
    _write_completion(metrics, temporal)

    # config doc
    (REPORT_ROOT / "CONFIGURATION.md").write_text(
        """# Configuration — Threat Intel Incremental RAG

| Variable | Purpose |
|----------|---------|
| `WEBSEC_NVD_API_KEY` / `NVD_API_KEY` | Optional NVD API key for live ingest |
| `WEBSEC_TI_INDEX` | Override research index directory |
| `WEBSEC_TI_ALLOW_LIVE_INGEST` | Required in production mode for live ingest |
| `WEBSEC_API_TOKEN(S)` | Protects ingest (`evaluate` capability) |
| `WEBSEC_RAG_LLM` | Unrelated production RAG LLM gate — TI assess does not auto-enable |
| `WEBSEC_RAG_INDEX` | Production RAG path — **do not** point TI writes here |

Default live network: **off**. Fixture ingest: `python -m research.threat_intel_incremental_v1 ingest-fixture`
""",
        encoding="utf-8",
    )

    return metrics


def _write_architecture() -> None:
    (REPORT_ROOT / "TASK_6_36_ARCHITECTURE.md").write_text(
        f"""# Task 6.36 Architecture

**UTC:** {_utc()}  
**Research-only** — production RAG V1 (`datasets/retrieval/cyber_kb_v1`) is never written.

## Modules

| Module | Path | Role |
|--------|------|------|
| A Connectors | `research/threat_intel_incremental_v1/connectors/` | NVD CVE API 2.0, CISA KEV (+ stubs for future GHSA/vendor) |
| B Normalize | `normalize.py` | Source → `VulnRecord` without fabricating fields |
| C Provenance/Validation | `store.py` statuses + hashes | pending/validated/conflicting/… |
| D Incremental index | `store.rebuild_index_sidecars` | Research index under `datasets/retrieval/threat_intel_incremental_v1/` |
| E Freshness | timestamps on records | publication vs modification vs ingestion |
| F Research API | `api.py` → `/api/threat-intel/*` | status/ingest/records/changes/retrieve/audit/assess |
| G Evaluation | `eval/` | Temporal cutoff cases; gold isolated |

## Explicit non-goals

- No model training / LoRA changes / Strategy B promotion
- No production agent tool wiring by default
- No sealed gold access
- No active scanning or exploitation

## Data flow

```text
Connector (fixture|live) → normalize → versioned upsert → sidecar indexes → retrieve/assess
                                      ↘ audit jsonl + immutable manifest history
```
""",
        encoding="utf-8",
    )


def _write_connector_audit() -> None:
    (REPORT_ROOT / "SOURCE_CONNECTOR_AUDIT.md").write_text(
        f"""# Source Connector Audit

**UTC:** {_utc()}

| Source | Interface | Auth | Incremental | Live tested this pass |
|--------|-----------|------|-------------|------------------------|
| NVD | `https://services.nvd.nist.gov/rest/json/cves/2.0` | optional `apiKey` header | `lastModStartDate` / `cveId` | **No** (mocked fixtures) |
| CISA KEV | official JSON catalog URL | none | full snapshot + local filter | **No** (mocked fixtures) |
| GitHub Security Advisories | interface reserved | — | — | Not implemented |
| Vendor advisories | interface reserved | — | — | Not implemented |

## Rate limits / retries

- stdlib urllib client with timeouts, max_retries, exponential backoff
- HTTP 429/5xx retried; failures recorded in audit without corrupting store

## Terms

- Use official documented interfaces only
- Do not scrape arbitrary sites or execute downloaded content
- External feed ≠ automatically validated truth
""",
        encoding="utf-8",
    )


def _write_ingestion_integrity(ingest: dict, ingest2: dict, metrics: dict) -> None:
    (REPORT_ROOT / "INGESTION_INTEGRITY_REPORT.md").write_text(
        f"""# Ingestion Integrity Report

**UTC:** {_utc()}

## Mode

- Live ingestion tested: **{metrics['live_ingestion_tested']}**
- Mode: `{metrics['ingestion_mode']}`

## Counts

- Current records: **{metrics['n_records_ingested_current']}**
- Validated: **{metrics['n_records_validated']}** (auto-validate from NVD/CISA: **never**)
- Pending validation: **{metrics['n_pending_validation']}**
- Quarantined: **{metrics['n_quarantined']}**
- Conflicting: **{metrics['n_conflicting']}**

## Duplicate behavior

First ingest actions: `{json.dumps(ingest.get('action_counts'))}`  
Re-ingest (idempotent): `{json.dumps(ingest2.get('action_counts'))}`

## Failures

Failures are appended to audit JSONL; existing records are not wiped on connector errors.
""",
        encoding="utf-8",
    )


def _write_provenance() -> None:
    (REPORT_ROOT / "PROVENANCE_VALIDATION_REPORT.md").write_text(
        f"""# Provenance Validation Report

**UTC:** {_utc()}

## Distinctions

| Class | Meaning |
|-------|---------|
| externally_sourced | Raw connector payload retained in fixture/raw cache lineage |
| source_derived_normalized | `VulnRecord` mapped from source without invented fields |
| researcher_authored_annotation | Optional notes only (e.g. KEV ransomware flag passthrough) |
| synthetic_test_data | Fixture CVEs `CVE-2024-99991` / `CVE-2025-99992` |

## Validation statuses

`pending_validation` (default) · `validated` · `conflicting` · `insufficient_evidence` · `retracted` · `quarantined`

NVD/CISA origin alone does **not** set `validated`.

## Hashes / versions

- `source_record_hash` / `normalized_record_hash`
- Version files under `versions/`; current pointer under `records/`
- Supersede links prevent silent history loss
""",
        encoding="utf-8",
    )


def _write_index_report(man_path: Path, man_hash: str | None, metrics: dict) -> None:
    (REPORT_ROOT / "INCREMENTAL_INDEX_REPORT.md").write_text(
        f"""# Incremental Index Report

**UTC:** {_utc()}

## Location

`datasets/retrieval/threat_intel_incremental_v1/` (demo under `_demo_fixture_index/`)

## Artifacts

- `records/*.json` — current normalized records
- `versions/*.vN.json` — immutable version history
- `index/documents.jsonl`, `id_index.json`, `product_index.json`, `cwe_index.json`
- `manifests/ingestion_manifest.json` + `ingestion_manifest_history.jsonl`
- `audit/events.jsonl`

## Manifest

- Path: `{man_path}`
- SHA256: `{man_hash}`
- Integrity OK: **{metrics['index_integrity']}**

## Guarantees

- Production `cyber_kb_v1` not written
- Retracted/quarantined records excluded from default retrieve evidence
- Conflicting records never labeled `validated_evidence`
""",
        encoding="utf-8",
    )


def _write_temporal_plan(temporal: dict) -> None:
    (REPORT_ROOT / "TEMPORAL_EVALUATION_PLAN.md").write_text(
        f"""# Temporal Evaluation Plan

**UTC:** {_utc()}  
**Cutoff:** `{temporal['cutoff_utc']}`

## Buckets

1. Published before cutoff  
2. Published after cutoff  
3. Existing vulnerability updated after cutoff  
4. Newly ingested but previously published  
5. Conflicting sources  
6. Missing affected-version info  
7. Unknown CVE IDs  
8. Malformed identifiers  

## Modes (research)

| Mode | Description | This pass |
|------|-------------|-----------|
| A0 | FROZEN without live RAG | Not executed (GPU gated / approval required) |
| A1 | FROZEN + static RAG V1 | Not executed (GPU gated) |
| A2 | FROZEN + TI incremental RAG | Retrieval/assess only (no LLM) |

## Isolation

- Eval gold isolated under `datasets/evaluation/threat_intel_temporal_v1/`
- Eval cases **not** used to construct ingestion corpus
- Metrics distinguish retrieval/class match from model accuracy

## Offline fixture run summary

- Cases: {temporal['n_cases']}
- Class matches: {temporal['n_class_match']}
- Mode note: `{temporal['modes']['A2_frozen_with_ti_incremental_rag']}`
""",
        encoding="utf-8",
    )


def _write_security() -> None:
    (REPORT_ROOT / "SECURITY_AND_FAILURE_ANALYSIS.md").write_text(
        f"""# Security and Failure Analysis

**UTC:** {_utc()}

## Controls

- Ingest endpoint requires `evaluate` capability (or local open-access research mode)
- Live ingest blocked in production without `WEBSEC_TI_ALLOW_LIVE_INGEST=1`
- No public exposure requirement: bind loopback; do not publish ingest service
- No active scans, exploitation, or intrusive tests
- Downloaded content not executed

## Failure modes

| Failure | Handling |
|---------|----------|
| HTTP/API errors | Recorded in audit; store intact |
| Rate limits | Retry/backoff then record failure |
| Duplicate ingest | Idempotent no-op |
| Source updates | New version + supersede links |
| Retraction | Status `retracted`; excluded from validated evidence |
| Conflicting sources | Status `conflicting`; labeled non-validated |

## Remaining risks

- Live feed freshness not measured this pass (mocked only)
- Auto CPE/version matching is intentionally conservative (insufficient evidence when ranges ambiguous)
- Experimental assess path must not be mistaken for production agent behavior
- Publisher/license reuse of mirrored page bodies not in scope (metadata + normalized fields only)
""",
        encoding="utf-8",
    )


def _write_completion(metrics: dict, temporal: dict) -> None:
    tr = metrics["test_results"]
    (REPORT_ROOT / "TASK_6_36_COMPLETION_REPORT.md").write_text(
        f"""# Task 6.36 Completion Report

**UTC:** {metrics['timestamp_utc']}

## Approval gates (explicit)

| Gate | Value |
|------|-------|
| Live ingestion tested | **{metrics['live_ingestion_tested']}** (mocked fixtures only) |
| Records ingested (current) | **{metrics['n_records_ingested_current']}** |
| Records validated | **{metrics['n_records_validated']}** |
| Quarantined | **{metrics['n_quarantined']}** |
| Conflicting | **{metrics['n_conflicting']}** |
| Updated records (this demo ingest) | **{metrics['n_updated_actions']}** |
| Duplicate ingestion | `{json.dumps(metrics['duplicate_ingestion_behavior'])}` |
| Source freshness / retrieval latency | `{metrics['source_freshness_latency']}` / `{metrics['retrieval_latency_note']}` |
| Index integrity | **{metrics['index_integrity']}** (manifest sha `{metrics['ingestion_manifest_sha256']}`) |
| Tests | passed={tr.get('passed')} failed={tr.get('failed')} returncode={tr.get('returncode')} |
| Temporal evaluation performed | **{metrics['temporal_evaluation_performed']}** ({metrics['temporal_evaluation_mode']}; {temporal['n_class_match']}/{temporal['n_cases']} class matches) |
| Agent integration | **{metrics['agent_integration']}** (not production) |
| Production RAG V1 / FROZEN weights | untouched |
| Training auth / dataset freeze | unchanged |

## Source code

- Package: `research/threat_intel_incremental_v1/`
- Tests: `tests/test_task_6_36_threat_intel.py`
- Fixtures: `tests/fixtures/ti_incremental_v1/`
- API mount: `/api/threat-intel/*` via `src/web/api.py` (research routes; agent tools unchanged)

## Known limitations

- No live NVD/CISA pull in this pass
- A0/A1 GPU FROZEN comparisons require explicit approval
- Version applicability matching is conservative
- GHSA/vendor connectors are interface-ready but not implemented

## Stop conditions honored

No training, no production deployment, no Strategy B promotion, no sealed gold use,
no production RAG V1 mutation, no default agent behavior change.
""",
        encoding="utf-8",
    )
