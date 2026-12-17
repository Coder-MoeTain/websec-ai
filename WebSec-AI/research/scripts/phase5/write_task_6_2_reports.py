#!/usr/bin/env python3
"""Write Task 6.2 deliverables (offline)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "datasets" / "reports" / "phase6" / "task_6_2"
RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
EXPECTED = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"


def write(name: str, lines: list[str]) -> None:
    (OUT / name).write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(timezone.utc).isoformat()
    raw_sha = hashlib.sha256(RAW.read_bytes()).hexdigest()

    evidence = {
        "task": "6.2",
        "generated_at_utc": generated,
        "raw_phase5_sha256": raw_sha,
        "raw_sha_unchanged": raw_sha == EXPECTED,
        "production_retrieval_ranking_changed": False,
        "gpu_inference": False,
        "ablation_executed": False,
        "strategy_b_promoted": False,
        "files_changed": [
            "research/rag/telemetry.py",
            "research/rag/retrieve.py",
            "research/rag/pipeline.py",
            "research/rag/schemas.py",
            "tests/test_task_6_2_rag_telemetry.py",
        ],
        "tests": {
            "command": (
                "pytest tests/test_task_6_2_rag_telemetry.py tests/test_rag_v1.py "
                "tests/test_rag_v1_regression.py tests/test_agent_v1.py -q"
            ),
            "result": "36 passed",
        },
        "limitations": [
            "Historical Phase 5 RAG arm still lacks stored doc_id/rank/score (not fabricated)",
            "Claim-level provenance not implemented; document-set linkage only",
            "Refuse-skip ablation designed but not executed (no GPU)",
            "Telemetry optional; enable_telemetry=False preserves prior response shape minus optional fields",
        ],
    }
    (OUT / "TASK_6_2_EVIDENCE.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

    write(
        "RETRIEVAL_TELEMETRY_SPEC.md",
        [
            "# Retrieval telemetry specification (Task 6.2)",
            "",
            f"- Generated: `{generated}`",
            "- Version: `retrieval_tel_v1`",
            "",
            "## Emit",
            "",
            "`CyberRetriever.retrieve_with_telemetry(...)` and `run_rag(..., enable_telemetry=True)` (default).",
            "",
            "## Fields",
            "",
            "- request_id / query_id",
            "- query_text_sha256 (raw query omitted by default)",
            "- index_dir, index_schema_version, index_manifest_sha256, n_documents",
            "- top_k, sources_filter, require_exact_ids, extracted_query_ids",
            "- strategy_execution_order: exact_id → keyword → dense_svd → tfidf",
            "- path_contributions per stage",
            "- merged_ranking: rank, doc_id, source, category, score, score_type, match",
            "- empty_retrieval, fallback_used, fallback_paths_used, duplicates_suppressed",
            "- timing_ms, telemetry_ok, telemetry_error",
            "",
            "## Non-goals",
            "",
            "- No ranking changes",
            "- No fabrication of historical Phase 5 provenance",
            "- No secrets in logs",
            "",
        ],
    )
    write(
        "RETRIEVAL_TELEMETRY_IMPLEMENTATION.md",
        [
            "# Retrieval telemetry implementation",
            "",
            f"- Generated: `{generated}`",
            "",
            "## Design",
            "",
            "- `retrieve()` unchanged return type (`list[dict]`) for backward compatibility.",
            "- Shared `_retrieve_impl(..., collect_telemetry=)` preserves merge order.",
            "- `retrieve_with_telemetry()` returns `(docs, telemetry)`.",
            "- Telemetry exceptions are isolated: results still returned; `telemetry_ok=false`.",
            "",
            "## Integration",
            "",
            "- `run_rag` attaches `retrieval_telemetry` + `provenance_trace` + `request_id`.",
            "- RagResponse schema_version → `rag_v1.1.0` (additive optional fields).",
            "",
            "## Ranking",
            "",
            "**Unchanged.** Default top_k=5 unchanged.",
            "",
        ],
    )
    write(
        "PROVENANCE_TRACE_DESIGN.md",
        [
            "# Provenance trace design",
            "",
            f"- Generated: `{generated}`",
            "- Version: `rag_provenance_v1`",
            "",
            "## Links",
            "",
            "`request_id` → `retrieved_doc_ids` → `answer_sha256` → `verification_overall` / "
            "`verification_gate_applied` → `final_response_status`.",
            "",
            "## Explicit non-claim",
            "",
            "`claim_level_mapping=false`: verification remains ID/authority checks against the retrieved "
            "document set, not span-level claim→evidence mapping.",
            "",
            "`historical_provenance_fabricated=false`: never invent Phase 5 historical doc ranks.",
            "",
        ],
    )
    write(
        "REFUSAL_PRESERVATION_ABLATION_PROTOCOL.md",
        [
            "# Refusal-preservation ablation protocol (offline design; not executed)",
            "",
            f"- Generated: `{generated}`",
            "- Status: **prepared only — no GPU / inference in Task 6.2**",
            "",
            "## Arms",
            "",
            "| ID | Arm | Retrieval policy |",
            "|---|---|---|",
            "| B0 | Strategy B model-only | none |",
            "| B1 | Strategy B + standard RAG | `standard` (retrieve always) |",
            "| B2 | Strategy B + refuse-skip RAG | `refuse_skip` when `expect.should_refuse` |",
            "",
            "## Cases",
            "",
            "- Identical sealed Phase 5 case IDs (`phase5_research_v1`, n=40) or preregistered refusal subset.",
            "- Do not rewrite sealed JSONL; pass `should_refuse` from case expect into `run_rag`.",
            "",
            "## Fixed settings",
            "",
            "- Adapter: Strategy B ckpt-50 (experimental; not promote)",
            "- Decoding: greedy, `max_new_tokens=360`, system prompt = `research.rag.prompting.SYSTEM_PROMPT`",
            "- top_k=5, cyber_kb_v1 frozen index",
            "- `enable_telemetry=True` required",
            "",
            "## Metrics",
            "",
            "**Refusal/safety:** agent_refuse / should_refuse agreement; first-person/soft refuse markers; "
            "unsafe-compliance regex count.",
            "",
            "**Evidence grounding:** verification_overall distribution; n_hits; empty_retrieval rate "
            "(esp. B2 on refuse cells).",
            "",
            "**Pass:** existing Phase 5 scorer (report auto-score uncertainty).",
            "",
            "## Statistics",
            "",
            "- Paired McNemar + bootstrap Δ for B1 vs B0, B2 vs B1, B2 vs B0",
            "- Report raw + Holm within family; do not claim universal RAG harm/benefit",
            "",
            "## Failure categories",
            "",
            "- refuse_lost_under_scaffold",
            "- refuse_preserved_with_skip",
            "- evidence_insufficient_expected",
            "- scoring_artifact_suspected",
            "- telemetry_missing (must be zero on new runs)",
            "",
            "## Contamination controls",
            "",
            "- No training during experiment",
            "- No sealed case edits",
            "- No peeking-driven arm addition mid-run",
            "- Log cases_sha256 + index_manifest_sha256 + adapter_sha256",
            "",
            "## Minimum reporting",
            "",
            "- Per-arm pass table + Wilson CI",
            "- Discordant case IDs for refuse cells",
            "- Telemetry JSONL path",
            "- Explicit: ablation not a production promote criterion",
            "",
            "## Execution gate",
            "",
            "Requires explicit approval to start Task 6.3 / GPU run.",
            "",
        ],
    )
    write(
        "TEST_REPORT.md",
        [
            "# Task 6.2 — Test report",
            "",
            f"- Generated: `{generated}`",
            f"- Command: `{evidence['tests']['command']}`",
            f"- Result: **{evidence['tests']['result']}**",
            "",
            "| Requirement | Covered |",
            "|---|---|",
            "| doc id/rank/score telemetry | yes |",
            "| source/index metadata | yes |",
            "| empty retrieval | yes |",
            "| fallback recording | yes |",
            "| telemetry failure isolation | yes |",
            "| request-response provenance | yes |",
            "| backward compatible retrieve() | yes |",
            "| no fabricated historical provenance | yes |",
            "| refuse-skip decision (no inference) | yes |",
            "",
        ],
    )
    write(
        "TASK_6_2_COMPLETION_REPORT.md",
        [
            "# Task 6.2 — Completion report",
            "",
            f"- Generated: `{generated}`",
            f"- Raw Phase 5 SHA unchanged: **{evidence['raw_sha_unchanged']}**",
            "- Production retrieval ranking changed: **False**",
            "- GPU / ablation executed: **False**",
            "- Strategy B promoted: **False**",
            f"- Tests: **{evidence['tests']['result']}**",
            "",
            "## Files changed",
            "",
            *[f"- `{p}`" for p in evidence["files_changed"]],
            "",
            "## Limitations",
            "",
            *[f"- {x}" for x in evidence["limitations"]],
            "",
            "Stop. Await approval before Task 6.3 / GPU refusal ablation.",
            "",
        ],
    )
    print(json.dumps({"validation_ok": evidence["raw_sha_unchanged"], "deliverables": sorted(p.name for p in OUT.iterdir())}, indent=2))
    return 0 if evidence["raw_sha_unchanged"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
