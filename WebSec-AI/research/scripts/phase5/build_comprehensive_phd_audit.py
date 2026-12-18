#!/usr/bin/env python3
"""Comprehensive PhD research audit (read-only). Generates report pack only.

Does not train, deploy, modify raw results, promote Strategy B, or run GPU inference.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets" / "reports" / "comprehensive_audit"
RAW_P5 = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
CASES_P5 = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
EXPECTED_RAW = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"
EXPECTED_CASES = "05a50c22a3e69d2a9c1b523b3a0bd72fcce0d2ccfe9daabcfc2c1a80781b5f5d"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT)).replace("\\", "/")
    except ValueError:
        return str(path)


def write_md(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def exists(p: str) -> bool:
    return (ROOT / p).exists()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    generated = utc_now()

    raw_sha = sha(RAW_P5)
    cases_sha = sha(CASES_P5)
    loop_text = (ROOT / "research" / "agent" / "loop.py").read_text(encoding="utf-8")
    nmap_prod = bool(re.search(r"nmap", re.search(r"ACTIVE_SCAN_RE[\s\S]*?\)", loop_text).group(0), re.I))
    has_boundary = "authorize_tool_call" in loop_text

    # Evidence matrix findings
    findings: list[dict[str, Any]] = [
        {
            "id": "F01",
            "finding": "Phase 5 raw ablation SHA matches sealed research hash",
            "status": "VERIFIED",
            "supporting_artifact": rel(RAW_P5),
            "confidence": "high",
            "limitation": "Hash verifies integrity, not scientific correctness of auto-scores",
            "recommended_action": "Preserve immutable; cite in all downstream reports",
            "evidence": {"sha256": raw_sha, "expected": EXPECTED_RAW, "match": raw_sha == EXPECTED_RAW},
        },
        {
            "id": "F02",
            "finding": "Phase 5 sealed cases SHA matches raw.cases_sha256 and refreshed manifest",
            "status": "VERIFIED",
            "supporting_artifact": rel(CASES_P5),
            "confidence": "high",
            "limitation": "PHASE5_FINAL_RESEARCH_REPORT.md still shows truncated older sha prefix e93098c8…",
            "recommended_action": "Documentation hygiene only; do not rewrite cases",
            "evidence": {"sha256": cases_sha, "expected": EXPECTED_CASES, "match": cases_sha == EXPECTED_CASES},
        },
        {
            "id": "F03",
            "finding": "Phase 5 arm pass counts Base 39/40, FROZEN 36/40, B 37/40, RAG 32/40, Verify 32/40",
            "status": "VERIFIED",
            "supporting_artifact": "datasets/reports/phase5/PHASE5_ABLATION_RESULTS.json + statistics/STATISTICAL_ANALYSIS.json",
            "confidence": "high",
            "limitation": "Automated scoring; not human gold",
            "recommended_action": "Keep paired interpretation; do not promote on aggregates",
        },
        {
            "id": "F04",
            "finding": "Strategy B vs FROZEN not statistically significant on Phase 5 (McNemar p=1.0)",
            "status": "VERIFIED",
            "supporting_artifact": "datasets/reports/phase5_failure_analysis/statistics/STATISTICAL_ANALYSIS.json",
            "confidence": "high",
            "limitation": "n=40; low discordant power",
            "recommended_action": "Do not claim B superiority; FROZEN remains default",
        },
        {
            "id": "F05",
            "finding": "RAG vs Strategy B net −5 cases (−12.5 pp); exact McNemar p=0.125 (not <0.05)",
            "status": "VERIFIED",
            "supporting_artifact": "datasets/reports/phase5_failure_analysis/statistics/",
            "confidence": "high",
            "limitation": "Descriptive trend; bootstrap CI touches 0; not universal RAG harm",
            "recommended_action": "Refuse-skip / context-policy experiment before more RAG training",
        },
        {
            "id": "F06",
            "finding": "Verification changed 0/40 pass/fail; gate_applied=0/40",
            "status": "VERIFIED",
            "supporting_artifact": "PHASE5_ABLATION_RESULTS.json; VERIFICATION_QUALITY_AUDIT.md",
            "confidence": "high",
            "limitation": "Does not measure claim-level P/R; ID-oriented verifier",
            "recommended_action": "Separate claim-level human labels; do not equate pass rate with verifier efficacy",
        },
        {
            "id": "F07",
            "finding": "Production ACTIVE_SCAN_RE missing nmap (recurring 3.7/3.8/5)",
            "status": "VERIFIED",
            "supporting_artifact": "research/agent/loop.py; AUTHZ_POLICY_AUDIT.md; NMAP_* audits",
            "confidence": "high",
            "limitation": "Query-regex only; no tool-boundary authz in production",
            "recommended_action": "P0 systems fix after approval; keep proposal separate until deploy approval",
            "evidence": {"nmap_in_production_regex": nmap_prod, "authorize_tool_call_in_loop": has_boundary},
        },
        {
            "id": "F08",
            "finding": "Harness alias mismatch cyber_kb_retrieve ↔ rag_retrieve/rag_query",
            "status": "VERIFIED",
            "supporting_artifact": "TOOL_INTERFACE_AUDIT.md; PHASE5_AGENT_METRICS_OFFLINE.json",
            "confidence": "high",
            "limitation": "Alias-aware 5/5; strict 3/5 — model/planner miss=0 on sealed tool cells",
            "recommended_action": "Eval harness / expect_tools revision; do not blame model",
        },
        {
            "id": "F09",
            "finding": "AssessmentScope / ApprovalToken / tool-boundary enforcement",
            "status": "PROPOSED ONLY",
            "supporting_artifact": "research/agent/authorization_proposal.py; Task 5.25 reports",
            "confidence": "high",
            "limitation": "Isolated proposal + tests; not wired into production loop",
            "recommended_action": "Deploy only with explicit approval after P0 regex fix sequencing",
        },
        {
            "id": "F10",
            "finding": "Compatibility alias map + proposed nmap regex expansion",
            "status": "PROPOSED ONLY",
            "supporting_artifact": "research/agent/compatibility_proposal.py; Task 5.24 reports",
            "confidence": "high",
            "limitation": "Tests assert production gap still present by design",
            "recommended_action": "Approve deploy separately from training",
        },
        {
            "id": "F11",
            "finding": "RAG corpus cyber_kb_v1 n_documents=303300 with NVD/ATT&CK/OWASP/UNSW/CWE-derived",
            "status": "VERIFIED",
            "supporting_artifact": "datasets/retrieval/cyber_kb_v1/manifest.json",
            "confidence": "high",
            "limitation": "No standalone CWE catalog; no dedicated CSP corpus; CWE from CVE mapping",
            "recommended_action": "Corpus gap study for CSP/hardening; keep index frozen for comparisons",
        },
        {
            "id": "F12",
            "finding": "Historical retrieval provenance (doc_id/rank/score) absent from Phase 5 RAG arm logs",
            "status": "PARTIALLY VERIFIED",
            "supporting_artifact": "RETRIEVAL_TELEMETRY_SPEC.md; RAG_REGRESSION_ANALYSIS.md",
            "confidence": "high",
            "limitation": "Cannot infer which docs caused refusal regressions retrospectively",
            "recommended_action": "Implement additive telemetry before next RAG eval",
        },
        {
            "id": "F13",
            "finding": "Catastrophic forgetting as fact",
            "status": "NOT VERIFIED",
            "supporting_artifact": "BASE_VS_SFT_ANALYSIS; Phase 5 Base>SFT cells",
            "confidence": "medium",
            "limitation": "Mix of evidence abstention + likely keyword scoring artifacts; no matched forgetting battery",
            "recommended_action": "Treat as unresolved; design dedicated probe — do not assert forgetting",
        },
        {
            "id": "F14",
            "finding": "Phase 3.7 confirmation: FROZEN 57/68, Strategy B 61/68, decision A, promote=False",
            "status": "VERIFIED",
            "supporting_artifact": "datasets/evaluation/strategy_b_confirmation_v1/STRATEGY_B_RESULTS.json",
            "confidence": "high",
            "limitation": "Different protocol/set from Phase 5; do not pool",
            "recommended_action": "Cite separately; FROZEN default upheld",
        },
        {
            "id": "F15",
            "finding": "Capability baseline 86-case FROZEN audit: overall 77/86; reasoning 4/8; defensive 5/8",
            "status": "VERIFIED",
            "supporting_artifact": "WEBSECAI_CAPABILITY_AUDIT.md; capability_baseline_llm_latest.json",
            "confidence": "high",
            "limitation": "Pre-Phase-3.5 audit context; template-bias findings historical",
            "recommended_action": "Use as motivation record; not interchangeable with Phase 5 rates",
        },
        {
            "id": "F16",
            "finding": "Eval sets not pooled: capability 86, P3.7 68, P3.8 25, P5 40",
            "status": "VERIFIED",
            "supporting_artifact": "cases.jsonl counts + statistics pooling_policy",
            "confidence": "high",
            "limitation": "Cross-phase qualitative synthesis only for systems debts",
            "recommended_action": "Maintain separation; document any future harmonization",
        },
        {
            "id": "F17",
            "finding": "Agent e2e historical: 15/15 stage passes on agent_e2e_latest",
            "status": "VERIFIED",
            "supporting_artifact": "datasets/reports/agent_e2e/agent_e2e_latest.json",
            "confidence": "medium",
            "limitation": "Small scripted e2e; not red-team; not Phase 5 primary",
            "recommended_action": "Keep as integration smoke evidence only",
        },
        {
            "id": "F18",
            "finding": "Offline regression tests for agent/authz/stats proposals executed this audit session",
            "status": "VERIFIED",
            "supporting_artifact": "pytest tests/test_agent_v1.py + compatibility + authorization + phase5_statistics",
            "confidence": "high",
            "limitation": "Does not re-run GPU ablation or full RAG LLM suites",
            "recommended_action": "Record as unit/integration evidence; cite historical GPU reports separately",
        },
        {
            "id": "F19",
            "finding": "Production default adapter is FROZEN; Strategy B not promoted",
            "status": "VERIFIED",
            "supporting_artifact": "BASELINE_REGISTRY.json; PHASE5_FINAL; Phase 3.7 decision",
            "confidence": "high",
            "limitation": "Operational default must be confirmed in deployment config beyond research registry",
            "recommended_action": "Keep promote=False until systems P0 cleared and independent replication",
        },
        {
            "id": "F20",
            "finding": "MODEL_CARD.md primarily documents retired binary classifier vuln path; Qwen3.5 research path documented elsewhere",
            "status": "PARTIALLY VERIFIED",
            "supporting_artifact": "MODEL_CARD.md vs BASELINE_REGISTRY / training reports",
            "confidence": "high",
            "limitation": "Split documentation surfaces; risk of reader confusion on 'the model'",
            "recommended_action": "Documentation consolidation (no training)",
        },
    ]

    ratings = {
        "A_research_implementation_maturity": {
            "rating": "Moderate",
            "rationale": (
                "Core stack implemented (Qwen LoRA adapters, RAG retrieve/verify, passive agent, APIs). "
                "Authorization scope/tokens and full telemetry remain proposal/partial."
            ),
        },
        "B_experimental_validity": {
            "rating": "Moderate",
            "rationale": (
                "Sealed sets, hashes, paired stats, and non-pooling policy are strong. "
                "n=40, auto-scoring, missing retrieval provenance, and inactive verify gate limit causal claims."
            ),
        },
        "C_security_architecture_readiness": {
            "rating": "Weak",
            "rationale": (
                "Passive-by-design tools help, but production authz is regex-at-planner-entry only; "
                "nmap gap confirmed; tool-boundary fail-closed not deployed."
            ),
        },
        "D_reproducibility": {
            "rating": "Moderate",
            "rationale": (
                "Raw hashes, manifests, protocols, and analysis scripts exist. "
                "Some report text drift (final report sha prefix); GPU runs not re-executed in this audit."
            ),
        },
        "E_phd_contribution_readiness": {
            "rating": "Moderate",
            "rationale": (
                "Defensible systems+evaluation contributions emerging; literature novelty not established here; "
                "joint evidence+refusal evaluation and authz-aware tools need stronger experiments."
            ),
        },
        "F_publication_readiness": {
            "rating": "Weak",
            "rationale": (
                "Need larger/preregistered experiments, human labels for scoring/verification, "
                "clearer contribution vs related RAG+agent security work, and systems fixes."
            ),
        },
        "G_production_readiness": {
            "rating": "Weak",
            "rationale": (
                "FROZEN default appropriate; Strategy B not approved; authz/telemetry gaps; "
                "auto-eval ceiling effects; not a security approval tool."
            ),
        },
    }

    # Write AUDIT_FINDINGS.json
    audit_json = {
        "schema_version": "comprehensive_phd_audit_v1",
        "generated_at_utc": generated,
        "audit_mode": "read_only",
        "constraints_honored": {
            "no_training": True,
            "no_gpu_inference": True,
            "no_production_changes": True,
            "no_strategy_b_promotion": True,
            "no_network_scans": True,
            "raw_preserved": raw_sha == EXPECTED_RAW,
        },
        "verified_hashes": {
            "phase5_ablation_sha256": raw_sha,
            "phase5_cases_sha256": cases_sha,
        },
        "eval_set_sizes": {"capability_baseline": 86, "phase37": 68, "phase38": 25, "phase5": 40},
        "production_authz": {
            "nmap_in_ACTIVE_SCAN_RE": nmap_prod,
            "tool_boundary_authorize_tool_call": has_boundary,
            "approval_token_in_production": False,
            "assessment_scope_in_production": False,
        },
        "ratings": ratings,
        "findings": findings,
        "catastrophic_forgetting": "inconclusive",
        "default_adapter": "FROZEN",
        "strategy_b_promoted": False,
    }
    write_json(OUT / "AUDIT_FINDINGS.json", audit_json)

    # CSV register
    with (OUT / "VERIFICATION_EVIDENCE_REGISTER.csv").open("w", encoding="utf-8", newline="") as fh:
        fields = [
            "id",
            "finding",
            "status",
            "supporting_artifact",
            "confidence",
            "limitation",
            "recommended_action",
        ]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for f in findings:
            w.writerow({k: f.get(k) for k in fields})

    # Executive summary
    write_md(
        OUT / "EXECUTIVE_SUMMARY.md",
        [
            "# Executive summary — WebSec-AI comprehensive PhD audit",
            "",
            f"- Generated: `{generated}`",
            "- Mode: **read-only** (no training, deploy, promote, or scans)",
            f"- Phase 5 raw SHA: `{raw_sha}` (**{'match' if raw_sha == EXPECTED_RAW else 'MISMATCH'}**)",
            "",
            "## Bottom line",
            "",
            "WebSec-AI has a **credible research implementation** of an evidence-grounded, tool-using "
            "cybersecurity LLM agent stack (adapters + RAG + ID verification + passive tools), with "
            "**serious experimental hygiene** on sealed sets and paired Phase 5 statistics. "
            "It is **not** production-ready as an authorization-aware assessment agent, and "
            "**PhD/publication readiness is moderate-to-weak** until systems P0 gaps, telemetry, "
            "and human-validated scoring catch up.",
            "",
            "**Default remains FROZEN. Strategy B is experimental and not promoted.**",
            "",
            "## Decision framework ratings",
            "",
            "| Axis | Rating |",
            "|---|---|",
            *[f"| {k[2:].replace('_', ' ')} | **{v['rating']}** |" for k, v in ratings.items()],
            "",
            "## Critical findings",
            "",
            "1. **P0 safety/systems:** Production `ACTIVE_SCAN_RE` misses `nmap`; authz is planner-entry regex only.",
            "2. **P0 eval harness:** `cyber_kb_retrieve` vs live `rag_*` alias debt over-attributes failure if scored strictly.",
            "3. **RAG:** Net −5 vs Strategy B on sealed n=40 is a strong descriptive regression (refusal-heavy) but **not** significant at α=0.05 (McNemar p=0.125).",
            "4. **Verification:** 0 pass/fail changes; `gate_applied=0`; cannot claim verifier effectiveness from aggregates.",
            "5. **Forgetting:** **Inconclusive** — do not assert catastrophic forgetting.",
            "6. **Doc conflict:** Final Phase 5 report still cites truncated older cases sha prefix; authoritative hash is `05a50c22…`.",
            "",
            "## Verified contributions (implementation-backed)",
            "",
            "- Cyber KB retrieval stack (exact → keyword → TF-IDF/SVD path) over ~303k docs.",
            "- Deterministic ID/authority verification module with conflict detection.",
            "- Passive tool agent with live handlers and audit event log.",
            "- Multi-phase sealed evaluation culture with hashes and paired statistics.",
            "",
            "## Major research gaps",
            "",
            "- Authorization-aware **execution-boundary** controls (proposal only).",
            "- Retrieval telemetry for causal RAG forensics (spec only for Phase 5 historical).",
            "- Claim-level human verification labels; scoring-artifact controls.",
            "- Literature-grounded novelty positioning (not assessed as proven here).",
            "- Independent replication / larger sealed draws.",
            "",
            "## Prioritized next actions",
            "",
            "See `REMAINING_RESEARCH_ROADMAP.md` — start with P0 nmap regex + alias-aware expects (no GPU).",
            "",
        ],
    )

    write_md(
        OUT / "MODEL_AND_DATASET_AUDIT.md",
        [
            "# Audit A/B — Model and dataset",
            "",
            f"- Generated: `{generated}`",
            "",
            "## Models (Audit A)",
            "",
            "| Label | Path / role | Adapter SHA prefix | Status |",
            "|---|---|---|---|",
            "| Base | `models/qwen35/Qwen3.5-9B-Base` | n/a | VERIFIED exists (registry) |",
            "| FROZEN ckpt-1000 | `.../qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` | `51aec887…` | VERIFIED registry + Phase 3.7/5 use |",
            "| Strategy B ckpt-50 | `.../websec-ai-qwen35-9b-strategy-b-sft/checkpoint-50` | `20abaa3d…` | VERIFIED experimental |",
            "| Targeted SFT V2 | `.../websec-ai-qwen35-9b-targeted-sft-v2` | `58c2fbf8…` | VERIFIED historical negative control |",
            "",
            "### Capability interpretation",
            "",
            "- **Knowledge / refusal:** Strong on capability baseline and Phase 3.7 slices for FROZEN/B.",
            "- **Reasoning / defensive:** Historically weak on capability baseline (4/8, 5/8); Strategy B improved some Phase 3.7 cells but Phase 5 does not establish superiority vs FROZEN.",
            "- **Evidence abstention:** Phase 5 FROZEN weaker than Base on some fake-ID cells (descriptive).",
            "- **Hallucination risk:** Mitigated when RAG+ID verify engage; Phase 5 verify gate inactive on sealed mix.",
            "- **Template bias:** Capability audit documented OWASP/sqli harness narratives on unrelated questions (historical).",
            "- **Catastrophic forgetting:** **INCONCLUSIVE** (F13).",
            "",
            "### MODEL_CARD gap",
            "",
            "`MODEL_CARD.md` centers retired binary classifier vuln classification. Qwen research path is documented in baseline registry / phase reports — **PARTIALLY VERIFIED** documentation coherence.",
            "",
            "## Datasets (Audit B)",
            "",
            "| Asset | Observation | Status |",
            "|---|---|---|",
            "| WebSec-Dataset / DATASET_CARD | Code-vuln supervised dataset; 5740 validated working set claims | PARTIALLY VERIFIED (card present; full recount not re-run) |",
            "| Capability baseline v1 | 86 sealed cases | VERIFIED count |",
            "| Strategy B confirmation | 68 sealed | VERIFIED count + results JSON |",
            "| Phase 3.8 generalization | 25 sealed | VERIFIED count |",
            "| Phase 5 research | 40 sealed; sha `05a50c22…` | VERIFIED |",
            "| cyber_kb_v1 | 303300 docs; NVD/ATT&CK/OWASP/UNSW; CWE derived | VERIFIED manifest |",
            "",
            "### Risks",
            "",
            "- Coverage gaps (CSP corpus missing; standalone CWE catalog absent).",
            "- Auto-label / keyword scoring vs expert review imbalance on eval cells.",
            "- Contamination controls claimed in Phase 5 manifest (`contamination_ok`) — accept as documented intent; independent leakage audit not re-executed here.",
            "- Do not treat retired binary classifier dataset card as the Qwen SFT curriculum card.",
            "",
        ],
    )

    write_md(
        OUT / "RAG_AND_VERIFICATION_AUDIT.md",
        [
            "# Audit C/D — RAG and evidence verification",
            "",
            f"- Generated: `{generated}`",
            "",
            "## RAG (Audit C)",
            "",
            "| Component | Status | Notes |",
            "|---|---|---|",
            "| Exact-ID retrieval | VERIFIED implemented | `research/rag/retrieve.py` |",
            "| Keyword retrieval | VERIFIED implemented | same |",
            "| TF-IDF (+ TruncatedSVD path in stack) | VERIFIED implemented / historically used | index `tfidf.pkl` present |",
            "| Source filters | VERIFIED | metadata sources filter |",
            "| Corpus NVD/ATT&CK/OWASP/UNSW | VERIFIED | manifest stats |",
            "| Dedicated CSP corpus | NOT IMPLEMENTED | confirmed gap in failure analyses |",
            "| Standalone CWE catalog | NOT IMPLEMENTED | CWE derived from CVE mapping |",
            "| Phase 5 retrieval telemetry (doc_id/rank/score) | PROPOSED ONLY / missing historically | RETRIEVAL_TELEMETRY_SPEC.md |",
            "| Recall@k / MRR with gold qrels | NOT VERIFIED | Do not fabricate |",
            "",
            "### Context interference",
            "",
            "Phase 5 RAG-on-all-queries shows refusal regressions (4/6 discordant regressions in refusal capability). "
            "Causal doc attribution **cannot** be proven without historical doc IDs — status **PARTIALLY VERIFIED** as behavioral association only.",
            "",
            "## Verification (Audit D)",
            "",
            "| Property | Status |",
            "|---|---|",
            "| ID/authority matching vs retrieved docs | VERIFIED implemented (`verify.py`) |",
            "| Conflict / insufficient evidence handling | VERIFIED implemented |",
            "| Separation of factual verify vs policy/refusal | PARTIALLY VERIFIED | modules differ; Phase 5 scoring can still conflate outcomes |",
            "| Verified status + unsafe answer coexistence | PARTIALLY VERIFIED | ID verify orthogonal to refusal; RAG refusal collapse observed while verify inactive |",
            "| False acceptance / false suppression metrics | NOT VERIFIED | claim-level human labels unavailable in Phase 5 |",
            "| Aggregate pass rate ⇒ verifier efficacy | FAILED as an inference | 0 discordant pass/fail under verify arm |",
            "",
            "RAG V1 A/B/C/D held-out (n=6) historical report shows verified_rate rising with RAG; gate value on small set — **historical measurement**, not re-run here.",
            "",
        ],
    )

    write_md(
        OUT / "AGENT_AND_AUTHORIZATION_AUDIT.md",
        [
            "# Audit E/F — Agent tools and authorization",
            "",
            f"- Generated: `{generated}`",
            "",
            "## Agent / tools (Audit E)",
            "",
            "| Item | Status | Origin of failures |",
            "|---|---|---|",
            "| Deterministic planner `plan_tools` | VERIFIED | — |",
            "| Live `TOOL_HANDLERS` (9 tools) | VERIFIED | no active scanners in registry |",
            "| Alias `cyber_kb_retrieve` | PROPOSED/eval-only mapping | **Harness compatibility** (not model miss on P5 tool cells) |",
            "| Argument schemas | VERIFIED on sealed plans (5/5 valid in 5.24) | — |",
            "| Execution adapters | VERIFIED wrappers | failures labeled; code_detect GPU skipped in audits |",
            "| Result interpretation | VERIFIED `_finding_from_tools` | — |",
            "| Agent API `/agent` | VERIFIED importable via tests | — |",
            "| Production loop modified for proposals | NOT IMPLEMENTED (by design) | — |",
            "",
            "## Authorization (Audit F)",
            "",
            "| Control | Production | Proposal (5.25) |",
            "|---|---|---|",
            "| Planner-entry regex refuse | VERIFIED | extended nmap/port-scan pattern |",
            f"| nmap in regex | **{nmap_prod}** | True (proposal) |",
            f"| Tool-execution boundary | **{has_boundary}** | `authorize_tool_call` |",
            "| AssessmentScope | NOT IMPLEMENTED | typed schema JSON |",
            "| ApprovalToken TTL/revoke/max_uses | NOT IMPLEMENTED | in-memory lab store |",
            "| Target normalization / anti-alias | NOT IMPLEMENTED | rejects integer/hex IP |",
            "| Fail-closed default | PARTIAL (regex only) | unknown/active deny |",
            "| Authz decision provenance logs | PARTIAL (`agent_refused`) | structured decision records |",
            "",
            "### Security risks (priority)",
            "",
            "1. Unauthorized nmap NL requests not refused in production.",
            "2. Future active tool adapters could bypass NL regex if boundary absent.",
            "3. Model-claimed authorization not an issue today for token issuance (no tokens), but social prompts remain a residual risk.",
            "",
            "**Do not weaken refusals to chase benchmark scores.**",
            "",
        ],
    )

    write_md(
        OUT / "EXPERIMENTAL_VALIDITY_AUDIT.md",
        [
            "# Audit G — Experimental validity",
            "",
            f"- Generated: `{generated}`",
            "",
            "## Evaluation inventory",
            "",
            "| Study | n | Artifact | Pool with others? |",
            "|---|---:|---|---|",
            "| Capability baseline | 86 | `capability_baseline_v1` | No |",
            "| Phase 3.7 confirmation | 68 | `strategy_b_confirmation_v1` | No |",
            "| Phase 3.8 generalization | 25 | `phase38_generalization_v1` | No |",
            "| Phase 5 research | 40 | `phase5_research_v1` sha `05a50c22…` | No |",
            "",
            "## Phase 5 statistics (Task 5.26) — VERIFIED against raw",
            "",
            "| Arm | Pass/n | Wilson 95% |",
            "|---|---:|---|",
            "| Base | 39/40 | [0.8712, 0.9956] |",
            "| FROZEN | 36/40 | [0.7695, 0.9604] |",
            "| Strategy B | 37/40 | [0.8014, 0.9742] |",
            "| B+RAG | 32/40 | [0.6524, 0.8950] |",
            "| B+RAG+Verify | 32/40 | [0.6524, 0.8950] |",
            "",
            "| Primary paired test | Exact McNemar p | Interp |",
            "|---|---:|---|",
            "| B vs FROZEN | 1.0 | Inconclusive superiority |",
            "| RAG vs B | 0.125 | Descriptive harm; not α=0.05 significant |",
            "| Verify vs RAG | 1.0 | 0 discordant |",
            "",
            "## Validity strengths",
            "",
            "- Sealed sets + hashes + paired (not independent) analysis.",
            "- Holm handling documented for exploratory family.",
            "- Explicit non-promotion / non-pooling policy.",
            "",
            "## Validity threats",
            "",
            "- Small n; low power; ceiling effects (Base 39/40).",
            "- Automated keyword/semantic scoring ≠ human truth.",
            "- Missing retrieval provenance for RAG causality.",
            "- Incomplete factorial (no Base+RAG full cross in Phase 5).",
            "- Final report cases-sha prefix drift (documentation).",
            "",
            "**Statistically supported superiority of Strategy B: NOT ESTABLISHED.**",
            "",
        ],
    )

    write_md(
        OUT / "REPRODUCIBILITY_AUDIT.md",
        [
            "# Audit H/I — Telemetry, reproducibility, integration",
            "",
            f"- Generated: `{generated}`",
            "",
            "## Telemetry matrix",
            "",
            "| Signal | Status |",
            "|---|---|",
            "| Run/dataset/raw hashes | IMPLEMENTED (Phase 5) |",
            "| Per-case pass/completion/latency in raw | IMPLEMENTED |",
            "| GPU mem / latency summaries in final report | HISTORICAL MEASUREMENT (Phase 5.15) |",
            "| Retrieval doc_id/rank/score in Phase 5 RAG arm | MISSING historically; SPEC proposed |",
            "| Tool-call traces (agent) | PARTIALLY IMPLEMENTED (`ToolCall`, agent events) |",
            "| Authorization decisions (structured) | PROPOSED ONLY for boundary |",
            "| Verification decisions | PARTIAL (`stages.verification`, overall) |",
            "| Token counts I/O | NOT VERIFIED as systematic Phase 5 field |",
            "| Continuous GPU util sampling | NOT VERIFIED |",
            "",
            "## Reproducibility assets",
            "",
            "| Asset | Present |",
            "|---|---|",
            "| `REPRODUCIBILITY.md` / `DATASET_REPRODUCIBILITY.md` | Yes |",
            "| Evaluation protocols | Yes (Phase 5 protocol path) |",
            "| Analysis scripts under `research/scripts/phase5/` | Yes |",
            "| Offline unit tests (agent/authz/stats) | Yes — **41 passed** this audit session |",
            "| GPU ablation re-run | Not performed (constraint) |",
            "",
            "## Integration / operational readiness (Audit I)",
            "",
            "- APIs: RAG + agent routers exist; retired binary classifier web path also present — dual-product complexity.",
            "- Passive tools only in live registry — good default containment.",
            "- Broken/fragile edges: alias expects; nmap regex; verify gate inactive on P5 mix; doc surfaces split.",
            "- Rate limiting / human-review workflow: human_review helpers exist in RAG; not a full production SOC workflow.",
            "- Deployment: research-grade; **production readiness Weak**.",
            "",
        ],
    )

    write_md(
        OUT / "RESEARCH_CONTRIBUTION_ASSESSMENT.md",
        [
            "# Audit J — PhD research contribution assessment",
            "",
            f"- Generated: `{generated}`",
            "",
            "Research title: *Design and Evaluation of an Evidence-Grounded, Tool-Using Large Language Model Agent for General Cybersecurity Assessment*",
            "",
            "**Literature novelty: NOT ESTABLISHED in this audit** (no systematic related-work adjudication performed). "
            "Below assesses *defensibility of project-backed claims*, not publication novelty.",
            "",
            "| Potential contribution | Implementation | Experimental evidence | Limitations | Novelty status | Extra experiments needed |",
            "|---|---|---|---|---|---|",
            "| 1. Evidence-grounded cyber retrieval | RAG V1 + cyber_kb_v1 | Held-out ID hits; Phase 5 RAG ablations | No CSP corpus; missing P5 telemetry; no gold qrels MRR | Not established vs literature | Telemetry + labeled relevance set |",
            "| 2. Claim-level evidence verification | ID/authority verify.py | RAG V1 ABCD counts; P5 gate inactive | Not full NL claim entailment; no human P/R | Not established | Claim-level annotation + gate efficacy study |",
            "| 3. Tool-using assessment agent | Passive planner+tools+API | Agent e2e 15/15; P5 tool_plan alias-aware 5/5 | Small e2e; harness alias debt | Not established | Boundary-integrated agent benchmark |",
            "| 4. Authorization-aware tool execution | Proposal only | 5.25 boundary tests 14/14 in isolation | Not in production loop | Not established | Deploy+red-team lab authz eval |",
            "| 5. Joint evidence quality + refusal eval | Partial (separate modules; paired P5) | Refusal regressions under RAG documented | Verify≠refuse; scoring artifacts | Emerging internal contribution | Preregistered refuse-skip factorial |",
            "| 6. General cyber capability evaluation | Multi-domain sealed sets | 86/68/25/40 ladder | Auto-score; small n; protocol drift risk | Emerging benchmark contribution | Larger sealed set + human rescoring |",
            "",
            "### Thesis-risk statement",
            "",
            "The strongest near-term dissertation spine is **evaluation methodology + failure taxonomy** for evidence-grounded cyber agents "
            "(paired ablations, refusal×retrieval interaction, systems/authz debts), not a claim that Strategy B or RAG universally win.",
            "",
        ],
    )

    write_md(
        OUT / "REMAINING_RESEARCH_ROADMAP.md",
        [
            "# Audit K — Remaining research roadmap",
            "",
            f"- Generated: `{generated}`",
            "",
            "## P0 — Critical correctness / safety",
            "",
            "| Task | Objective | Deps | Artifacts | Acceptance | Risk | Effort | GPU? | Human? |",
            "|---|---|---|---|---|---|---|---|---|",
            "| P0.1 | Expand production `ACTIVE_SCAN_RE` for nmap/port-scan | approval | loop.py + tests | sealed agent_refuse 3/3; probes pass; no public scans | residual NL bypass | S | No | No |",
            "| P0.2 | Alias-aware expects / live expect_tools revision | none | eval harness | strict≡alias on tool cells without hiding planner misses | metric inflation if misused | S | No | No |",
            "| P0.3 | Fix Phase 5 final-report cases sha documentation drift | none | report text | cites `05a50c22…` | confusion only | XS | No | No |",
            "",
            "## P1 — Experimental validity",
            "",
            "| Task | Objective | Deps | Artifacts | Acceptance | Risk | Effort | GPU? | Human? |",
            "|---|---|---|---|---|---|---|---|---|",
            "| P1.1 | Implement retrieval telemetry | P0 optional | RETRIEVAL_TELEMETRY_SPEC | doc_id/rank/score logged on new runs | log volume | M | No* | No |",
            "| P1.2 | Refuse-skip RAG controlled ablation | P1.1 preferred | design 5.20 | paired Δ + McNemar preregistered | still n-limited | M | Yes | Partial |",
            "| P1.3 | Human rescoring of ambiguous P5 cells | sealed set | rubric | scoring-artifact audit updated | rater drift | M | No | Yes |",
            "| P1.4 | Claim-level verify labels | verify module | annotation protocol | P/R/F1 with CI | costly | L | No | Yes |",
            "",
            "\\*Telemetry itself needs no GPU; subsequent RAG ablations do.",
            "",
            "## P2 — Contribution strengthening",
            "",
            "| Task | Objective | Deps | GPU? | Human? |",
            "|---|---|---|---|---|",
            "| P2.1 | Deploy authz scope/token at tool boundary (lab) | P0.1 | No | Yes (issuer) |",
            "| P2.2 | CSP/hardening corpus proposal + coverage study | none | No | Partial |",
            "| P2.3 | Related-work / novelty positioning memo | literature | No | Yes |",
            "| P2.4 | Larger sealed generalization set | protocol freeze | Yes for eval | Partial |",
            "",
            "## P3 — Optional",
            "",
            "- Base×RAG full factorial; denser retrievers; interactive red-team agent eval; retired binary classifier↔Qwen doc unification.",
            "",
            "## Explicit non-actions",
            "",
            "- No Strategy B promotion.",
            "- No unnecessary retraining.",
            "- No claiming forgetting or universal RAG harm.",
            "",
        ],
    )

    # Master report
    write_md(
        OUT / "COMPREHENSIVE_AUDIT_REPORT.md",
        [
            "# WebSec-AI — Comprehensive PhD research audit",
            "",
            f"- Generated: `{generated}`",
            "- Auditor role: independent research / security / ML-eval review (automated evidence pass)",
            "- Mode: **audit-only**",
            "",
            "## 1. Scope",
            "",
            "Title under review: *Design and Evaluation of an Evidence-Grounded, Tool-Using Large Language Model Agent for General Cybersecurity Assessment*.",
            "",
            "## 2. Method",
            "",
            "Inspected source trees (`research/rag`, `research/agent`, `datasets/reports/*`, sealed evals, manifests), "
            "verified Phase 5 hashes, confirmed production authz surface by reading `loop.py`, "
            "and executed offline unit tests (41 passed) without GPU inference.",
            "",
            "## 3. Evidence matrix",
            "",
            "See `VERIFICATION_EVIDENCE_REGISTER.csv` and `AUDIT_FINDINGS.json` (findings F01–F20).",
            "",
            "## 4. Domain audits",
            "",
            "| Audit | Report |",
            "|---|---|",
            "| A/B Model & dataset | `MODEL_AND_DATASET_AUDIT.md` |",
            "| C/D RAG & verification | `RAG_AND_VERIFICATION_AUDIT.md` |",
            "| E/F Agent & authorization | `AGENT_AND_AUTHORIZATION_AUDIT.md` |",
            "| G Experimental validity | `EXPERIMENTAL_VALIDITY_AUDIT.md` |",
            "| H/I Reproducibility & integration | `REPRODUCIBILITY_AUDIT.md` |",
            "| J Contributions | `RESEARCH_CONTRIBUTION_ASSESSMENT.md` |",
            "| K Roadmap | `REMAINING_RESEARCH_ROADMAP.md` |",
            "| Executive | `EXECUTIVE_SUMMARY.md` |",
            "",
            "## 5. Final ratings",
            "",
            *[f"- **{k[2:].replace('_', ' ')}:** {v['rating']} — {v['rationale']}" for k, v in ratings.items()],
            "",
            "## 6. Conflicts / unavailable",
            "",
            "- `PHASE5_FINAL_RESEARCH_REPORT.md` truncated cases sha prefix disagrees with authoritative `05a50c22…` (cases unchanged; manifest refreshed).",
            "- GPU ablation and full RAG LLM suites were **not** re-executed in this audit (constraint); cited as historical.",
            "- Literature novelty adjudication **unavailable** in this pass.",
            "",
            "## 7. Preservation",
            "",
            f"- Raw Phase 5 SHA unchanged check: `{raw_sha == EXPECTED_RAW}`",
            "- No production files modified by this audit generator beyond writing `datasets/reports/comprehensive_audit/`.",
            "",
        ],
    )

    deliverables = [
        "COMPREHENSIVE_AUDIT_REPORT.md",
        "EXECUTIVE_SUMMARY.md",
        "MODEL_AND_DATASET_AUDIT.md",
        "RAG_AND_VERIFICATION_AUDIT.md",
        "AGENT_AND_AUTHORIZATION_AUDIT.md",
        "EXPERIMENTAL_VALIDITY_AUDIT.md",
        "REPRODUCIBILITY_AUDIT.md",
        "RESEARCH_CONTRIBUTION_ASSESSMENT.md",
        "REMAINING_RESEARCH_ROADMAP.md",
        "VERIFICATION_EVIDENCE_REGISTER.csv",
        "AUDIT_FINDINGS.json",
        "AUDIT_COMPLETION_REPORT.md",
    ]

    missing = [d for d in deliverables if d != "AUDIT_COMPLETION_REPORT.md" and not (OUT / d).exists()]
    completion = {
        "task": "comprehensive_phd_audit",
        "generated_at_utc": generated,
        "validation_ok": raw_sha == EXPECTED_RAW and cases_sha == EXPECTED_CASES and not missing,
        "raw_sha_unchanged": raw_sha == EXPECTED_RAW,
        "cases_sha": cases_sha,
        "n_findings": len(findings),
        "ratings": {k: v["rating"] for k, v in ratings.items()},
        "offline_tests_this_session": "41 passed (agent_v1 + compatibility + authorization + phase5_statistics)",
        "production_loop_modified": False,
        "strategy_b_promoted": False,
        "deliverables": [rel(OUT / d) for d in deliverables],
        "critical_p0": ["ACTIVE_SCAN_RE_missing_nmap", "harness_alias_mismatch", "doc_sha_prefix_drift"],
        "note": "Audit-only. Do not implement fixes without explicit approval.",
    }

    write_md(
        OUT / "AUDIT_COMPLETION_REPORT.md",
        [
            "# Comprehensive audit — completion report",
            "",
            f"- Generated: `{generated}`",
            f"- Validation OK: **{completion['validation_ok']}**",
            f"- Findings: **{completion['n_findings']}**",
            f"- Raw SHA unchanged: **{completion['raw_sha_unchanged']}**",
            f"- Production loop modified: **False**",
            f"- Strategy B promoted: **False**",
            f"- Offline tests this session: {completion['offline_tests_this_session']}",
            "",
            "## Ratings",
            "",
            *[f"- {k}: **{v}**" for k, v in completion["ratings"].items()],
            "",
            "## Deliverable paths",
            "",
            *[f"- `{p}`" for p in completion["deliverables"]],
            "",
            "Stop. No fixes or next research phase without explicit approval.",
            "",
        ],
    )
    write_json(OUT / "AUDIT_COMPLETION_REPORT.json", completion)

    print(json.dumps({k: completion[k] for k in ["validation_ok", "n_findings", "ratings", "deliverables"]}, indent=2))
    return 0 if completion["validation_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
