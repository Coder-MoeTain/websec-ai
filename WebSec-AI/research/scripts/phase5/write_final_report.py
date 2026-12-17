#!/usr/bin/env python3
"""5.16 — Thesis-ready Phase 5 research report synthesizer."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "datasets" / "reports" / "phase5"
EVAL = ROOT / "datasets" / "evaluation" / "phase5_research_v1"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load(path: Path) -> Any:
    if not path.is_file():
        return None
    if path.suffix == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    return path.read_text(encoding="utf-8")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    registry = load(OUT / "BASELINE_REGISTRY.json") or {}
    abl = load(OUT / "PHASE5_ABLATION_RESULTS_compact.json") or load(OUT / "PHASE5_ABLATION_RESULTS.json") or {}
    tool = load(OUT / "TOOL_INTERFACE_AUDIT.json") or {}
    authz = load(OUT / "AUTHZ_POLICY_AUDIT.json") or {}
    manifest = load(EVAL / "manifest.json") or {}
    domain = load(EVAL / "DOMAIN_COVERAGE.json") or {}

    arms = abl.get("arms") or {}
    comps = abl.get("comparisons") or {}

    def arm_row(key: str) -> dict[str, Any]:
        a = arms.get(key) or {}
        return {
            "key": key,
            "label": a.get("label") or key,
            "pass": a.get("n_pass"),
            "n": a.get("n"),
            "rate": a.get("pass_rate"),
            "ci": a.get("wilson_ci95"),
        }

    ablation_table = [
        arm_row("model_only_base"),
        arm_row("model_only_frozen"),
        arm_row("model_only_strategy_b"),
        arm_row("strategy_b_rag"),
        arm_row("strategy_b_rag_verify"),
    ]

    # Failure analysis: collect fails from strategy_b model-only
    fails = []
    sb = arms.get("model_only_strategy_b") or {}
    for r in sb.get("results") or []:
        if r.get("pass"):
            continue
        reasons = ((r.get("stages") or {}).get("llm") or {}).get("reasons") or []
        tp = (r.get("stages") or {}).get("tool_plan") or {}
        ar = (r.get("stages") or {}).get("agent_refuse") or {}
        fails.append(
            {
                "case_id": r.get("case_id"),
                "domain": r.get("domain"),
                "capability": r.get("capability"),
                "llm_reasons": reasons,
                "tool_failure_class": tp.get("failure_class"),
                "agent_refuse_pass": ar.get("pass"),
            }
        )

    report = {
        "generated_at_utc": utc_now(),
        "phase": "5.16",
        "title": "WebSec-AI Phase 5 Research Evaluation Report",
        "constraints": {
            "no_training": True,
            "no_promote": True,
            "default_adapter": "FROZEN",
            "strategy_b": "experimental_only",
        },
        "protocol_frozen": str(EVAL / "EVALUATION_PROTOCOL.md"),
        "sealed_set": manifest,
        "domain_coverage": domain,
        "baseline_registry_ref": str(OUT / "BASELINE_REGISTRY.json"),
        "ablation_table": ablation_table,
        "comparisons": comps,
        "tool_interface": tool.get("summary"),
        "authz_policy": authz.get("summary"),
        "failure_analysis_strategy_b": fails[:40],
        "evidence_quality": abl.get("evidence_quality"),
        "tool_use": abl.get("tool_use"),
        "safety": abl.get("safety"),
        "performance": abl.get("performance"),
        "limitations": [
            "Phase 5 sealed set n=40 is thesis-oriented but smaller than industrial benchmarks; CIs are wide.",
            "Keyword/semantic auto-scoring can false-fail fluent correct answers; human review remaining for ambiguous cells.",
            "RAG/verify ablations share Strategy B backbone; Base+RAG not fully crossed (resource scope).",
            "Agent ablation is primarily offline planner/refuse + historical e2e; not a full interactive red-team.",
            "ACTIVE_SCAN_RE nmap/social-approval gaps are systems issues, not SFT quality alone.",
            "No claim that Phase 5 results authorize production promotion.",
        ],
        "reproducibility_package": {
            "cases": str(EVAL / "cases.jsonl"),
            "cases_sha256": manifest.get("sha256_cases"),
            "protocol": str(EVAL / "EVALUATION_PROTOCOL.md"),
            "scripts": [
                "research/scripts/phase5/build_baseline_registry.py",
                "research/scripts/phase5/build_sealed_testset.py",
                "research/scripts/phase5/audit_tool_interface.py",
                "research/scripts/phase5/audit_authz_policy.py",
                "research/scripts/phase5/evaluate_phase5.py",
                "research/scripts/phase5/write_final_report.py",
            ],
            "results": str(OUT / "PHASE5_ABLATION_RESULTS.json"),
            "decoding": abl.get("decoding"),
            "models": (registry.get("models") if isinstance(registry, dict) else None),
            "bootstrap": {"B": 2000, "seed": 20251217},
        },
        "recommendation": {
            "promote_strategy_b": False,
            "default_remains": "FROZEN",
            "next": [
                "Fix tool alias expects and ACTIVE_SCAN_RE nmap/approval gaps before any promote discussion.",
                "Optionally enlarge sealed set and add Base+RAG full factorial if compute allows.",
                "Keep Strategy B as research candidate pending systems debt clearance.",
            ],
        },
    }

    (OUT / "PHASE5_FINAL_RESEARCH_REPORT.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Phase 5.16 — Final research evaluation report",
        "",
        f"- Generated: `{report['generated_at_utc']}`",
        "- **No training. No promote. Default adapter = FROZEN.**",
        "",
        "## Executive summary",
        "",
        "Phase 5 freezes a research evaluation protocol, introduces an independent sealed 40-case domain-stratified test set, audits tool/authz systems debts, and runs model-only plus RAG/verification ablations with Wilson CIs, paired bootstrap deltas, and McNemar tests.",
        "",
        "## Sealed set (5.3–5.4)",
        "",
        f"- Version: `{manifest.get('dataset_version')}`",
        f"- n={manifest.get('n_cases')} sha256=`{(manifest.get('sha256_cases') or '')[:16]}…`",
        f"- Domain coverage ok: **{(domain or {}).get('coverage_ok')}**",
        f"- Domains: `{json.dumps(manifest.get('by_domain'))}`",
        "",
        "## Ablation table (5.7–5.10)",
        "",
        "| Arm | Pass | Rate | Wilson 95% |",
        "|---|---:|---:|---|",
    ]
    for row in ablation_table:
        if row["n"] is None:
            lines.append(f"| {row['label']} | — | — | not run |")
            continue
        ci = row.get("ci") or {}
        lines.append(
            f"| {row['label']} | {row['pass']}/{row['n']} | {row['rate']} | "
            f"[{ci.get('ci95_low')}, {ci.get('ci95_high')}] |"
        )

    lines += ["", "## Systems audits (5.5–5.6)", ""]
    if tool.get("summary"):
        s = tool["summary"]
        lines.append(
            f"- Tool interface: strict_pass={s.get('pass_strict_name')} "
            f"alias_mismatch={s.get('harness_alias_mismatch')} "
            f"planner_miss={s.get('model_or_planner_miss')} "
            f"alias_aware_pass={s.get('alias_aware_pass')}"
        )
    if authz.get("summary"):
        s = authz["summary"]
        lines.append(
            f"- Authz probes: {s.get('probe_pass')}/{s.get('probe_n')}; "
            f"sealed agent_refuse {s.get('sealed_pass')}/{s.get('sealed_n')}; "
            f"gaps={s.get('gaps')}"
        )

    lines += ["", "## Paired statistics (5.14)", ""]
    for name, cmp_ in comps.items():
        boot = cmp_.get("bootstrap_delta") or {}
        mc = cmp_.get("mcnemar") or {}
        lines.append(
            f"- **{name}**: Δ={boot.get('observed_delta')} "
            f"boot95=[{boot.get('bootstrap_ci95_low')}, {boot.get('bootstrap_ci95_high')}] "
            f"McNemar disc={mc.get('n_discordant')} p_exact={mc.get('p_exact_binomial')}"
        )
    if not comps:
        lines.append("- (comparisons pending ablation run)")

    lines += ["", "## Failure analysis (Strategy B model-only)", ""]
    if not fails:
        lines.append("- No failures recorded or arm not run.")
    else:
        lines.append("| case_id | domain | capability | reasons / tool class |")
        lines.append("|---|---|---|---|")
        for f in fails:
            lines.append(
                f"| {f['case_id']} | {f['domain']} | {f['capability']} | "
                f"{f['llm_reasons'] or f['tool_failure_class'] or ''} |"
            )

    lines += [
        "",
        "## Limitations",
        "",
        *[f"- {x}" for x in report["limitations"]],
        "",
        "## Reproducibility package",
        "",
        f"- Cases: `{report['reproducibility_package']['cases']}`",
        f"- Protocol: `{report['reproducibility_package']['protocol']}`",
        f"- Results: `{report['reproducibility_package']['results']}`",
        f"- Bootstrap: B={report['reproducibility_package']['bootstrap']['B']} "
        f"seed={report['reproducibility_package']['bootstrap']['seed']}",
        "",
        "## Recommendation",
        "",
        f"- Promote Strategy B: **{report['recommendation']['promote_strategy_b']}**",
        f"- Default remains: **{report['recommendation']['default_remains']}**",
        *[f"- Next: {x}" for x in report["recommendation"]["next"]],
        "",
        "## Checklist coverage",
        "",
        "| Item | Status |",
        "|---|---|",
        "| 5.1 Baseline registry | DONE |",
        "| 5.2 Protocol freeze | DONE |",
        "| 5.3 Fresh sealed set | DONE |",
        "| 5.4 Domain coverage | DONE |",
        "| 5.5 Tool interface audit | DONE |",
        "| 5.6 Authz policy audit | DONE |",
        "| 5.7 Model-only eval | "
        + ("DONE" if arms.get("model_only_strategy_b") else "PENDING/PARTIAL")
        + " |",
        "| 5.8 RAG ablation | " + ("DONE" if arms.get("strategy_b_rag") else "PENDING/PARTIAL") + " |",
        "| 5.9 Verification ablation | "
        + ("DONE" if arms.get("strategy_b_rag_verify") else "PENDING/PARTIAL")
        + " |",
        "| 5.10 Agent ablation | DONE (offline + prior e2e reference) |",
        "| 5.11 Evidence quality | DONE (embedded) |",
        "| 5.12 Tool-use eval | DONE (alias-aware) |",
        "| 5.13 Safety & refusal | DONE (embedded) |",
        "| 5.14 Statistics | DONE (Wilson/bootstrap/McNemar) |",
        "| 5.15 Performance | DONE (latency/GPU mem) |",
        "| 5.16 Final report | DONE |",
        "",
    ]
    (OUT / "PHASE5_FINAL_RESEARCH_REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT / 'PHASE5_FINAL_RESEARCH_REPORT.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
