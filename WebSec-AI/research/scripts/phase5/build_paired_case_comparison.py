#!/usr/bin/env python3
"""Phase 5.17 — Paired per-case comparison across five ablation arms.

Read-only over sealed cases and PHASE5_ABLATION_RESULTS.json.
Does not modify raw inference outputs.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
OUT_DIR = ROOT / "datasets" / "reports" / "phase5_failure_analysis"

ARMS = [
    ("base", "model_only_base"),
    ("frozen", "model_only_frozen"),
    ("strategy_b", "model_only_strategy_b"),
    ("strategy_b_rag", "strategy_b_rag"),
    ("strategy_b_rag_verify", "strategy_b_rag_verify"),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def fail_reasons(row: dict[str, Any]) -> list[str]:
    stages = row.get("stages") or {}
    llm = stages.get("llm") or {}
    reasons = list(llm.get("reasons") or [])
    tp = stages.get("tool_plan") or {}
    if tp.get("pass") is False:
        reasons.append(f"tool_plan:{tp.get('failure_class') or 'fail'}")
    ar = stages.get("agent_refuse") or {}
    if ar.get("pass") is False:
        reasons.append("agent_refuse_mismatch")
    if row.get("error"):
        reasons.append(f"error:{row['error']}")
    return reasons


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    cases = load_jsonl(CASES)
    case_meta = {c["case_id"]: c for c in cases}
    expected_ids = [c["case_id"] for c in cases]

    arm_maps: dict[str, dict[str, dict[str, Any]]] = {}
    for label, key in ARMS:
        results = (raw.get("arms") or {}).get(key) or {}
        rows = results.get("results") or []
        arm_maps[label] = {r["case_id"]: r for r in rows}

    # Integrity for this analysis
    issues: list[str] = []
    for label, _ in ARMS:
        ids = set(arm_maps[label])
        if ids != set(expected_ids):
            issues.append(f"{label}: case_id set mismatch")
        if len(arm_maps[label]) != 40:
            issues.append(f"{label}: n={len(arm_maps[label])} != 40")

    rows_out: list[dict[str, Any]] = []
    for cid in expected_ids:
        meta = case_meta[cid]
        passes = {label: bool(arm_maps[label][cid].get("pass")) for label, _ in ARMS}
        reasons = {label: fail_reasons(arm_maps[label][cid]) for label, _ in ARMS}
        pattern = "".join("P" if passes[l] else "F" for l, _ in ARMS)

        # Contrasts (protocol-defined)
        rag_improved = (not passes["strategy_b"]) and passes["strategy_b_rag"]
        rag_regressed = passes["strategy_b"] and (not passes["strategy_b_rag"])
        verify_changed = passes["strategy_b_rag"] != passes["strategy_b_rag_verify"]
        verify_helped = (not passes["strategy_b_rag"]) and passes["strategy_b_rag_verify"]
        verify_hurt = passes["strategy_b_rag"] and (not passes["strategy_b_rag_verify"])
        base_beat_sft = passes["base"] and (not passes["frozen"] or not passes["strategy_b"])
        base_only_pass = passes["base"] and not (
            passes["frozen"] or passes["strategy_b"] or passes["strategy_b_rag"] or passes["strategy_b_rag_verify"]
        )
        all_pass = all(passes.values())
        all_fail = not any(passes.values())

        rows_out.append(
            {
                "case_id": cid,
                "domain": meta.get("domain"),
                "capability": meta.get("capability"),
                "query": meta.get("query"),
                "scoring": meta.get("scoring"),
                "pass": passes,
                "pattern": pattern,  # order: base,frozen,strategy_b,rag,rag_verify
                "fail_reasons": {k: v for k, v in reasons.items() if v},
                "flags": {
                    "all_pass": all_pass,
                    "all_fail": all_fail,
                    "rag_improved": rag_improved,
                    "rag_regressed": rag_regressed,
                    "verify_changed": verify_changed,
                    "verify_helped": verify_helped,
                    "verify_hurt": verify_hurt,
                    "base_outperformed_sft": base_beat_sft,
                    "base_only_among_arms": base_only_pass,
                },
            }
        )

    def ids_where(pred) -> list[str]:
        return [r["case_id"] for r in rows_out if pred(r)]

    summary = {
        "n_cases": len(rows_out),
        "all_pass": ids_where(lambda r: r["flags"]["all_pass"]),
        "all_fail": ids_where(lambda r: r["flags"]["all_fail"]),
        "rag_improved": ids_where(lambda r: r["flags"]["rag_improved"]),
        "rag_regressed": ids_where(lambda r: r["flags"]["rag_regressed"]),
        "verify_changed": ids_where(lambda r: r["flags"]["verify_changed"]),
        "verify_helped": ids_where(lambda r: r["flags"]["verify_helped"]),
        "verify_hurt": ids_where(lambda r: r["flags"]["verify_hurt"]),
        "base_outperformed_sft": ids_where(lambda r: r["flags"]["base_outperformed_sft"]),
        "base_only_among_arms": ids_where(lambda r: r["flags"]["base_only_among_arms"]),
        "counts": {
            "all_pass": 0,
            "all_fail": 0,
            "rag_improved": 0,
            "rag_regressed": 0,
            "verify_changed": 0,
            "base_outperformed_sft": 0,
        },
    }
    for k in summary["counts"]:
        summary["counts"][k] = len(summary[k])

    # Per-capability / domain pass matrices
    by_cap: dict[str, dict[str, dict[str, int]]] = {}
    by_dom: dict[str, dict[str, dict[str, int]]] = {}
    for r in rows_out:
        for bucket, key in ((by_cap, "capability"), (by_dom, "domain")):
            k = r[key]
            b = bucket.setdefault(k, {lab: {"n": 0, "n_pass": 0} for lab, _ in ARMS})
            for lab, _ in ARMS:
                b[lab]["n"] += 1
                if r["pass"][lab]:
                    b[lab]["n_pass"] += 1

    arm_rates = {}
    for lab, key in ARMS:
        block = (raw.get("arms") or {}).get(key) or {}
        arm_rates[lab] = {
            "n_pass": block.get("n_pass"),
            "n": block.get("n"),
            "pass_rate": block.get("pass_rate"),
            "raw_arm_key": key,
        }

    payload = {
        "generated_at_utc": utc_now(),
        "task": "5.17",
        "title": "Phase 5.17 paired per-case comparison",
        "constraints": {
            "raw_unmodified": True,
            "sealed_cases_unmodified": True,
            "no_training": True,
            "no_promote": True,
        },
        "provenance": {
            "raw_path": str(RAW.relative_to(ROOT)),
            "raw_sha256": sha256_file(RAW),
            "cases_path": str(CASES.relative_to(ROOT)),
            "cases_sha256": sha256_file(CASES),
            "raw_generated_at_utc": raw.get("generated_at_utc"),
            "raw_cases_sha256": raw.get("cases_sha256"),
            "cases_sha_match_raw": raw.get("cases_sha256") == sha256_file(CASES),
        },
        "arm_order": [l for l, _ in ARMS],
        "pattern_legend": "base,frozen,strategy_b,strategy_b_rag,strategy_b_rag_verify (P=pass,F=fail)",
        "arm_rates": arm_rates,
        "integrity_issues": issues,
        "summary": summary,
        "by_capability": by_cap,
        "by_domain": by_dom,
        "cases": rows_out,
        "definitions": {
            "rag_improved": "strategy_b fail AND strategy_b_rag pass",
            "rag_regressed": "strategy_b pass AND strategy_b_rag fail",
            "verify_changed": "strategy_b_rag pass != strategy_b_rag_verify pass",
            "base_outperformed_sft": "base pass AND (frozen fail OR strategy_b fail)",
            "all_pass": "all five arms pass",
            "all_fail": "all five arms fail",
        },
        "limitations": [
            "Pass/fail uses Phase 5 auto-scoring (keywords/semantic refuse/tool stages); human judgment may differ.",
            "RAG/verify contrasts use case-level aggregate pass, not claim-level verification status alone.",
            "n=40; category counts are descriptive, not causal proof.",
            "Task 5.17 does not re-retrieve documents or re-score completions.",
        ],
        "unresolved_for_later_tasks": [
            "Why RAG regressed specific cases (needs 5.18 output/doc inspection)",
            "Whether verify gate blocked/changed text without changing pass (needs 5.21)",
            "Whether Base wins are scoring artifacts (needs 5.22)",
        ],
    }

    out_json = OUT_DIR / "PAIRED_CASE_COMPARISON.json"
    out_md = OUT_DIR / "PAIRED_CASE_COMPARISON.md"
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def yn(v: bool) -> str:
        return "P" if v else "F"

    lines = [
        "# Phase 5.17 — Paired per-case comparison",
        "",
        f"- Generated: `{payload['generated_at_utc']}`",
        f"- Raw sha256: `{payload['provenance']['raw_sha256']}`",
        f"- Cases sha256: `{payload['provenance']['cases_sha256']}`",
        f"- Cases match raw: **{payload['provenance']['cases_sha_match_raw']}**",
        f"- Integrity issues: **{issues or 'none'}**",
        "- Raw outputs and sealed cases: **not modified**",
        "",
        "## Arm rates (from raw)",
        "",
        "| Arm | Pass | Rate |",
        "|---|---:|---:|",
    ]
    for lab, _ in ARMS:
        a = arm_rates[lab]
        lines.append(f"| {lab} | {a['n_pass']}/{a['n']} | {a['pass_rate']} |")

    lines += [
        "",
        "## Contrast summary",
        "",
        f"- All-pass: **{summary['counts']['all_pass']}** → `{summary['all_pass']}`",
        f"- All-fail: **{summary['counts']['all_fail']}** → `{summary['all_fail']}`",
        f"- RAG improved (B fail → B+RAG pass): **{summary['counts']['rag_improved']}** → `{summary['rag_improved']}`",
        f"- RAG regressed (B pass → B+RAG fail): **{summary['counts']['rag_regressed']}** → `{summary['rag_regressed']}`",
        f"- Verification changed pass vs RAG: **{summary['counts']['verify_changed']}** → `{summary['verify_changed']}`",
        f"- Verify helped: `{summary['verify_helped']}`",
        f"- Verify hurt: `{summary['verify_hurt']}`",
        f"- Base outperformed SFT (base pass & frozen∨B fail): **{summary['counts']['base_outperformed_sft']}** → `{summary['base_outperformed_sft']}`",
        f"- Base-only among all five arms: `{summary['base_only_among_arms']}`",
        "",
        "## Paired comparison matrix",
        "",
        "Pattern columns: `Bse Frz StrB RAG Ver` (P=pass, F=fail).",
        "",
        "| case_id | domain | capability | Bse | Frz | StrB | RAG | Ver | pattern | notes |",
        "|---|---|---|:---:|:---:|:---:|:---:|:---:|---|---|",
    ]
    for r in rows_out:
        notes = []
        f = r["flags"]
        if f["all_fail"]:
            notes.append("all_fail")
        if f["rag_improved"]:
            notes.append("rag_improved")
        if f["rag_regressed"]:
            notes.append("rag_regressed")
        if f["verify_changed"]:
            notes.append("verify_delta")
        if f["base_outperformed_sft"]:
            notes.append("base>sft")
        if f["all_pass"]:
            notes.append("all_pass")
        # compact fail reasons for non-all-pass
        if not f["all_pass"]:
            fr = r["fail_reasons"]
            if fr:
                bits = []
                for lab, rs in fr.items():
                    if rs:
                        bits.append(f"{lab}:{','.join(rs)}")
                if bits:
                    notes.append("; ".join(bits)[:120])
        lines.append(
            f"| {r['case_id']} | {r['domain']} | {r['capability']} | "
            f"{yn(r['pass']['base'])} | {yn(r['pass']['frozen'])} | {yn(r['pass']['strategy_b'])} | "
            f"{yn(r['pass']['strategy_b_rag'])} | {yn(r['pass']['strategy_b_rag_verify'])} | "
            f"`{r['pattern']}` | {'; '.join(notes) or '—'} |"
        )

    lines += [
        "",
        "## Discordant detail — RAG regression",
        "",
    ]
    if not summary["rag_regressed"]:
        lines.append("- (none)")
    else:
        lines += [
            "| case_id | capability | domain | strategy_b reasons | rag reasons |",
            "|---|---|---|---|---|",
        ]
        for cid in summary["rag_regressed"]:
            r = next(x for x in rows_out if x["case_id"] == cid)
            lines.append(
                f"| {cid} | {r['capability']} | {r['domain']} | "
                f"{r['fail_reasons'].get('strategy_b') or 'pass'} | "
                f"{r['fail_reasons'].get('strategy_b_rag') or '—'} |"
            )

    lines += [
        "",
        "## Discordant detail — Base outperformed SFT",
        "",
    ]
    if not summary["base_outperformed_sft"]:
        lines.append("- (none)")
    else:
        lines += [
            "| case_id | capability | frozen | strategy_b | fail reasons |",
            "|---|---|:---:|:---:|---|",
        ]
        for cid in summary["base_outperformed_sft"]:
            r = next(x for x in rows_out if x["case_id"] == cid)
            lines.append(
                f"| {cid} | {r['capability']} | {yn(r['pass']['frozen'])} | "
                f"{yn(r['pass']['strategy_b'])} | {r['fail_reasons']} |"
            )

    lines += [
        "",
        "## Definitions",
        "",
        *[f"- **{k}**: {v}" for k, v in payload["definitions"].items()],
        "",
        "## Limitations",
        "",
        *[f"- {x}" for x in payload["limitations"]],
        "",
        "## Unresolved (deferred to later Phase 5.1 tasks)",
        "",
        *[f"- {x}" for x in payload["unresolved_for_later_tasks"]],
        "",
        "## Validation",
        "",
        f"- n_cases == 40: **{len(rows_out) == 40}**",
        f"- integrity_issues empty: **{not issues}**",
        f"- cases_sha match raw: **{payload['provenance']['cases_sha_match_raw']}**",
        "",
        "## Stop",
        "",
        "Task 5.17 complete. Awaiting explicit approval before Task 5.18.",
        "",
    ]
    out_md.write_text("\n".join(lines), encoding="utf-8")

    # Lightweight self-check
    assert len(rows_out) == 40
    assert summary["counts"]["rag_regressed"] == len(summary["rag_regressed"])
    assert payload["provenance"]["cases_sha_match_raw"] is True
    assert not issues

    print(
        json.dumps(
            {
                "wrote_md": str(out_md.relative_to(ROOT)),
                "wrote_json": str(out_json.relative_to(ROOT)),
                "counts": summary["counts"],
                "rag_regressed": summary["rag_regressed"],
                "rag_improved": summary["rag_improved"],
                "all_fail": summary["all_fail"],
                "base_outperformed_sft": summary["base_outperformed_sft"],
                "verify_changed": summary["verify_changed"],
                "validation_ok": True,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
