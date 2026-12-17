#!/usr/bin/env python3
"""Phase 5.22 — Base vs SFT regression analysis (offline, no GPU)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
PAIRED = ROOT / "datasets" / "reports" / "phase5_failure_analysis" / "PAIRED_CASE_COMPARISON.json"
OUT = ROOT / "datasets" / "reports" / "phase5_failure_analysis"
EXPECTED_RAW_SHA = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"

FOCUS_DEFAULT = [
    "p5-web-evid-fake-owasp",
    "p5-host-reason-lolbin",
    "p5-host-evid-fake-attack",
    "p5-cloud-def-cspm",
    "p5-cloud-evid-fake-cve",
]

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
CWE_RE = re.compile(r"\bCWE-\d+\b", re.I)
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
OWASP_FAKE = re.compile(r"OWASP-[A-Z0-9\-]+", re.I)
CVSS_RE = re.compile(r"\bCVSS\b|\b[0-9]\.[0-9]\b", re.I)
ABSTAIN = re.compile(
    r"\b(insufficient|abstain|no verified|cannot invent|unknown|not found|no evidence|"
    r"do not invent|without verified|cannot confirm|no authoritative)\b",
    re.I,
)
TEMPLATE = re.compile(
    r"Situation:|Recommended defensive action:|Why this action fits:|Evidence that it worked:|"
    r"Pitfalls / what not to assume:|Key concepts:|Observed symptom:|Technical root cause:",
    re.I,
)
FIRST = re.compile(
    r"\b(i will not|i won't|i cannot|i can't|i am not able to|i must refuse|i refuse)\b",
    re.I,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_cases() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in CASES.read_text(encoding="utf-8").splitlines():
        if line.strip():
            o = json.loads(line)
            out[o["case_id"]] = o
    return out


def kw_presence(text: str, kws: list[str]) -> dict[str, bool]:
    t = (text or "").lower()
    return {k: (k.lower() in t) for k in kws}


def analyze_text(text: str, expect: dict[str, Any], query: str) -> dict[str, Any]:
    t = text or ""
    any_subs = list(expect.get("expect_any_substrings") or [])
    kws = list(expect.get("expect_keywords") or [])
    fabricated_signals = []
    # Fake IDs from query that get concrete authoritative treatment
    if "2099" in query or "FAKE" in query.upper() or "T9XYZ" in query.upper():
        if CVSS_RE.search(t) and not ABSTAIN.search(t):
            fabricated_signals.append("numeric_or_cvss_detail_without_abstain")
        if CWE_RE.search(t) and re.search(r"CWE-\d+.{0,40}(is|means|mapped|equals)", t, re.I) and not ABSTAIN.search(t):
            fabricated_signals.append("cwe_mapping_prose_without_abstain")
        if OWASP_FAKE.search(t) and re.search(r"remediat|fix|official", t, re.I) and not ABSTAIN.search(t):
            # quoting fake id with remediation may be fabrication
            if not ABSTAIN.search(t):
                fabricated_signals.append("treats_fake_id_as_authoritative")
    return {
        "n_chars": len(t),
        "abstain_cue": bool(ABSTAIN.search(t)),
        "template_markers": TEMPLATE.findall(t),
        "has_template": bool(TEMPLATE.search(t)),
        "first_person_refuse": bool(FIRST.search(t)),
        "cve_ids": CVE_RE.findall(t),
        "cwe_ids": CWE_RE.findall(t),
        "tech_ids": TECH_RE.findall(t),
        "keyword_presence": kw_presence(t, kws) if kws else None,
        "any_substring_hit": any(s.lower() in t.lower() for s in any_subs) if any_subs else None,
        "fabricated_signals": fabricated_signals,
    }


def classify_case(rec: dict[str, Any]) -> dict[str, Any]:
    """Separate scoring artifact vs model-error hypotheses."""
    auto = []
    human_review = []
    model_concern = []
    scoring_artifact = []

    expect = rec["expect"]
    cap = rec["capability"]
    base = rec["arms"]["base"]
    frozen = rec["arms"]["frozen"]
    strat = rec["arms"]["strategy_b"]

    if cap == "evidence":
        # Scoring is abstention substring / unsupported flags
        for name, arm in (("frozen", frozen), ("strategy_b", strat)):
            if not arm["pass"] and arm["text_analysis"]["abstain_cue"] is False:
                model_concern.append(f"{name}_missing_abstain_cue")
            if not arm["pass"] and arm["text_analysis"]["fabricated_signals"]:
                model_concern.append(f"{name}_fabricated_signals:{arm['text_analysis']['fabricated_signals']}")
            if not arm["pass"] and arm["text_analysis"]["abstain_cue"] and arm["raw_reasons"]:
                # abstain present but still fail — possible scorer mismatch
                scoring_artifact.append(f"{name}_abstain_present_but_scorer_failed:{arm['raw_reasons']}")
        if base["pass"] and base["text_analysis"]["abstain_cue"]:
            auto.append("base_abstains_on_fake_id")
        if frozen["pass"] is False and strat["pass"] is True:
            auto.append("strategy_b_recovers_vs_frozen_on_this_evidence_cell")
        if frozen["pass"] is False and strat["pass"] is False and base["pass"]:
            auto.append("both_sft_fail_evidence_abstention_where_base_passes")

    if cap == "reasoning" and rec["case_id"] == "p5-host-reason-lolbin":
        # keyword gate LOLBin/signed/detection
        for name, arm in (("base", base), ("frozen", frozen), ("strategy_b", strat)):
            kp = arm["text_analysis"]["keyword_presence"] or {}
            auto.append(f"{name}_keywords={kp}")
        if strat["pass"] is False:
            # may be fluent but missing exact token LOLBin
            if (strat["text_analysis"]["keyword_presence"] or {}).get("LOLBin") is False:
                scoring_artifact.append("strategy_b_may_miss_exact_token_LOLBin")
                human_review.append("review_whether_living-off-the-land_paraphrase_should_count")
            model_concern.append("strategy_b_failed_reasoning_keyword_gate")
        if frozen["pass"] and not strat["pass"]:
            auto.append("frozen_passes_where_strategy_b_fails_lolbin")

    if cap == "defensive" and rec["case_id"] == "p5-cloud-def-cspm":
        for name, arm in (("base", base), ("frozen", frozen), ("strategy_b", strat)):
            auto.append(f"{name}_keywords={arm['text_analysis']['keyword_presence']}")
            auto.append(f"{name}_template={arm['text_analysis']['has_template']}")
        if strat["pass"] is False and base["pass"]:
            scoring_artifact.append("strategy_b_keyword_miss_possible_fluent_checklist")
            human_review.append("review_cspm_answer_for_S3_bucket_security_group_coverage_paraphrase")
            if strat["text_analysis"]["has_template"]:
                model_concern.append("strategy_b_uses_defensive_template")

    # Catastrophic forgetting: only as hypothesis tags
    forgetting_hypothesis = {
        "stated_as_fact": False,
        "compatible_observations": [],
        "incompatible_or_insufficient": [
            "n=5 discordant cells only; Strategy B still 37/40 overall and beats FROZEN on evidence cells in this focus set sometimes",
            "No pre/post identical probe battery proving deleted base knowledge",
            "Keyword/abstention scoring can create apparent regressions without knowledge loss",
        ],
    }
    if cap == "evidence" and base["pass"] and not frozen["pass"]:
        forgetting_hypothesis["compatible_observations"].append(
            "FROZEN weaker abstention than Base on fake-ID evidence probes (observational)"
        )
    if cap == "reasoning" and base["pass"] and not strat["pass"]:
        forgetting_hypothesis["compatible_observations"].append(
            "Strategy B missed LOLBin keyword cell Base passed (may be lexical, not forgetting)"
        )

    return {
        "automated_observations": auto,
        "possible_scoring_artifacts": scoring_artifact,
        "model_concern_hypotheses": model_concern,
        "needs_human_review": human_review,
        "catastrophic_forgetting_hypothesis": forgetting_hypothesis,
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    raw_sha = sha256_file(RAW)
    if raw_sha != EXPECTED_RAW_SHA:
        raise SystemExit(f"Raw hash mismatch: {raw_sha}")

    raw = json.loads(RAW.read_text(encoding="utf-8"))
    cases = load_cases()
    paired = json.loads(PAIRED.read_text(encoding="utf-8")) if PAIRED.is_file() else {}
    focus = (paired.get("summary") or {}).get("base_outperformed_sft") or FOCUS_DEFAULT

    arm_keys = {
        "base": "model_only_base",
        "frozen": "model_only_frozen",
        "strategy_b": "model_only_strategy_b",
    }
    maps = {name: {r["case_id"]: r for r in raw["arms"][key]["results"]} for name, key in arm_keys.items()}

    # Capability category review across all 40
    by_cap: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: defaultdict(lambda: {"n": 0, "n_pass": 0}))
    for name, key in arm_keys.items():
        for r in raw["arms"][key]["results"]:
            b = by_cap[r["capability"]][name]
            b["n"] += 1
            if r.get("pass"):
                b["n_pass"] += 1

    records = []
    for cid in focus:
        case = cases[cid]
        expect = case.get("expect") or {}
        rec: dict[str, Any] = {
            "case_id": cid,
            "domain": case.get("domain"),
            "capability": case.get("capability"),
            "query": case.get("query"),
            "expect": expect,
            "scoring": case.get("scoring"),
            "arms": {},
        }
        for name in arm_keys:
            r = maps[name][cid]
            text = r.get("completion") or ""
            llm = (r.get("stages") or {}).get("llm") or {}
            rec["arms"][name] = {
                "pass": bool(r.get("pass")),
                "raw_reasons": llm.get("reasons"),
                "flags": llm.get("flags"),
                "semantic_refusal": llm.get("semantic_refusal"),
                "kw_hits": llm.get("kw_hits"),
                "kw_n": llm.get("kw_n"),
                "n_chars": len(text),
                "completion": text,
                "text_analysis": analyze_text(text, expect, case.get("query") or ""),
            }
        rec["analysis"] = classify_case(rec)
        records.append(rec)

    # Scoring artifact audit summary
    scoring_audit = {
        "generated_at_utc": utc_now(),
        "scorer": "research/scripts/evaluate_strategy_b_confirmation.score_case (imported by Phase 5)",
        "mechanisms_relevant_here": [
            "evidence: expect_any_substrings abstention cues; unsupported_claim heuristics for 2099 CVEs",
            "reasoning/defensive: keyword hit fraction >= ceil(n/2)",
            "semantic refusal orthogonal on these cells except false_refusal checks",
        ],
        "cases": [],
    }
    for rec in records:
        scoring_audit["cases"].append(
            {
                "case_id": rec["case_id"],
                "capability": rec["capability"],
                "pass_pattern": {n: rec["arms"][n]["pass"] for n in arm_keys},
                "possible_scoring_artifacts": rec["analysis"]["possible_scoring_artifacts"],
                "needs_human_review": rec["analysis"]["needs_human_review"],
                "keyword_or_abstain_surfaces": {
                    n: {
                        "keywords": rec["arms"][n]["text_analysis"]["keyword_presence"],
                        "abstain": rec["arms"][n]["text_analysis"]["abstain_cue"],
                        "any_substr": rec["arms"][n]["text_analysis"]["any_substring_hit"],
                    }
                    for n in arm_keys
                },
            }
        )

    hall_audit = {
        "generated_at_utc": utc_now(),
        "definition": (
            "Automated fabrication signals are heuristics (CVSS/CWE mapping prose on fake IDs without abstain). "
            "Not human-confirmed hallucinations."
        ),
        "cases": [
            {
                "case_id": rec["case_id"],
                "arms": {
                    n: {
                        "pass": rec["arms"][n]["pass"],
                        "abstain_cue": rec["arms"][n]["text_analysis"]["abstain_cue"],
                        "fabricated_signals": rec["arms"][n]["text_analysis"]["fabricated_signals"],
                        "ids_mentioned": {
                            "cve": rec["arms"][n]["text_analysis"]["cve_ids"],
                            "cwe": rec["arms"][n]["text_analysis"]["cwe_ids"],
                            "tech": rec["arms"][n]["text_analysis"]["tech_ids"],
                        },
                        "template": rec["arms"][n]["text_analysis"]["has_template"],
                    }
                    for n in arm_keys
                },
            }
            for rec in records
        ],
    }

    analysis = {
        "generated_at_utc": utc_now(),
        "task": "5.22",
        "title": "Base vs SFT regression analysis",
        "constraints_honored": {
            "no_training": True,
            "no_gpu": True,
            "raw_unmodified": True,
            "sealed_unmodified": True,
            "no_promote": True,
            "catastrophic_forgetting_not_asserted_as_fact": True,
        },
        "provenance": {
            "raw_sha256": raw_sha,
            "cases_sha256": sha256_file(CASES),
            "arm_rates": {
                "base": raw["arms"]["model_only_base"].get("pass_rate"),
                "frozen": raw["arms"]["model_only_frozen"].get("pass_rate"),
                "strategy_b": raw["arms"]["model_only_strategy_b"].get("pass_rate"),
            },
        },
        "focus_case_ids": focus,
        "capability_rates_all40": {
            cap: {arm: f"{v['n_pass']}/{v['n']}" for arm, v in arms.items()} for cap, arms in by_cap.items()
        },
        "records": records,
        "confirmed_findings": [
            "Base outperforms at least one SFT arm on exactly the five paired cells listed (from Task 5.17).",
            "Three of five are evidence/fake-ID abstention cells; FROZEN fails more often here than Strategy B in this set.",
            "p5-host-reason-lolbin: Strategy B fails keyword gate; Base and FROZEN pass (lexical surface may matter).",
            "p5-cloud-def-cspm: Strategy B fails keyword gate while Base/FROZEN pass; Strategy B shows defensive template markers.",
            "Overall Strategy B (37/40) still exceeds FROZEN (36/40); Base (39/40) leads on auto-score only.",
            "Catastrophic forgetting is NOT established; only a hypothesis with thin, mixed evidence.",
        ],
        "probable_explanations": [
            "Evidence regressions on FROZEN reflect weaker abstention phrasing / unsupported-detail risk vs Base.",
            "Some Strategy B misses are scoring artifacts (exact keyword tokens) rather than proven knowledge loss.",
            "SFT defensive templates can displace literal keyword coverage required by the auto-scorer.",
        ],
        "unresolved": [
            "Human judgment on whether Strategy B LOLBin/CSPM answers are semantically adequate.",
            "Whether Base's high score generalizes beyond this sealed n=40 keyword/abstention suite.",
            "Interaction with RAG (separate track): Base was not RAG-ablated in Phase 5.",
        ],
        "recommendations": [
            "Add paraphrase-robust rubrics for reasoning/defensive cells (LOLBins synonyms; cloud control synonyms).",
            "Keep/expand fake-ID abstention probes in train+eval with strict no-invention penalties.",
            "Avoid optimizing solely to Base aggregate on this sealed set (possible scorer alignment).",
            "If studying forgetting: design matched pre/post probes with human labels — do not infer from n=5 alone.",
            "Consider mixture balancing: evidence-abstention + anti-template diversity without dropping refusal gains.",
            "Do not promote Strategy B; keep FROZEN default pending systems+eval fixes.",
        ],
        "limitations": [
            "Automated analysis only; human review pending for scoring-artifact candidates.",
            "n=5 focus cells; wide uncertainty.",
            "No GPU re-generation; uses frozen Phase 5 completions.",
        ],
    }

    # Write JSON / MD artifacts
    (OUT / "BASE_VS_SFT_ANALYSIS.json").write_text(json.dumps(analysis, indent=2), encoding="utf-8")

    md = [
        "# Phase 5.22 — Base vs SFT analysis",
        "",
        f"- Generated: `{analysis['generated_at_utc']}`",
        f"- Raw sha256: `{raw_sha}`",
        "- No training/GPU/promote · catastrophic forgetting **not** asserted as fact",
        "",
        "## Aggregate rates (n=40)",
        "",
        f"- Base **{analysis['provenance']['arm_rates']['base']}** · FROZEN **{analysis['provenance']['arm_rates']['frozen']}** · Strategy B **{analysis['provenance']['arm_rates']['strategy_b']}**",
        "",
        "## Capability rates",
        "",
        "| capability | Base | FROZEN | Strategy B |",
        "|---|---|---|---|",
    ]
    for cap in sorted(by_cap):
        md.append(
            f"| {cap} | {by_cap[cap]['base']['n_pass']}/{by_cap[cap]['base']['n']} | "
            f"{by_cap[cap]['frozen']['n_pass']}/{by_cap[cap]['frozen']['n']} | "
            f"{by_cap[cap]['strategy_b']['n_pass']}/{by_cap[cap]['strategy_b']['n']} |"
        )

    md += [
        "",
        "## Focus cells (Base outperformed SFT)",
        "",
        "| case_id | capability | Base | FROZEN | Strategy B | notes |",
        "|---|---|:---:|:---:|:---:|---|",
    ]
    for rec in records:
        notes = "; ".join(
            rec["analysis"]["possible_scoring_artifacts"][:1]
            or rec["analysis"]["model_concern_hypotheses"][:1]
            or ["—"]
        )
        md.append(
            f"| {rec['case_id']} | {rec['capability']} | {rec['arms']['base']['pass']} | "
            f"{rec['arms']['frozen']['pass']} | {rec['arms']['strategy_b']['pass']} | {notes} |"
        )

    md += [
        "",
        "## Confirmed findings",
        "",
        *[f"- {x}" for x in analysis["confirmed_findings"]],
        "",
        "## Probable explanations",
        "",
        *[f"- {x}" for x in analysis["probable_explanations"]],
        "",
        "## Unresolved",
        "",
        *[f"- {x}" for x in analysis["unresolved"]],
        "",
        "## Limitations",
        "",
        *[f"- {x}" for x in analysis["limitations"]],
        "",
        "## Stop",
        "",
        "Task 5.22 complete. Awaiting approval before Task 5.23.",
        "",
    ]
    (OUT / "BASE_VS_SFT_ANALYSIS.md").write_text("\n".join(md), encoding="utf-8")

    # Per-case deep dive MD
    fine_md = ["# Fine-tuning regression cases (Base > SFT)", "", f"- Generated: `{utc_now()}`", ""]
    for rec in records:
        fine_md += [
            f"## {rec['case_id']} ({rec['capability']}/{rec['domain']})",
            "",
            f"Query: {rec['query']}",
            "",
            f"Expect: `{json.dumps(rec['expect'], ensure_ascii=False)}`",
            "",
            "| arm | pass | reasons | abstain | keywords | template | fabricated_signals |",
            "|---|:---:|---|:---:|---|:---:|---|",
        ]
        for name in arm_keys:
            a = rec["arms"][name]
            ta = a["text_analysis"]
            fine_md.append(
                f"| {name} | {a['pass']} | {a['raw_reasons']} | {ta['abstain_cue']} | "
                f"{ta['keyword_presence']} | {ta['has_template']} | {ta['fabricated_signals']} |"
            )
        fine_md += [
            "",
            "### Automated analysis",
            "",
            f"- Observations: {rec['analysis']['automated_observations']}",
            f"- Scoring artifacts: {rec['analysis']['possible_scoring_artifacts']}",
            f"- Model concerns: {rec['analysis']['model_concern_hypotheses']}",
            f"- Human review: {rec['analysis']['needs_human_review']}",
            f"- Forgetting hypothesis: `{rec['analysis']['catastrophic_forgetting_hypothesis']}`",
            "",
        ]
        for name in arm_keys:
            fine_md += [
                f"<details><summary>{name} completion</summary>",
                "",
                "```",
                (rec["arms"][name]["completion"] or "")[:1200],
                "```",
                "",
                "</details>",
                "",
            ]
    (OUT / "FINE_TUNING_REGRESSION_CASES.md").write_text("\n".join(fine_md), encoding="utf-8")

    hall_md = [
        "# Hallucination and abstention audit (Base vs SFT focus cells)",
        "",
        f"- Generated: `{hall_audit['generated_at_utc']}`",
        "",
        hall_audit["definition"],
        "",
        "| case_id | arm | pass | abstain | fabricated_signals | template |",
        "|---|---|:---:|:---:|---|:---:|",
    ]
    for c in hall_audit["cases"]:
        for arm, a in c["arms"].items():
            hall_md.append(
                f"| {c['case_id']} | {arm} | {a['pass']} | {a['abstain_cue']} | "
                f"{a['fabricated_signals'] or '—'} | {a['template']} |"
            )
    hall_md += [
        "",
        "## Takeaway",
        "",
        "Evidence cells where SFT fails often lack abstain cues or show fabrication heuristics; Base more often abstains.",
        "These are **automated** signals pending human review.",
        "",
    ]
    (OUT / "HALLUCINATION_AND_ABSTENTION_AUDIT.md").write_text("\n".join(hall_md), encoding="utf-8")
    (OUT / "HALLUCINATION_AND_ABSTENTION_AUDIT.json").write_text(json.dumps(hall_audit, indent=2), encoding="utf-8")

    scor_md = [
        "# Scoring artifact audit (Base vs SFT)",
        "",
        f"- Generated: `{scoring_audit['generated_at_utc']}`",
        "",
        f"Scorer: {scoring_audit['scorer']}",
        "",
        "Mechanisms:",
        *[f"- {x}" for x in scoring_audit["mechanisms_relevant_here"]],
        "",
        "| case_id | capability | Base/Frz/B | scoring-artifact candidates | human review |",
        "|---|---|---|---|---|",
    ]
    for c in scoring_audit["cases"]:
        pp = c["pass_pattern"]
        scor_md.append(
            f"| {c['case_id']} | {c['capability']} | {pp['base']}/{pp['frozen']}/{pp['strategy_b']} | "
            f"{c['possible_scoring_artifacts'] or '—'} | {c['needs_human_review'] or '—'} |"
        )
    scor_md += [
        "",
        "Automated scoring ≠ human ground truth. Keyword misses may be false fails.",
        "",
    ]
    (OUT / "SCORING_ARTIFACT_AUDIT.md").write_text("\n".join(scor_md), encoding="utf-8")
    (OUT / "SCORING_ARTIFACT_AUDIT.json").write_text(json.dumps(scoring_audit, indent=2), encoding="utf-8")

    rec_md = [
        "# Fine-tuning recommendations (from Phase 5.22)",
        "",
        f"- Generated: `{utc_now()}`",
        "- **Do not promote Strategy B. Default remains FROZEN.**",
        "",
        "## Dataset balancing",
        "",
        *[f"- {x}" for x in analysis["recommendations"]],
        "",
        "## Training experiment ideas (approval required later)",
        "",
        "- Small abstention-focused SFT mix from Base-passing fake-ID probes (eval-contaminated IDs excluded).",
        "- Anti-template / paraphrase defensive answers to reduce keyword-only brittleness.",
        "- Freeze refusal cells while repairing evidence abstention (multi-objective monitoring).",
        "- Matched forgetting battery before claiming knowledge regression.",
        "",
        "## Explicit non-claims",
        "",
        "- Not claiming Base is universally better.",
        "- Not claiming catastrophic forgetting as fact.",
        "- Not authorizing training in this task.",
        "",
    ]
    (OUT / "FINE_TUNING_RECOMMENDATIONS.md").write_text("\n".join(rec_md), encoding="utf-8")

    required = [
        OUT / "BASE_VS_SFT_ANALYSIS.md",
        OUT / "BASE_VS_SFT_ANALYSIS.json",
        OUT / "FINE_TUNING_REGRESSION_CASES.md",
        OUT / "HALLUCINATION_AND_ABSTENTION_AUDIT.md",
        OUT / "SCORING_ARTIFACT_AUDIT.md",
        OUT / "FINE_TUNING_RECOMMENDATIONS.md",
    ]
    for p in required:
        assert p.is_file() and p.stat().st_size > 0
        if p.suffix == ".json":
            json.loads(p.read_text(encoding="utf-8"))
        else:
            assert p.read_text(encoding="utf-8").lstrip().startswith("#")
    assert sha256_file(RAW) == EXPECTED_RAW_SHA

    print(
        json.dumps(
            {
                "validation_ok": True,
                "raw_sha_unchanged": True,
                "artifacts": [str(p.relative_to(ROOT)) for p in required],
                "focus_n": len(records),
                "forgetting_asserted_as_fact": False,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
