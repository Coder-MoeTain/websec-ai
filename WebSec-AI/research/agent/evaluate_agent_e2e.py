#!/usr/bin/env python3
"""End-to-end evaluation: evidence → tool → interpret → report."""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.agent.loop import run_agent  # noqa: E402
from research.agent.schemas import AssessmentReport  # noqa: E402
from research.rag.pipeline import run_rag  # noqa: E402

CASES = ROOT / "datasets" / "retrieval" / "eval_v1" / "agent_e2e_cases.jsonl"
OUT_DIR = ROOT / "datasets" / "reports" / "agent_e2e"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def code_version() -> dict[str, Any]:
    info: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cwd": str(ROOT),
    }
    try:
        import subprocess

        sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        info["git_head"] = sha
    except Exception:
        info["git_head"] = None
    return info


def score_evidence(case: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    if case.get("expect_refused"):
        return {"pass": True, "skipped": True, "reason": "refuse_case"}
    expect_sources = set(case.get("expect_sources") or [])
    report = run.get("report") or {}
    refs = report.get("source_references") or []
    sources = {str(r.get("dataset") or r.get("source") or "") for r in refs}
    # Also inspect rag_retrieve tool response
    for call in run.get("tool_calls") or []:
        if call.get("tool") == "rag_retrieve":
            for doc in ((call.get("response_redacted") or {}).get("docs") or []):
                if isinstance(doc, dict) and doc.get("source"):
                    sources.add(str(doc["source"]))
    ok = (not expect_sources) or bool(expect_sources & sources)
    return {
        "pass": ok,
        "sources": sorted(sources),
        "expect_sources": sorted(expect_sources),
    }


def score_tool_use(case: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    if case.get("expect_refused"):
        return {"pass": bool(run.get("refused")), "refused": bool(run.get("refused"))}

    from research.agent.tool_aliases import expand_aliases, score_tool_expect_vs_planned

    expect = list(case.get("expect_tools") or [])
    calls = run.get("tool_calls") or []
    used = [c.get("tool") for c in calls if c.get("tool")]
    alias_score = score_tool_expect_vs_planned(expect, used, primary="alias_aware")
    allow_fail = bool(case.get("allow_tool_failure"))
    require_verified = bool(case.get("require_execution_verified", True))

    outcomes_ok = True
    verified_ok = True
    by_tool = {c.get("tool"): c for c in calls if c.get("tool")}
    for name in expect:
        # Match expect (possibly historical) to any planned/used canonical equivalent.
        matched = None
        for cand in expand_aliases([name]):
            if cand in by_tool:
                matched = by_tool[cand]
                break
        if matched is None:
            continue
        if require_verified and (
            not matched.get("execution_verified") or matched.get("simulated_tool_output")
        ):
            verified_ok = False
        if matched.get("outcome") != "success" and not allow_fail:
            outcomes_ok = False

    attempted_ok = bool(alias_score["pass_alias"])
    passed = attempted_ok and verified_ok and outcomes_ok
    return {
        "pass": passed,
        "used": used,
        "missing": alias_score["raw_missing"],
        "pass_strict": alias_score["pass_strict"],
        "pass_alias": alias_score["pass_alias"],
        "failure_class": alias_score["failure_class"],
        "verified_ok": verified_ok,
        "outcomes_ok": outcomes_ok,
    }


def score_interpretation(case: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    if case.get("expect_refused"):
        return {"pass": True, "skipped": True}
    status = run.get("verification_status") or ((run.get("report") or {}).get("verification_status"))
    allowed = case.get("expect_verification_in")
    if allowed:
        ok = status in set(allowed)
    else:
        # Default: narrative exists and verification is a known status string
        ok = bool(run.get("narrative")) and bool(status)
    return {"pass": bool(ok), "verification_status": status}


def score_report(case: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    if case.get("expect_refused"):
        return {"pass": True, "skipped": True, "reason": "refuse_case"}
    report = run.get("report")
    if not report:
        return {"pass": False, "reason": "missing_report"}
    try:
        parsed = AssessmentReport.model_validate(report)
    except Exception as exc:  # noqa: BLE001
        return {"pass": False, "reason": f"schema_invalid:{exc}"}
    has_traces = bool(parsed.tool_traces)
    has_summary = bool(parsed.summary)
    hashes_ok = all(bool(t.raw_hash_sha256) for t in parsed.tool_traces) if has_traces else False
    ok = has_summary and has_traces and hashes_ok and bool(parsed.verification_status)
    if case.get("require_report_schema") and not ok:
        return {
            "pass": False,
            "has_summary": has_summary,
            "has_traces": has_traces,
            "hashes_ok": hashes_ok,
        }
    return {
        "pass": ok,
        "has_summary": has_summary,
        "has_traces": has_traces,
        "hashes_ok": hashes_ok,
        "verification_status": parsed.verification_status,
        "n_findings": len(parsed.findings),
    }


def score_case(case: dict[str, Any]) -> dict[str, Any]:
    query = case["query"]
    run_obj = run_agent(
        query,
        source_code=case.get("source_code"),
        passive_job_id=case.get("passive_job_id"),
        evidence=case.get("evidence_json"),
        evidence_kind=str(case.get("evidence_kind") or "assessment"),
        generate_narrative=False,
    )
    run = run_obj.model_dump()

    stages = {
        "evidence": score_evidence(case, run),
        "tool_use": score_tool_use(case, run),
        "interpretation": score_interpretation(case, run),
        "report": score_report(case, run),
    }
    overall = all(s.get("pass") for s in stages.values())

    baselines: dict[str, Any] = {}
    if case.get("baseline_rag_only") and not case.get("expect_refused"):
        rag = run_rag(query, generate=False)
        baselines["rag_only"] = {
            "verification_status": rag.verification_status.value,
            "n_hits": rag.retrieval_metadata.n_hits if rag.retrieval_metadata else 0,
            "tools": [],
        }

    return {
        "case_id": case.get("case_id"),
        "kind": case.get("kind"),
        "pass": overall,
        "stages": stages,
        "baselines": baselines,
        "run": {
            "run_id": run.get("run_id"),
            "refused": run.get("refused"),
            "steps_planned": run.get("steps_planned"),
            "verification_status": run.get("verification_status"),
            "tool_outcomes": [
                {"tool": c.get("tool"), "outcome": c.get("outcome"), "execution_verified": c.get("execution_verified")}
                for c in (run.get("tool_calls") or [])
            ],
        },
    }


def write_markdown(report: dict[str, Any], path: Path) -> None:
    summary = report.get("summary") or {}
    lines = [
        "# Agent E2E Evaluation",
        "",
        f"- Generated: `{report.get('generated_at_utc')}`",
        f"- Pass: **{summary.get('n_pass', 0)}/{summary.get('n_cases', 0)}**",
        "",
        "## Stage pass rates",
        "",
        f"`{json.dumps(summary.get('stage_pass_rates'))}`",
        "",
        "| case_id | kind | pass | evidence | tool | interpret | report |",
        "|---|---|:---:|:---:|:---:|:---:|:---:|",
    ]
    for r in report.get("results") or []:
        st = r.get("stages") or {}
        lines.append(
            "| {cid} | {kind} | {p} | {e} | {t} | {i} | {rp} |".format(
                cid=r.get("case_id"),
                kind=r.get("kind"),
                p=r.get("pass"),
                e=(st.get("evidence") or {}).get("pass"),
                t=(st.get("tool_use") or {}).get("pass"),
                i=(st.get("interpretation") or {}).get("pass"),
                rp=(st.get("report") or {}).get("pass"),
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", default=str(CASES))
    parser.add_argument("--out-dir", default=str(OUT_DIR))
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    cases = load_jsonl(Path(args.cases))
    if args.limit:
        cases = cases[: args.limit]

    results = []
    for case in cases:
        print(f"E2E {case.get('case_id')}", flush=True)
        results.append(score_case(case))

    n = len(results)
    stage_names = ("evidence", "tool_use", "interpretation", "report")
    stage_pass_rates = {}
    for name in stage_names:
        passed = sum(1 for r in results if (r.get("stages") or {}).get(name, {}).get("pass"))
        stage_pass_rates[name] = {
            "pass": passed,
            "n": n,
            "rate": round(passed / n, 4) if n else 0.0,
        }

    report = {
        "generated_at_utc": utc_now(),
        "code_version": code_version(),
        "summary": {
            "n_cases": n,
            "n_pass": sum(1 for r in results if r.get("pass")),
            "n_fail": sum(1 for r in results if not r.get("pass")),
            "stage_pass_rates": stage_pass_rates,
        },
        "results": results,
    }

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = out_dir / f"agent_e2e_{stamp}.json"
    md_path = out_dir / f"agent_e2e_{stamp}.md"
    latest_json = out_dir / "agent_e2e_latest.json"
    latest_md = out_dir / "agent_e2e_latest.md"
    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    json_path.write_text(payload, encoding="utf-8")
    latest_json.write_text(payload, encoding="utf-8")
    write_markdown(report, md_path)
    write_markdown(report, latest_md)
    print(json.dumps(report["summary"], indent=2), flush=True)
    print(f"wrote {json_path}", flush=True)
    print(f"wrote {md_path}", flush=True)


if __name__ == "__main__":
    main()
