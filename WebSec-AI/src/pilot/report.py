"""Markdown report for one staging pilot case."""

from __future__ import annotations

from typing import Any


def render_report(case: dict[str, Any]) -> str:
    authorization = case["authorization"]
    lines = [
        f"# Staging pilot — {authorization.get('application_name')}",
        "",
        "## Executive summary",
        "",
        case["summary"],
        "",
        "WebSec-AI remains an experimental decision-support tool. This run is shadow mode: it does not block traffic or apply remediation.",
        "",
        "## Application and test scope",
        "",
        f"- Owner: {authorization.get('owner')}",
        f"- Window: {authorization.get('testing_start')} to {authorization.get('testing_end')}",
        f"- Hosts: {_join(authorization.get('approved_domains'))}; {_join(authorization.get('approved_ips'))}",
        f"- Methods: {_join(authorization.get('approved_methods'))}",
        f"- Paths: {_join(authorization.get('approved_paths'))}",
        f"- Excluded paths: {_join(authorization.get('excluded_paths')) or 'none recorded'}",
        f"- Excluded services: {_join(authorization.get('excluded_services')) or 'none recorded'}",
        f"- Intensity: {authorization.get('scan_intensity')}; budget {authorization.get('max_requests')} requests",
        f"- Stop procedure: {authorization.get('stop_testing_procedure')}",
        "",
        "## Phases",
        "",
        _phase_lines(case.get("phases") or []),
        "",
        "## Methodology and tools",
        "",
        "- Imported DAST evidence is filtered to the approved host, method, and path allowlist.",
        "- Static-analysis records keep their own rule, CWE, severity, and confidence.",
        "- WebSec-AI scores source snippets only and records the checkpoint hash and threshold.",
        "- A model probability does not confirm a vulnerability.",
        "",
        "## Endpoint inventory",
        "",
        f"- In scope: {case['inventory']['in_scope_count']}",
        f"- Refused as out of scope: {case['inventory']['refused_count']}",
        "",
        "## Confirmed vulnerabilities",
        "",
        _finding_lines(case["findings"], "confirmed") or "None.",
        "",
        "## Suspected vulnerabilities",
        "",
        _finding_lines(case["findings"], "likely") or "None.",
        "",
        "## False positives",
        "",
        _finding_lines(case["findings"], "false_positive") or "None.",
        "",
        "## AI prediction statistics",
        "",
        _metrics_block(case["ai_metrics"]),
        "",
        "## DAST and static-analysis comparison",
        "",
        _hybrid_block(case["hybrid"]),
        "",
        "## Manual validation evidence",
        "",
        f"- Reviews recorded: {case['review_count']}",
        f"- Review errors: {case['review_error_count']}",
        "",
        "## Coverage",
        "",
        "| Area | Status | Approach |",
        "|---|---|---|",
    ]
    for row in case["coverage"]:
        lines.append(f"| {row['area']} | {row['status']} | {row['approach']} |")
    lines.extend(
        [
            "",
            "## Remediation recommendations",
            "",
            "Remediation belongs to the application owner after a confirmed finding. This pilot does not change application code or configuration.",
            "",
            "## Limitations and excluded test cases",
            "",
            "- Categories marked not_tested were not claimed as assessed.",
            "- Destructive operations, production integrations, and out-of-scope links were refused.",
            "- The classifier does not assign CWE identifiers and does not score URLs or DAST reports.",
            "- The classification threshold was not adjusted on these findings.",
            "- Scanner versions belong in the imported evidence records; this report does not invent them.",
            "",
            "## Acceptance checks",
            "",
        ]
    )
    for check in case["acceptance"]:
        lines.append(f"- {check['name']}: {check['status']}. {check['detail']}")
    lines.extend(["", f"Release decision: {case['decision']}", ""])
    return "\n".join(lines)


def _phase_lines(phases: list[dict[str, Any]]) -> str:
    if not phases:
        return "No phase record."
    return "\n".join(f"- Phase {item['phase']} {item['name']}: {item['status']}. {item['detail']}" for item in phases)


def _finding_lines(findings: list[dict[str, Any]], status: str) -> str:
    rows = [item for item in findings if item.get("manual_status") == status and (status != "confirmed" or item.get("published_as_confirmed"))]
    if not rows:
        return ""
    return "\n".join(f"- `{item['finding_id']}`" for item in rows)


def _metrics_block(metrics: dict[str, Any]) -> str:
    if metrics.get("status") != "computed":
        return metrics.get("reason") or "Not computed."
    overall = metrics["overall"]
    return "\n".join(
        [
            f"- Samples: {metrics['samples']}",
            f"- Precision: {_num(overall.get('precision'))}",
            f"- Recall: {_num(overall.get('recall'))}",
            f"- F1: {_num(overall.get('f1'))}",
            f"- ROC-AUC: {_num(overall.get('roc_auc'))}",
            f"- Mean latency (ms): {_num(overall.get('mean_latency_ms'))}",
            f"- Truncation rate: {_num(overall.get('truncation_rate'))}",
            "- Threshold adjusted on pilot data: no",
        ]
    )


def _hybrid_block(hybrid: dict[str, Any]) -> str:
    return "\n".join(
        [
            f"- Confirmed by both DAST and static analysis: {hybrid['confirmed_by_dast_and_static']}",
            f"- Confirmed by DAST only: {hybrid['confirmed_dast_only']}",
            f"- Confirmed by static analysis only: {hybrid['confirmed_static_only']}",
            f"- Confirmed source findings the model also marked vulnerable: {hybrid['confirmed_where_ai_marked_source_vulnerable']}",
            f"- AI-only findings published as confirmed: {hybrid['ai_only_published_as_confirmed']}",
        ]
    )


def _join(values: Any) -> str:
    if not isinstance(values, list):
        return ""
    return ", ".join(str(item) for item in values)


def _num(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)
