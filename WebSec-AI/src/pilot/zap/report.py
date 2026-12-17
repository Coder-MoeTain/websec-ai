"""Export an existing ZAP snapshot without interpreting it as confirmed findings."""

from html import escape
from typing import Any


def _sections(report: dict[str, Any]) -> list[tuple[str, str]]:
    urls = report.get("discovered_urls") or []
    alerts = report.get("alerts") or []
    wait = report.get("passive_wait")
    metadata = "\n".join([
        f"Target: {report.get('target', 'Unknown')}",
        f"ZAP version: {report.get('version', 'Unknown')}",
        f"Imported: {report.get('imported_at', 'Unknown')}",
        f"Session-wide passive queue remaining: {report.get('passive_queue_remaining', 'Unknown')}",
        *([f"Wait for existing passive queue: {wait.get('elapsed_seconds')} seconds, {wait.get('polls')} checks."]
          if isinstance(wait, dict) else []),
        f"Import truncated: {'Yes' if report.get('truncated') else 'No'}",
        f"Discovered URLs: {len(urls)}",
        "Tested endpoint count: Not established by this snapshot",
    ])
    findings = []
    for alert in alerts:
        findings.append("\n".join([
            str(alert.get("alert") or "ZAP alert"),
            f"Location: {alert.get('method', '')} {alert['url']}".rstrip(),
            "Validation: Needs validation",
            *[f"{label}: {alert[key]}" for key, label in (
                ("id", "ZAP alert ID"), ("messageId", "ZAP message ID"),
                ("evidence_ref", "Snapshot evidence reference"),
                ("risk", "Risk"), ("confidence", "Confidence"), ("cweid", "CWE"),
                ("evidence", "Evidence"), ("solution", "Scanner recommendation"),
            ) if alert.get(key) is not None],
        ]))
    return [
        ("Scope and import metadata", metadata),
        ("Discovered URLs", "\n".join(urls) or "None recorded."),
        ("Scanner alerts requiring validation", "\n\n".join(findings) or "None recorded."),
        ("AI predictions", "No model inference is performed by the ZAP importer."),
        ("Manually confirmed vulnerabilities", "No manual validation is recorded in this snapshot."),
        ("Limitations", "\n".join(report.get("limitations") or [])),
    ]


def render_markdown(report: dict[str, Any]) -> str:
    # Treat external URLs, titles, and evidence as literal text.
    sections = [
        f"## {title}\n\n" + "\n".join("    " + line for line in body.splitlines())
        for title, body in _sections(report)
    ]
    return "# OWASP ZAP assessment snapshot\n\n" + "\n\n".join(sections) + "\n"


def render_html(report: dict[str, Any]) -> str:
    body = "\n".join(
        f"<section><h2>{escape(title)}</h2><pre>{escape(text)}</pre></section>"
        for title, text in _sections(report)
    )
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        "<title>OWASP ZAP assessment snapshot</title>"
        f"<h1>OWASP ZAP assessment snapshot</h1>{body}</html>"
    )
